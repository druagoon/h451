"""Canonical domain intermediate representation (IR) and normalization logic."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import (
    dataclass,
    field,
)
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import (
        Iterable,
        Mapping,
    )

_PCRE_LOOKAROUND_TOKENS: tuple[str, ...] = ("(?=", "(?!", "(?<=", "(?<!", "(?(", "(?>")


class DomainType(StrEnum):
    """Supported pure-domain rule matching types."""

    FULL = "full"
    SUFFIX = "suffix"
    KEYWORD = "keyword"
    WILDCARD = "wildcard"
    REGEX = "regexp"


_KIND_ORDER: dict[DomainType, int] = {
    DomainType.FULL: 0,
    DomainType.SUFFIX: 1,
    DomainType.KEYWORD: 2,
    DomainType.WILDCARD: 3,
    DomainType.REGEX: 4,
}


@dataclass(slots=True, frozen=True)
class DomainRule:
    """Normalized pure-domain rule entry with optional geosite attributes."""

    kind: DomainType
    value: str
    attrs: frozenset[str] = field(default_factory=frozenset)


@dataclass(slots=True, frozen=True)
class RuleSet:
    """Resolved rule set ready for emission to one or more client targets."""

    name: str
    rules: tuple[DomainRule, ...]
    policy: str
    attrs: tuple[str, ...] = ()
    attr_policies: Mapping[str, str] = field(default_factory=dict)
    targets: frozenset[str] = field(default_factory=frozenset)


def validate_re2(pattern: str) -> None:
    """Validate that a regular expression is valid and compatible with Go RE2.

    Args:
        pattern: Regular expression pattern to validate.

    Raises:
        ValueError: If the pattern is empty, invalid, or uses PCRE-only syntax
            unsupported by Go's RE2 engine (lookarounds, backreferences, etc.).
    """
    if not pattern:
        raise ValueError("Regular expression pattern cannot be empty")

    in_char_class = False
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 < length:
                nxt = pattern[i + 1]
                if not in_char_class and nxt.isdigit() and nxt != "0":
                    raise ValueError(f"RE2 does not support backreferences (\\{nxt}) in regex: {pattern}")
                i += 2
                continue
            break
        if ch == "[" and not in_char_class:
            in_char_class = True
            i += 1
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            i += 1
            continue
        if not in_char_class and ch == "(":
            for token in _PCRE_LOOKAROUND_TOKENS:
                if pattern.startswith(token, i):
                    raise ValueError(f"RE2 does not support PCRE construct '{token}' in regex: {pattern}")
        i += 1

    try:
        re.compile(pattern)
    except re.error as err:
        raise ValueError(f"Invalid regular expression '{pattern}': {err}") from err


def wildcard_to_regex(pattern: str) -> str:
    """Convert a Mihomo/QX wildcard pattern (`*`, `?`) into an anchored RE2 regex.

    Args:
        pattern: Glob wildcard pattern using `*` and `?`.

    Returns:
        Anchored RE2-compatible regular expression string.

    Raises:
        ValueError: If the wildcard pattern is empty.
    """
    cleaned = pattern.strip().lower()
    if not cleaned:
        raise ValueError("Wildcard pattern cannot be empty")

    escaped = re.escape(cleaned)
    regex_body = escaped.replace(r"\*", ".*").replace(r"\?", ".")
    return f"^{regex_body}$"


def normalize_rule(kind: DomainType, value: str, attrs: Iterable[str] = ()) -> DomainRule:
    """Normalize a domain rule into canonical IR form.

    Args:
        kind: Domain matching kind.
        value: Raw domain, keyword, wildcard, or regex string.
        attrs: Optional geosite attribute tags (e.g. `cn`, `ads`).

    Returns:
        Normalized `DomainRule`.

    Raises:
        ValueError: If the rule value is empty or fails RE2 validation.
    """
    raw_value = value.strip()
    if not raw_value:
        raise ValueError(f"Empty value for {kind} rule")

    normalized_attrs = frozenset(attr.strip().lower() for attr in attrs if attr.strip())

    if kind is DomainType.REGEX:
        validate_re2(raw_value)
        return DomainRule(kind=kind, value=raw_value, attrs=normalized_attrs)

    lowered = raw_value.lower()
    if kind in (DomainType.FULL, DomainType.SUFFIX):
        if lowered.startswith("+."):
            lowered = lowered[2:]
            kind = DomainType.SUFFIX
        elif lowered.startswith(".") and kind is DomainType.SUFFIX:
            lowered = lowered[1:]
        lowered = lowered.rstrip(".")
        if not lowered:
            raise ValueError(f"Invalid empty domain after normalization: {value!r}")
    elif kind is DomainType.WILDCARD:
        validate_re2(wildcard_to_regex(lowered))

    return DomainRule(kind=kind, value=lowered, attrs=normalized_attrs)


def _is_domain_covered_by_suffix(domain: str, suffix: str, *, strict_subdomain: bool) -> bool:
    """Return whether `domain` matches `suffix` (optionally strictly as a subdomain)."""
    if domain == suffix:
        return not strict_subdomain
    return domain.endswith(f".{suffix}")


def apply_exclusions(rules: Iterable[DomainRule], excludes: Iterable[DomainRule]) -> tuple[DomainRule, ...]:
    """Filter out excluded rules from an iterable of normalized rules.

    A `SUFFIX` exclusion removes matching `SUFFIX` and `FULL` rules for the
    domain itself and all its subdomains. All other exclusion kinds match by
    exact `(kind, value)`.

    Args:
        rules: Candidate rules.
        excludes: Exclusion rules.

    Returns:
        Filtered tuple of rules.
    """
    exclude_list = list(excludes)
    if not exclude_list:
        return tuple(rules)

    exact_excludes = {(item.kind, item.value) for item in exclude_list}
    suffix_excludes = {item.value for item in exclude_list if item.kind is DomainType.SUFFIX}

    kept: list[DomainRule] = []
    for rule in rules:
        if (rule.kind, rule.value) in exact_excludes:
            continue
        if rule.kind in (DomainType.FULL, DomainType.SUFFIX) and any(
            _is_domain_covered_by_suffix(rule.value, excluded, strict_subdomain=False) for excluded in suffix_excludes
        ):
            continue
        kept.append(rule)
    return tuple(kept)


def _has_covering_suffix_ancestor(
    domain: str,
    attrs: frozenset[str],
    suffix_attrs: Mapping[str, frozenset[str]],
    *,
    strict_subdomain: bool,
) -> bool:
    """Check whether any covering suffix rule carries a superset of `attrs`."""
    parts = domain.split(".")
    start_index = 1 if strict_subdomain else 0
    for idx in range(start_index, len(parts)):
        candidate = ".".join(parts[idx:])
        parent_attrs = suffix_attrs.get(candidate)
        if parent_attrs is not None and attrs <= parent_attrs:
            return True
    return False


def deduplicate_and_prune(rules: Iterable[DomainRule]) -> tuple[DomainRule, ...]:
    """Deduplicate identical rules (merging attributes) and prune redundant subdomains.

    Subdomain pruning is attribute-safe: a child `FULL` or `SUFFIX` rule is
    pruned only when a covering `SUFFIX` ancestor carries every attribute present
    on the child (`child.attrs <= parent.attrs`).

    Args:
        rules: Normalized domain rules.

    Returns:
        Sorted, deduplicated, and attribute-safe pruned tuple of rules.
    """
    merged_attrs: dict[tuple[DomainType, str], set[str]] = defaultdict(set)
    for rule in rules:
        merged_attrs[(rule.kind, rule.value)].update(rule.attrs)

    merged = [
        DomainRule(kind=kind, value=value, attrs=frozenset(attrs)) for (kind, value), attrs in merged_attrs.items()
    ]

    suffix_attrs: dict[str, frozenset[str]] = {
        rule.value: rule.attrs for rule in merged if rule.kind is DomainType.SUFFIX
    }

    pruned: list[DomainRule] = []
    for rule in merged:
        if rule.kind is DomainType.FULL and _has_covering_suffix_ancestor(
            rule.value,
            rule.attrs,
            suffix_attrs,
            strict_subdomain=False,
        ):
            continue
        if rule.kind is DomainType.SUFFIX and _has_covering_suffix_ancestor(
            rule.value,
            rule.attrs,
            suffix_attrs,
            strict_subdomain=True,
        ):
            continue
        pruned.append(rule)

    pruned.sort(key=lambda item: (_KIND_ORDER[item.kind], item.value, tuple(sorted(item.attrs))))
    return tuple(pruned)
