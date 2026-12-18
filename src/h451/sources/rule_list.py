"""Parsers for external rule lists (`clash-yaml`, `qx-list`, `surge-list`, `surge-domainset`, `domain-text`)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

import yaml

from h451.ir import (
    DomainRule,
    DomainType,
    normalize_rule,
)
from h451.manifest import RuleListFormat
from h451.sources.dsl import parse_dsl

if TYPE_CHECKING:
    from collections.abc import Iterable

_RULE_TYPE_MAP: dict[str, DomainType] = {
    "DOMAIN": DomainType.FULL,
    "HOST": DomainType.FULL,
    "DOMAIN-SUFFIX": DomainType.SUFFIX,
    "HOST-SUFFIX": DomainType.SUFFIX,
    "DOMAIN-KEYWORD": DomainType.KEYWORD,
    "HOST-KEYWORD": DomainType.KEYWORD,
    "DOMAIN-WILDCARD": DomainType.WILDCARD,
    "HOST-WILDCARD": DomainType.WILDCARD,
    "DOMAIN-REGEX": DomainType.REGEX,
}


@dataclass(slots=True, frozen=True)
class ParsedRuleList:
    """Parsed pure-domain rules and skipped non-domain counts."""

    rules: tuple[DomainRule, ...]
    skipped_by_type: dict[str, int]


def _split_regex_field(rest: str) -> str:
    r"""Extract the regex pattern before the first top-level unescaped comma.

    Keeps commas inside `{m,n}` quantifiers, `[...]` character classes, and
    escaped `\,` sequences while discarding trailing policy or option fields.
    """
    escaped = False
    in_char_class = False
    brace_depth = 0

    for idx, ch in enumerate(rest):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            continue
        if not in_char_class:
            if ch == "{":
                brace_depth += 1
                continue
            if ch == "}" and brace_depth > 0:
                brace_depth -= 1
                continue
            if ch == "," and brace_depth == 0:
                return rest[:idx].strip()

    return rest.strip()


def _strip_inline_comment(line: str, markers: tuple[str, ...]) -> str:
    """Strip the earliest inline comment marker from a line."""
    cut = len(line)
    for marker in markers:
        idx = line.find(marker)
        if idx != -1 and idx < cut:
            cut = idx
    return line[:cut].strip()


def _parse_comma_rule_lines(lines: Iterable[str], *, allow_slash_comments: bool = False) -> ParsedRuleList:
    """Parse comma-separated Clash, Quantumult X, or Surge rule lines."""
    rules: list[DomainRule] = []
    skipped: Counter[str] = Counter()
    comment_prefixes = ("#", ";", "//") if allow_slash_comments else ("#", ";")
    inline_markers = ("#", "//") if allow_slash_comments else ("#",)

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(comment_prefixes):
            continue

        if stripped.upper().startswith("DOMAIN-REGEX,"):
            _, rest = stripped.split(",", 1)
            rules.append(normalize_rule(DomainType.REGEX, _split_regex_field(rest)))
            continue

        rule_part = _strip_inline_comment(stripped, inline_markers)
        if not rule_part:
            continue

        parts = [part.strip() for part in rule_part.split(",")]
        if len(parts) < 2:
            skipped["MALFORMED"] += 1
            continue

        rule_type = parts[0].upper()
        domain_kind = _RULE_TYPE_MAP.get(rule_type)
        if domain_kind is None:
            skipped[rule_type] += 1
            continue

        rules.append(normalize_rule(domain_kind, parts[1]))

    return ParsedRuleList(rules=tuple(rules), skipped_by_type=dict(skipped))


def _parse_surge_domainset_lines(lines: Iterable[str]) -> ParsedRuleList:
    """Parse Surge `DOMAIN-SET` lines (`example.com` -> full, `.example.com` -> suffix)."""
    rules: list[DomainRule] = []
    for raw_line in lines:
        entry = _strip_inline_comment(raw_line.strip(), ("#", ";", "//"))
        if not entry:
            continue
        kind = DomainType.SUFFIX if entry.startswith(".") else DomainType.FULL
        rules.append(normalize_rule(kind, entry))
    return ParsedRuleList(rules=tuple(rules), skipped_by_type={})


def parse_rule_list(text: str, fmt: RuleListFormat, *, source_name: str = "<external>") -> ParsedRuleList:
    """Parse an external rule list into pure-domain IR rules.

    Non-domain rule entries (such as `IP-CIDR`, `GEOIP`, `PROCESS-NAME`) are
    skipped and counted in `skipped_by_type` so repositories stay domain-only.

    Args:
        text: Raw downloaded file contents.
        fmt: Rule list format.
        source_name: Label used in validation error messages.

    Returns:
        `ParsedRuleList` containing domain rules and skipped type counts.

    Raises:
        ValueError: If a `clash-yaml` payload has unexpected structure.
    """
    if fmt is RuleListFormat.CLASH_YAML:
        loaded: object = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise ValueError(f"Expected YAML mapping in clash-yaml source {source_name}")
        payload = loaded.get("payload")
        if not isinstance(payload, list):
            raise ValueError(f"Expected 'payload' list in clash-yaml source {source_name}")
        return _parse_comma_rule_lines((str(item) for item in payload), allow_slash_comments=False)

    if fmt is RuleListFormat.QX_LIST:
        return _parse_comma_rule_lines(text.splitlines(), allow_slash_comments=False)

    if fmt is RuleListFormat.SURGE_LIST:
        return _parse_comma_rule_lines(text.splitlines(), allow_slash_comments=True)

    if fmt is RuleListFormat.SURGE_DOMAINSET:
        return _parse_surge_domainset_lines(text.splitlines())

    parsed_dsl = parse_dsl(text, source_name=source_name)
    if parsed_dsl.excludes:
        raise ValueError(f"Exclusions ('!') are not supported in external domain-text source {source_name}")
    return ParsedRuleList(rules=parsed_dsl.rules, skipped_by_type={})
