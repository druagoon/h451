"""Parser for the local pure-domain DSL (`rules/custom/**/*.txt`)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from h451.ir import (
    DomainRule,
    DomainType,
    normalize_rule,
)

if TYPE_CHECKING:
    from pathlib import Path

_PREFIX_MAP: dict[str, DomainType] = {
    "domain:": DomainType.SUFFIX,
    "suffix:": DomainType.SUFFIX,
    "full:": DomainType.FULL,
    "keyword:": DomainType.KEYWORD,
    "wildcard:": DomainType.WILDCARD,
    "regexp:": DomainType.REGEX,
    "regex:": DomainType.REGEX,
}


@dataclass(slots=True, frozen=True)
class ParsedDsl:
    """Result of parsing a local DSL file."""

    rules: tuple[DomainRule, ...]
    excludes: tuple[DomainRule, ...]


def _strip_inline_comment(line: str) -> str:
    """Strip inline `#` comments for non-regex DSL lines."""
    if line.startswith(("regexp:", "regex:", "!regexp:", "!regex:")):
        return line.strip()
    return line.split("#", 1)[0].strip()


def parse_rule_spec(spec: str, *, allow_attrs: bool = True) -> DomainRule:
    r"""Parse one DSL rule specification (without leading `!`).

    Supported syntax:
        - `example.com` -> `DomainType.SUFFIX`
        - `full:a.example.com` -> `DomainType.FULL`
        - `keyword:amazon` -> `DomainType.KEYWORD`
        - `wildcard:laohu?.com` -> `DomainType.WILDCARD`
        - `regexp:^foo[0-9]+\\.bar$` -> `DomainType.REGEX`
        - Optional trailing attributes on non-regex lines: `example.com @cn`

    Args:
        spec: Single rule expression.
        allow_attrs: Whether trailing `@attr` tags are parsed.

    Returns:
        Normalized `DomainRule`.

    Raises:
        ValueError: If the specification is empty or malformed.
    """
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Empty rule specification")

    attrs: list[str] = []
    if allow_attrs and not cleaned.startswith(("regexp:", "regex:")):
        parts = cleaned.split()
        rule_body = parts[0]
        for token in parts[1:]:
            if not token.startswith("@") or len(token) == 1:
                raise ValueError(f"Unexpected token {token!r} in rule spec {spec!r}; expected '@attr'")
            attrs.append(token[1:])
    else:
        rule_body = cleaned

    kind = DomainType.SUFFIX
    value = rule_body
    lower_body = rule_body.lower()
    for prefix, mapped_kind in _PREFIX_MAP.items():
        if lower_body.startswith(prefix):
            kind = mapped_kind
            value = rule_body[len(prefix) :]
            break
    else:
        if ":" in rule_body:
            unknown_prefix = rule_body.split(":", 1)[0]
            raise ValueError(f"Unsupported rule prefix '{unknown_prefix}:' in {spec!r}")

    return normalize_rule(kind, value, attrs)


def parse_dsl(text: str, *, source_name: str = "<dsl>") -> ParsedDsl:
    """Parse a multi-line local DSL string into rules and exclusions.

    Args:
        text: Raw DSL file contents.
        source_name: Label used in error messages.

    Returns:
        `ParsedDsl` containing included rules and `!` exclusions.

    Raises:
        ValueError: If any line has invalid DSL or regex syntax.
    """
    rules: list[DomainRule] = []
    excludes: list[DomainRule] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        body = _strip_inline_comment(stripped)
        if not body:
            continue

        try:
            if body.startswith("!"):
                excl_body = body[1:].strip()
                if not excl_body:
                    raise ValueError("Empty exclusion after '!'")
                excludes.append(parse_rule_spec(excl_body, allow_attrs=False))
            else:
                rules.append(parse_rule_spec(body, allow_attrs=True))
        except ValueError as err:
            raise ValueError(f"{source_name}:{line_no}: {err}") from err

    return ParsedDsl(rules=tuple(rules), excludes=tuple(excludes))


def load_dsl_file(path: Path) -> ParsedDsl:
    """Read and parse a local DSL file from disk."""
    if not path.is_file():
        raise FileNotFoundError(f"Local rule file not found: {path}")
    return parse_dsl(path.read_text(encoding="utf-8"), source_name=path.as_posix())
