"""Parsers for external rule lists (`clash-yaml`, `qx-list`, `domain-text`)."""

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


def _parse_comma_rule_lines(lines: Iterable[str]) -> ParsedRuleList:
    """Parse comma-separated Clash or Quantumult X rule lines."""
    rules: list[DomainRule] = []
    skipped: Counter[str] = Counter()

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue

        # Preserve '#' inside DOMAIN-REGEX patterns unless explicitly separated after a comma?
        # Standard Clash/QX rule lines put inline comments after the rule fields.
        rule_part = stripped if stripped.upper().startswith("DOMAIN-REGEX,") else stripped.split("#", 1)[0].strip()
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
        return _parse_comma_rule_lines(str(item) for item in payload)

    if fmt is RuleListFormat.QX_LIST:
        return _parse_comma_rule_lines(text.splitlines())

    parsed_dsl = parse_dsl(text, source_name=source_name)
    if parsed_dsl.excludes:
        raise ValueError(f"Exclusions ('!') are not supported in external domain-text source {source_name}")
    return ParsedRuleList(rules=parsed_dsl.rules, skipped_by_type={})
