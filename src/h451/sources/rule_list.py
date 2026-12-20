"""Parsers for external rule lists (`clash-yaml`, `qx-list`, `surge-list`, `surge-domainset`, `domain-text`, `ip-text`)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

import yaml

from h451.ir import (
    DomainRule,
    DomainType,
    IPRule,
    normalize_ip_asn,
    normalize_ip_cidr,
    normalize_rule,
)
from h451.manifest import RuleListFormat
from h451.sources.dsl import (
    parse_dsl,
    parse_ip_spec,
)

if TYPE_CHECKING:
    from collections.abc import Iterable

_DOMAIN_RULE_TYPE_MAP: dict[str, DomainType] = {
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

_IP_CIDR_RULE_TYPES: frozenset[str] = frozenset({"IP-CIDR", "IP-CIDR6", "IP6-CIDR"})


@dataclass(slots=True, frozen=True)
class ParsedRuleList:
    """Parsed domain rules, IP/ASN rules, and skipped unsupported rule counts."""

    domains: tuple[DomainRule, ...]
    ips: tuple[IPRule, ...]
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
    domains: list[DomainRule] = []
    ips: list[IPRule] = []
    skipped: Counter[str] = Counter()
    comment_prefixes = ("#", ";", "//") if allow_slash_comments else ("#", ";")
    inline_markers = ("#", "//") if allow_slash_comments else ("#",)

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(comment_prefixes):
            continue

        if stripped.upper().startswith("DOMAIN-REGEX,"):
            _, rest = stripped.split(",", 1)
            domains.append(normalize_rule(DomainType.REGEX, _split_regex_field(rest)))
            continue

        rule_part = _strip_inline_comment(stripped, inline_markers)
        if not rule_part:
            continue

        parts = [part.strip() for part in rule_part.split(",")]
        if len(parts) < 2:
            skipped["MALFORMED"] += 1
            continue

        rule_type = parts[0].upper()
        domain_kind = _DOMAIN_RULE_TYPE_MAP.get(rule_type)
        if domain_kind is not None:
            domains.append(normalize_rule(domain_kind, parts[1]))
            continue

        if rule_type in _IP_CIDR_RULE_TYPES:
            ips.append(normalize_ip_cidr(parts[1]))
            continue

        if rule_type == "IP-ASN":
            ips.append(normalize_ip_asn(parts[1]))
            continue

        skipped[rule_type] += 1

    return ParsedRuleList(domains=tuple(domains), ips=tuple(ips), skipped_by_type=dict(skipped))


def _parse_surge_domainset_lines(lines: Iterable[str]) -> ParsedRuleList:
    """Parse Surge `DOMAIN-SET` lines (`example.com` -> full, `.example.com` -> suffix)."""
    domains: list[DomainRule] = []
    for raw_line in lines:
        entry = _strip_inline_comment(raw_line.strip(), ("#", ";", "//"))
        if not entry:
            continue
        kind = DomainType.SUFFIX if entry.startswith(".") else DomainType.FULL
        domains.append(normalize_rule(kind, entry))
    return ParsedRuleList(domains=tuple(domains), ips=(), skipped_by_type={})


def _parse_ip_text_lines(lines: Iterable[str], *, source_name: str) -> ParsedRuleList:
    """Parse plain-text IP lists (bare CIDR or `ip-cidr:`/`ip-asn:` prefixes)."""
    ips: list[IPRule] = []
    for line_no, raw_line in enumerate(lines, start=1):
        entry = _strip_inline_comment(raw_line.strip(), ("#", ";"))
        if not entry:
            continue
        try:
            lower = entry.lower()
            if lower.startswith(("ip-cidr:", "ip-asn:")):
                ips.append(parse_ip_spec(entry))
            else:
                ips.append(normalize_ip_cidr(entry))
        except ValueError as err:
            raise ValueError(f"{source_name}:{line_no}: {err}") from err
    return ParsedRuleList(domains=(), ips=tuple(ips), skipped_by_type={})


def parse_rule_list(text: str, fmt: RuleListFormat, *, source_name: str = "<external>") -> ParsedRuleList:
    """Parse an external rule list into domain and IP/ASN IR rules.

    Unsupported rule entries (such as `PROCESS-NAME` or `GEOIP`) are skipped
    and counted in `skipped_by_type`.

    Args:
        text: Raw downloaded file contents.
        fmt: Rule list format.
        source_name: Label used in validation error messages.

    Returns:
        `ParsedRuleList` containing domain rules, IP rules, and skipped counts.

    Raises:
        ValueError: If a source payload has unexpected structure or invalid entries.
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

    if fmt is RuleListFormat.IP_TEXT:
        return _parse_ip_text_lines(text.splitlines(), source_name=source_name)

    parsed_dsl = parse_dsl(text, source_name=source_name)
    if parsed_dsl.domain_excludes or parsed_dsl.ip_excludes:
        raise ValueError(f"Exclusions ('!') are not supported in external domain-text source {source_name}")
    if parsed_dsl.clash_extras:
        raise ValueError(f"Clash extra rules are not supported in external domain-text source {source_name}")
    return ParsedRuleList(domains=parsed_dsl.domains, ips=parsed_dsl.ips, skipped_by_type={})
