"""Parser for the unified local rule DSL (`rules/custom/**/*.txt`)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from h451.ir import (
    DomainRule,
    DomainType,
    IPRule,
    normalize_ip_asn,
    normalize_ip_cidr,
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

_NO_COMMENT_STRIP_PREFIXES: tuple[str, ...] = (
    "regexp:",
    "regex:",
    "!regexp:",
    "!regex:",
    "clash:",
)

_CLASH_RULE_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9-]*$")
_CLASH_LOGIC_TYPES: frozenset[str] = frozenset({"AND", "OR", "NOT"})
_CLASH_TYPES_WITH_NO_RESOLVE: frozenset[str] = frozenset({"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"})


@dataclass(slots=True, frozen=True)
class ParsedDSL:
    """Result of parsing a unified local DSL file."""

    domains: tuple[DomainRule, ...]
    domain_excludes: tuple[DomainRule, ...]
    ips: tuple[IPRule, ...] = ()
    ip_excludes: tuple[IPRule, ...] = ()
    clash_extras: tuple[str, ...] = ()


def _strip_inline_comment(line: str) -> str:
    """Strip inline `#` comments for DSL lines that cannot contain literal `#`."""
    lower = line.lower()
    if lower.startswith(_NO_COMMENT_STRIP_PREFIXES):
        return line.strip()
    return line.split("#", 1)[0].strip()


def _parse_clash_extra(raw_payload: str) -> str:
    """Validate a policy-free Mihomo classical rule line after `clash:`."""
    cleaned = raw_payload.strip()
    if not cleaned:
        raise ValueError("Empty clash extra rule after 'clash:'")
    if "," not in cleaned:
        raise ValueError(f"Invalid clash extra rule '{cleaned}': expected 'RULE-TYPE,VALUE'")

    rule_type, rest = cleaned.split(",", 1)
    rule_type_clean = rule_type.strip().upper()
    if not _CLASH_RULE_TYPE_RE.fullmatch(rule_type_clean):
        raise ValueError(f"Invalid clash rule type '{rule_type.strip()}' in '{cleaned}'")

    rest_clean = rest.strip()
    if not rest_clean:
        raise ValueError(f"Missing rule value in clash extra rule '{cleaned}'")

    if rule_type_clean not in _CLASH_LOGIC_TYPES and rule_type_clean != "DOMAIN-REGEX":
        parts = [part.strip() for part in rest_clean.split(",")]
        if rule_type_clean in _CLASH_TYPES_WITH_NO_RESOLVE:
            if len(parts) > 2 or (len(parts) == 2 and parts[1].lower() != "no-resolve"):
                raise ValueError(
                    f"Clash extra rule '{cleaned}' must not include a policy (only optional 'no-resolve' allowed)"
                )
        elif len(parts) > 1:
            raise ValueError(f"Clash extra rule '{cleaned}' must not include a trailing policy")

    return f"{rule_type_clean},{rest_clean}"


def parse_ip_spec(spec: str) -> IPRule:
    """Parse one IP/ASN rule specification (`ip-cidr:...` or `ip-asn:...`).

    Args:
        spec: Single IP rule expression without leading `!`.

    Returns:
        Normalized `IPRule`.

    Raises:
        ValueError: If the prefix or IP/ASN value is invalid.
    """
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Empty IP rule specification")

    lower = cleaned.lower()
    if lower.startswith("ip-cidr:"):
        return normalize_ip_cidr(cleaned[len("ip-cidr:") :])
    if lower.startswith("ip-asn:"):
        return normalize_ip_asn(cleaned[len("ip-asn:") :])

    raise ValueError(f"Unsupported IP rule spec {spec!r}; expected 'ip-cidr:<cidr>' or 'ip-asn:<asn>'")


def parse_rule_spec(spec: str, *, allow_attrs: bool = True) -> DomainRule:
    r"""Parse one domain DSL rule specification (without leading `!`).

    Supported syntax:
        - `example.com` -> `DomainType.SUFFIX`
        - `full:a.example.com` -> `DomainType.FULL`
        - `keyword:amazon` -> `DomainType.KEYWORD`
        - `wildcard:laohu?.com` -> `DomainType.WILDCARD`
        - `regexp:^foo[0-9]+\\.bar$` -> `DomainType.REGEX`
        - Optional trailing attributes on non-regex lines: `example.com @cn`

    Args:
        spec: Single rule expression.
        allow_attrs: Whether trailing `@attr` tags are allowed.

    Returns:
        Normalized `DomainRule`.

    Raises:
        ValueError: If the specification is empty or malformed.
    """
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Empty rule specification")

    attrs: list[str] = []
    rule_body = cleaned
    is_regex = cleaned.lower().startswith(("regexp:", "regex:"))
    if not is_regex and allow_attrs:
        parts = cleaned.split()
        rule_body = parts[0]
        for token in parts[1:]:
            if not token.startswith("@") or len(token) == 1:
                raise ValueError(f"Unexpected token {token!r} in rule spec {spec!r}; expected '@attr'")
            attrs.append(token[1:])
    elif not is_regex and re.search(r"\s@", cleaned):
        raise ValueError(f"Domain exclusions do not support attributes: {spec!r}")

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


def parse_dsl(text: str, *, source_name: str = "<dsl>") -> ParsedDSL:
    """Parse a multi-line unified local DSL string into domain, IP, and extra rules.

    Args:
        text: Raw DSL file contents.
        source_name: Label used in error messages.

    Returns:
        `ParsedDSL` containing included rules and `!` exclusions per layer.

    Raises:
        ValueError: If any line has invalid DSL, IP/ASN, clash extra, or regex syntax.
    """
    domains: list[DomainRule] = []
    domain_excludes: list[DomainRule] = []
    ips: list[IPRule] = []
    ip_excludes: list[IPRule] = []
    clash_extras: list[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        body = _strip_inline_comment(stripped)
        if not body:
            continue

        try:
            lower_body = body.lower()
            if body.startswith("!"):
                excl_body = body[1:].strip()
                if not excl_body:
                    raise ValueError("Empty exclusion after '!'")
                lower_excl = excl_body.lower()
                if lower_excl.startswith(("ip-cidr:", "ip-asn:")):
                    ip_excludes.append(parse_ip_spec(excl_body))
                elif lower_excl.startswith("clash:"):
                    raise ValueError("Exclusions ('!') are not supported for 'clash:' extra rules")
                else:
                    domain_excludes.append(parse_rule_spec(excl_body, allow_attrs=False))
            elif lower_body.startswith(("ip-cidr:", "ip-asn:")):
                ips.append(parse_ip_spec(body))
            elif lower_body.startswith("clash:"):
                clash_extras.append(_parse_clash_extra(body[len("clash:") :]))
            else:
                domains.append(parse_rule_spec(body, allow_attrs=True))
        except ValueError as err:
            raise ValueError(f"{source_name}:{line_no}: {err}") from err

    return ParsedDSL(
        domains=tuple(domains),
        domain_excludes=tuple(domain_excludes),
        ips=tuple(ips),
        ip_excludes=tuple(ip_excludes),
        clash_extras=tuple(clash_extras),
    )


def load_dsl_file(path: Path) -> ParsedDSL:
    """Read and parse a unified local DSL file from disk."""
    if not path.is_file():
        raise FileNotFoundError(f"Local rule file not found: {path}")
    return parse_dsl(path.read_text(encoding="utf-8"), source_name=path.as_posix())
