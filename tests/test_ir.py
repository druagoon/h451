from __future__ import annotations

import pytest

from h451.ir import (
    DomainRule,
    DomainType,
    IPRule,
    IPType,
    apply_exclusions,
    apply_ip_exclusions,
    deduplicate_and_collapse_ips,
    deduplicate_and_prune,
    normalize_ip_asn,
    normalize_ip_cidr,
    normalize_rule,
    validate_re2,
    wildcard_to_regex,
)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("laohu?.com", r"^laohu.\.com$"),
        ("*.dkr.ecr.*.amazonaws.com", r"^.*\.dkr\.ecr\..*\.amazonaws\.com$"),
        ("futu?.com", r"^futu.\.com$"),
    ],
)
def test_wildcard_to_regex(pattern: str, expected: str) -> None:
    assert wildcard_to_regex(pattern) == expected


@pytest.mark.parametrize(
    "pattern",
    [
        r"^cdn[0-9]+\.example\.com$",
        r"^([a-z]+)\.cdn\.example$",
        r"^foo\\1\.com$",
    ],
)
def test_validate_re2_accepts_valid_patterns(pattern: str) -> None:
    validate_re2(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        r"^(?=foo).*\.com$",
        r"^(?!bad).*\.com$",
        r"^(?<=a)b\.com$",
        r"^(a)\1\.com$",
        r"[unclosed",
    ],
)
def test_validate_re2_rejects_pcre_or_invalid(pattern: str) -> None:
    with pytest.raises(ValueError):
        validate_re2(pattern)


def test_normalize_plus_prefix_to_suffix() -> None:
    rule = normalize_rule(DomainType.FULL, "+.Example.COM.")
    assert rule == DomainRule(DomainType.SUFFIX, "example.com")


def test_deduplicate_and_attribute_safe_pruning() -> None:
    rules = [
        DomainRule(DomainType.SUFFIX, "apple.com"),
        DomainRule(DomainType.FULL, "www.apple.com"),
        DomainRule(DomainType.SUFFIX, "sub.apple.com"),
        # Must NOT be pruned because @cn is missing on apple.com.
        DomainRule(DomainType.SUFFIX, "itunes.apple.com", frozenset({"cn"})),
        DomainRule(DomainType.FULL, "cn-api.itunes.apple.com", frozenset({"cn"})),
        # Merge attrs on identical (kind, value).
        DomainRule(DomainType.SUFFIX, "apple.com", frozenset({"intl"})),
    ]
    pruned = deduplicate_and_prune(rules)
    assert pruned == (
        DomainRule(DomainType.SUFFIX, "apple.com", frozenset({"intl"})),
        DomainRule(DomainType.SUFFIX, "itunes.apple.com", frozenset({"cn"})),
    )


def test_apply_exclusions_removes_covered_subdomains() -> None:
    rules = [
        DomainRule(DomainType.SUFFIX, "example.com"),
        DomainRule(DomainType.SUFFIX, "ads.example.com"),
        DomainRule(DomainType.FULL, "tracker.ads.example.com"),
        DomainRule(DomainType.KEYWORD, "ads"),
    ]
    excludes = [DomainRule(DomainType.SUFFIX, "ads.example.com")]
    kept = apply_exclusions(rules, excludes)
    assert kept == (
        DomainRule(DomainType.SUFFIX, "example.com"),
        DomainRule(DomainType.KEYWORD, "ads"),
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.168.0.0/16", IPRule(IPType.CIDR4, "192.168.0.0/16")),
        (" 10.0.0.1/32 ", IPRule(IPType.CIDR4, "10.0.0.1/32")),
        ("2001:0db8::/32", IPRule(IPType.CIDR6, "2001:db8::/32")),
        ("fc00::/7", IPRule(IPType.CIDR6, "fc00::/7")),
    ],
)
def test_normalize_ip_cidr_valid(raw: str, expected: IPRule) -> None:
    assert normalize_ip_cidr(raw) == expected


@pytest.mark.parametrize("raw", ["", "192.168.1.1/24", "999.0.0.0/8", "2001:db8::1/32"])
def test_normalize_ip_cidr_rejects_invalid_or_non_strict(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_ip_cidr(raw)


@pytest.mark.parametrize("raw", ["1", "62041", "4294967295"])
def test_normalize_ip_asn_valid(raw: str) -> None:
    assert normalize_ip_asn(raw) == IPRule(IPType.ASN, str(int(raw)))


@pytest.mark.parametrize("raw", ["", "0", "4294967296", "-1", "AS1234", "12.3"])
def test_normalize_ip_asn_rejects_out_of_range(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_ip_asn(raw)


def test_deduplicate_and_collapse_ips() -> None:
    rules = [
        IPRule(IPType.ASN, "62041"),
        IPRule(IPType.ASN, "13335"),
        IPRule(IPType.ASN, "62041"),
        IPRule(IPType.CIDR4, "192.168.0.0/24"),
        IPRule(IPType.CIDR4, "192.168.1.0/24"),
        IPRule(IPType.CIDR4, "192.168.0.128/25"),
        IPRule(IPType.CIDR6, "2001:db8:0::/48"),
        IPRule(IPType.CIDR6, "2001:db8:1::/48"),
    ]
    assert deduplicate_and_collapse_ips(rules) == (
        IPRule(IPType.CIDR4, "192.168.0.0/23"),
        IPRule(IPType.CIDR6, "2001:db8::/47"),
        IPRule(IPType.ASN, "13335"),
        IPRule(IPType.ASN, "62041"),
    )


def test_apply_ip_exclusions_exact_subnet_subtraction() -> None:
    rules = [
        IPRule(IPType.CIDR4, "10.0.0.0/23"),
        IPRule(IPType.CIDR4, "192.168.1.0/24"),
        IPRule(IPType.ASN, "100"),
        IPRule(IPType.ASN, "200"),
    ]
    excludes = [
        IPRule(IPType.CIDR4, "10.0.0.0/24"),
        IPRule(IPType.CIDR4, "192.168.0.0/16"),
        IPRule(IPType.ASN, "100"),
    ]
    assert apply_ip_exclusions(rules, excludes) == (
        IPRule(IPType.CIDR4, "10.0.1.0/24"),
        IPRule(IPType.ASN, "200"),
    )
