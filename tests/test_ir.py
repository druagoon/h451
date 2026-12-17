from __future__ import annotations

import pytest

from h451.ir import (
    DomainRule,
    DomainType,
    apply_exclusions,
    deduplicate_and_prune,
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
