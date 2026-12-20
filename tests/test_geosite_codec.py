from __future__ import annotations

import pytest

from h451.geosite_codec import (
    decode_geosite_dat,
    encode_geosite_dat,
)
from h451.ir import (
    DomainRule,
    DomainRuleSet,
    DomainType,
)


def test_geosite_round_trip_and_deterministic_bytes() -> None:
    rs_b = DomainRuleSet(
        name="bank",
        policy="Bank",
        rules=(
            DomainRule(DomainType.SUFFIX, "wise.com"),
            DomainRule(DomainType.FULL, "login.ocbc.com"),
            DomainRule(DomainType.KEYWORD, "ibkr"),
            DomainRule(DomainType.WILDCARD, "laohu?.com"),
        ),
    )
    rs_a = DomainRuleSet(
        name="apple",
        policy="Apple",
        attrs=("cn",),
        attr_policies={"cn": "China"},
        rules=(
            DomainRule(DomainType.SUFFIX, "apple.com"),
            DomainRule(DomainType.SUFFIX, "icloud.com.cn", frozenset({"cn"})),
            DomainRule(DomainType.REGEX, r"^smp-device[0-9]+\.apple\.com$", frozenset({"cn", "ads"})),
        ),
    )

    payload_1 = encode_geosite_dat([rs_b, rs_a])
    payload_2 = encode_geosite_dat([rs_a, rs_b])
    assert payload_1 == payload_2

    decoded = decode_geosite_dat(payload_1)
    assert set(decoded.keys()) == {"apple", "bank"}

    apple_rules = decoded["apple"]
    assert DomainRule(DomainType.SUFFIX, "apple.com") in apple_rules
    assert DomainRule(DomainType.SUFFIX, "icloud.com.cn", frozenset({"cn"})) in apple_rules
    assert DomainRule(DomainType.REGEX, r"^smp-device[0-9]+\.apple\.com$", frozenset({"cn", "ads"})) in apple_rules

    bank_rules = decoded["bank"]
    assert DomainRule(DomainType.REGEX, r"^laohu.\.com$") in bank_rules
    assert DomainRule(DomainType.KEYWORD, "ibkr") in bank_rules


def test_decode_malformed_geosite_raises() -> None:
    with pytest.raises(ValueError, match=r"Failed to decode geosite\.dat"):
        decode_geosite_dat(b"\xff\xff\xff\x01\x02")
