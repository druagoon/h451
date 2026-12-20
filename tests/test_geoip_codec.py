from __future__ import annotations

import pytest

from h451.geoip_codec import (
    decode_geoip_dat,
    encode_geoip_dat,
)
from h451.ir import (
    IPRule,
    IPRuleSet,
    IPType,
)


def test_geoip_round_trip_deterministic_and_skips_asn() -> None:
    rs_b = IPRuleSet(
        name="telegram",
        policy="Telegram",
        rules=(
            IPRule(IPType.CIDR4, "91.108.4.0/22"),
            IPRule(IPType.CIDR6, "2001:b28:f23d::/48"),
            IPRule(IPType.ASN, "62041"),
        ),
    )
    rs_a = IPRuleSet(
        name="broker",
        policy="Broker",
        rules=(IPRule(IPType.CIDR4, "43.153.233.0/24"),),
    )
    rs_asn_only = IPRuleSet(
        name="asnonly",
        policy="ASNOnly",
        rules=(IPRule(IPType.ASN, "13335"),),
    )

    payload_1, skipped_1 = encode_geoip_dat([rs_b, rs_a, rs_asn_only])
    payload_2, skipped_2 = encode_geoip_dat([rs_asn_only, rs_a, rs_b])
    assert payload_1 == payload_2
    assert skipped_1 == skipped_2 == {"telegram": ("62041",), "asnonly": ("13335",)}

    decoded = decode_geoip_dat(payload_1)
    assert set(decoded.keys()) == {"broker", "telegram"}
    assert decoded["broker"] == (IPRule(IPType.CIDR4, "43.153.233.0/24"),)
    assert decoded["telegram"] == (
        IPRule(IPType.CIDR4, "91.108.4.0/22"),
        IPRule(IPType.CIDR6, "2001:b28:f23d::/48"),
    )


def test_decode_malformed_geoip_raises() -> None:
    with pytest.raises(ValueError, match=r"Failed to decode geoip\.dat"):
        decode_geoip_dat(b"\xff\xff\xff\x01\x02")
