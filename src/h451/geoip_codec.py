"""V2Ray/Mihomo `geoip.dat` Protobuf encoder and decoder without `protoc`."""

from __future__ import annotations

import ipaddress
from functools import cache
from typing import (
    TYPE_CHECKING,
    Any,
)

from google.protobuf import descriptor_pb2
from google.protobuf.descriptor_pool import DescriptorPool
from google.protobuf.message import (
    DecodeError,
    Message,
)
from google.protobuf.message_factory import (
    GetMessageClass,
    GetMessageClassesForFiles,
)

from h451.ir import (
    IPRule,
    IPRuleSet,
    IPType,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

_PROTO_FILENAME = "v2ray/geoip_routercommon.proto"
_PROTO_PACKAGE = "v2ray.core.app.router.routercommon"


class _GeoipProtoBundle:
    """Cached dynamically generated protobuf message classes for `geoip.dat`."""

    def __init__(
        self,
        geoip_list_cls: type[Message],
        geoip_cls: type[Message],
        cidr_cls: type[Message],
    ) -> None:
        self.geoip_list_cls = geoip_list_cls
        self.geoip_cls = geoip_cls
        self.cidr_cls = cidr_cls


@cache
def _get_proto_bundle() -> _GeoipProtoBundle:
    """Build and cache dynamic V2Ray `geoip.dat` Protobuf message classes."""
    pb2: Any = descriptor_pb2
    field_desc = pb2.FieldDescriptorProto

    def make_field(
        name: str,
        number: int,
        field_type: int,
        label: int = field_desc.LABEL_OPTIONAL,
        *,
        type_name: str | None = None,
    ) -> Message:
        kwargs: dict[str, object] = {
            "name": name,
            "number": number,
            "label": label,
            "type": field_type,
        }
        if type_name is not None:
            kwargs["type_name"] = type_name
        proto: Message = field_desc(**kwargs)
        return proto

    cidr_msg = pb2.DescriptorProto(
        name="CIDR",
        field=[
            make_field("ip", 1, field_desc.TYPE_BYTES),
            make_field("prefix", 2, field_desc.TYPE_UINT32),
        ],
    )

    geoip_msg = pb2.DescriptorProto(
        name="GeoIP",
        field=[
            make_field("country_code", 1, field_desc.TYPE_STRING),
            make_field(
                "cidr",
                2,
                field_desc.TYPE_MESSAGE,
                field_desc.LABEL_REPEATED,
                type_name=f".{_PROTO_PACKAGE}.CIDR",
            ),
            make_field("reverse_match", 3, field_desc.TYPE_BOOL),
        ],
    )

    geoip_list_msg = pb2.DescriptorProto(
        name="GeoIPList",
        field=[
            make_field(
                "entry",
                1,
                field_desc.TYPE_MESSAGE,
                field_desc.LABEL_REPEATED,
                type_name=f".{_PROTO_PACKAGE}.GeoIP",
            ),
        ],
    )

    file_proto = pb2.FileDescriptorProto(
        name=_PROTO_FILENAME,
        package=_PROTO_PACKAGE,
        syntax="proto3",
        message_type=[cidr_msg, geoip_msg, geoip_list_msg],
    )

    pool_cls: Any = DescriptorPool
    pool: Any = pool_cls()
    pool.Add(file_proto)
    classes = GetMessageClassesForFiles([_PROTO_FILENAME], pool)
    return _GeoipProtoBundle(
        geoip_list_cls=classes[f"{_PROTO_PACKAGE}.GeoIPList"],
        geoip_cls=GetMessageClass(pool.FindMessageTypeByName(f"{_PROTO_PACKAGE}.GeoIP")),
        cidr_cls=GetMessageClass(pool.FindMessageTypeByName(f"{_PROTO_PACKAGE}.CIDR")),
    )


def decode_geoip_dat(data: bytes) -> dict[str, tuple[IPRule, ...]]:
    """Decode binary `geoip.dat` bytes into lowercase-keyed IP CIDR rules.

    Args:
        data: Raw serialized `GeoIPList` protobuf bytes.

    Returns:
        Mapping from lowercase country/category tag to normalized `IPRule` entries.

    Raises:
        ValueError: If the binary payload is malformed or contains invalid CIDRs.
    """
    bundle = _get_proto_bundle()
    geoip_list: Any = bundle.geoip_list_cls()
    try:
        geoip_list.ParseFromString(data)
    except DecodeError as err:
        raise ValueError(f"Failed to decode geoip.dat protobuf payload: {err}") from err

    result: dict[str, tuple[IPRule, ...]] = {}
    for entry in geoip_list.entry:
        tag = entry.country_code.strip().lower()
        if not tag:
            continue

        rules: list[IPRule] = []
        for cidr in entry.cidr:
            ip_bytes = bytes(cidr.ip)
            prefix = int(cidr.prefix)
            if len(ip_bytes) == 4:
                if not (0 <= prefix <= 32):
                    raise ValueError(f"Invalid IPv4 prefix length {prefix} in geoip tag '{tag}'")
                addr_v4 = ipaddress.IPv4Address(ip_bytes)
                net_v4 = ipaddress.IPv4Network((addr_v4, prefix), strict=False)
                rules.append(IPRule(kind=IPType.CIDR4, value=str(net_v4)))
            elif len(ip_bytes) == 16:
                if not (0 <= prefix <= 128):
                    raise ValueError(f"Invalid IPv6 prefix length {prefix} in geoip tag '{tag}'")
                addr_v6 = ipaddress.IPv6Address(ip_bytes)
                net_v6 = ipaddress.IPv6Network((addr_v6, prefix), strict=False)
                rules.append(IPRule(kind=IPType.CIDR6, value=str(net_v6)))
            else:
                raise ValueError(f"Invalid CIDR IP byte length {len(ip_bytes)} in geoip tag '{tag}'")

        result[tag] = tuple(rules)
    return result


def encode_geoip_dat(rulesets: Sequence[IPRuleSet]) -> tuple[bytes, dict[str, tuple[str, ...]]]:
    """Encode resolved IP rule sets into deterministic `geoip.dat` bytes.

    ASN rules are skipped because V2Ray `geoip.dat` stores only IPv4/IPv6 CIDR
    blocks, and skipped ASN values are returned per ruleset name.

    Args:
        rulesets: IP rule sets to include in the output `geoip.dat`.

    Returns:
        Tuple of `(serialized_bytes, skipped_asn_by_ruleset)`.
    """
    bundle = _get_proto_bundle()
    geoip_list: Any = bundle.geoip_list_cls()
    geoip_cls: Any = bundle.geoip_cls
    cidr_cls: Any = bundle.cidr_cls

    sorted_rulesets = sorted(rulesets, key=lambda rs: rs.name.upper())
    entry_list = geoip_list.entry
    skipped_asn: dict[str, tuple[str, ...]] = {}
    expected_tags: set[str] = set()

    for ruleset in sorted_rulesets:
        cidr_msgs: list[Message] = []
        skipped: list[str] = []
        for rule in ruleset.rules:
            if rule.kind is IPType.ASN:
                skipped.append(rule.value)
                continue
            net = ipaddress.ip_network(rule.value, strict=True)
            cidr_msgs.append(cidr_cls(ip=net.network_address.packed, prefix=net.prefixlen))

        if skipped:
            skipped_asn[ruleset.name] = tuple(skipped)
        if not cidr_msgs:
            continue

        expected_tags.add(ruleset.name.lower())
        entry_list.append(geoip_cls(country_code=ruleset.name.upper(), cidr=cidr_msgs))

    payload = geoip_list.SerializeToString(deterministic=True)

    # Round-trip sanity check to catch any structural corruption before writing.
    decoded = decode_geoip_dat(payload)
    if set(decoded.keys()) != expected_tags:
        raise ValueError("Round-trip geoip.dat verification failed: tag mismatch")

    return bytes(payload), skipped_asn
