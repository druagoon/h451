"""V2Ray/Mihomo `geosite.dat` Protobuf encoder and decoder without `protoc`."""

from __future__ import annotations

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
    DomainRule,
    DomainRuleSet,
    DomainType,
    normalize_rule,
    wildcard_to_regex,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

_PROTO_FILENAME = "v2ray/routercommon.proto"
_PROTO_PACKAGE = "v2ray.core.app.router.routercommon"

_DOMAIN_TYPE_PLAIN = 0
_DOMAIN_TYPE_REGEX = 1
_DOMAIN_TYPE_ROOT_DOMAIN = 2
_DOMAIN_TYPE_FULL = 3

_PROTO_TO_IR_KIND: dict[int, DomainType] = {
    _DOMAIN_TYPE_PLAIN: DomainType.KEYWORD,
    _DOMAIN_TYPE_REGEX: DomainType.REGEX,
    _DOMAIN_TYPE_ROOT_DOMAIN: DomainType.SUFFIX,
    _DOMAIN_TYPE_FULL: DomainType.FULL,
}

_IR_TO_PROTO_KIND: dict[DomainType, int] = {
    DomainType.KEYWORD: _DOMAIN_TYPE_PLAIN,
    DomainType.REGEX: _DOMAIN_TYPE_REGEX,
    DomainType.SUFFIX: _DOMAIN_TYPE_ROOT_DOMAIN,
    DomainType.FULL: _DOMAIN_TYPE_FULL,
}


class _ProtoBundle:
    """Cached dynamically generated protobuf message classes."""

    def __init__(
        self,
        geosite_list_cls: type[Message],
        geosite_cls: type[Message],
        domain_cls: type[Message],
        attr_cls: type[Message],
    ) -> None:
        self.geosite_list_cls = geosite_list_cls
        self.geosite_cls = geosite_cls
        self.domain_cls = domain_cls
        self.attr_cls = attr_cls


@cache
def _get_proto_bundle() -> _ProtoBundle:
    """Build and cache dynamic V2Ray `geosite.dat` Protobuf message classes."""
    pb2: Any = descriptor_pb2
    field_desc = pb2.FieldDescriptorProto

    def make_field(
        name: str,
        number: int,
        field_type: int,
        label: int = field_desc.LABEL_OPTIONAL,
        *,
        type_name: str | None = None,
        oneof_index: int | None = None,
    ) -> Message:
        kwargs: dict[str, object] = {
            "name": name,
            "number": number,
            "label": label,
            "type": field_type,
        }
        if type_name is not None:
            kwargs["type_name"] = type_name
        if oneof_index is not None:
            kwargs["oneof_index"] = oneof_index
        proto: Message = field_desc(**kwargs)
        return proto

    domain_type_enum = pb2.EnumDescriptorProto(
        name="Type",
        value=[
            pb2.EnumValueDescriptorProto(name="Plain", number=_DOMAIN_TYPE_PLAIN),
            pb2.EnumValueDescriptorProto(name="Regex", number=_DOMAIN_TYPE_REGEX),
            pb2.EnumValueDescriptorProto(name="RootDomain", number=_DOMAIN_TYPE_ROOT_DOMAIN),
            pb2.EnumValueDescriptorProto(name="Full", number=_DOMAIN_TYPE_FULL),
        ],
    )

    attribute_msg = pb2.DescriptorProto(
        name="Attribute",
        field=[
            make_field("key", 1, field_desc.TYPE_STRING),
            make_field("bool_value", 2, field_desc.TYPE_BOOL, oneof_index=0),
            make_field("int_value", 3, field_desc.TYPE_INT64, oneof_index=0),
        ],
        oneof_decl=[pb2.OneofDescriptorProto(name="typed_value")],
    )

    domain_msg = pb2.DescriptorProto(
        name="Domain",
        field=[
            make_field(
                "type",
                1,
                field_desc.TYPE_ENUM,
                type_name=f".{_PROTO_PACKAGE}.Domain.Type",
            ),
            make_field("value", 2, field_desc.TYPE_STRING),
            make_field(
                "attribute",
                3,
                field_desc.TYPE_MESSAGE,
                field_desc.LABEL_REPEATED,
                type_name=f".{_PROTO_PACKAGE}.Domain.Attribute",
            ),
        ],
        enum_type=[domain_type_enum],
        nested_type=[attribute_msg],
    )

    geosite_msg = pb2.DescriptorProto(
        name="GeoSite",
        field=[
            make_field("country_code", 1, field_desc.TYPE_STRING),
            make_field(
                "domain",
                2,
                field_desc.TYPE_MESSAGE,
                field_desc.LABEL_REPEATED,
                type_name=f".{_PROTO_PACKAGE}.Domain",
            ),
            make_field("resource_hash", 3, field_desc.TYPE_BYTES),
            make_field("code", 4, field_desc.TYPE_STRING),
        ],
    )

    geosite_list_msg = pb2.DescriptorProto(
        name="GeoSiteList",
        field=[
            make_field(
                "entry",
                1,
                field_desc.TYPE_MESSAGE,
                field_desc.LABEL_REPEATED,
                type_name=f".{_PROTO_PACKAGE}.GeoSite",
            ),
        ],
    )

    file_proto = pb2.FileDescriptorProto(
        name=_PROTO_FILENAME,
        package=_PROTO_PACKAGE,
        syntax="proto3",
        message_type=[domain_msg, geosite_msg, geosite_list_msg],
    )

    pool_cls: Any = DescriptorPool
    pool: Any = pool_cls()
    pool.Add(file_proto)
    classes = GetMessageClassesForFiles([_PROTO_FILENAME], pool)
    return _ProtoBundle(
        geosite_list_cls=classes[f"{_PROTO_PACKAGE}.GeoSiteList"],
        geosite_cls=GetMessageClass(pool.FindMessageTypeByName(f"{_PROTO_PACKAGE}.GeoSite")),
        domain_cls=GetMessageClass(pool.FindMessageTypeByName(f"{_PROTO_PACKAGE}.Domain")),
        attr_cls=GetMessageClass(pool.FindMessageTypeByName(f"{_PROTO_PACKAGE}.Domain.Attribute")),
    )


def decode_geosite_dat(data: bytes) -> dict[str, tuple[DomainRule, ...]]:
    """Decode binary `geosite.dat` bytes into lowercase-keyed domain rules.

    Args:
        data: Raw serialized `GeoSiteList` protobuf bytes.

    Returns:
        Mapping from lowercase site tag (`country_code`) to normalized rules.

    Raises:
        ValueError: If the binary payload is malformed or contains unknown domain types.
    """
    bundle = _get_proto_bundle()
    geosite_list: Any = bundle.geosite_list_cls()
    try:
        geosite_list.ParseFromString(data)
    except DecodeError as err:
        raise ValueError(f"Failed to decode geosite.dat protobuf payload: {err}") from err

    result: dict[str, tuple[DomainRule, ...]] = {}
    for site in geosite_list.entry:
        tag = (site.country_code or site.code).strip().lower()
        if not tag:
            continue

        rules: list[DomainRule] = []
        for entry in site.domain:
            ir_kind = _PROTO_TO_IR_KIND.get(entry.type)
            if ir_kind is None:
                raise ValueError(f"Unsupported protobuf Domain.Type value {entry.type} in site '{tag}'")

            attrs: list[str] = []
            for attr in entry.attribute:
                key = attr.key.strip().lower()
                if not key:
                    continue
                oneof_set = attr.WhichOneof("typed_value")
                if oneof_set == "bool_value" and not attr.bool_value:
                    continue
                attrs.append(key)

            rules.append(normalize_rule(ir_kind, entry.value, attrs))

        result[tag] = tuple(rules)
    return result


def encode_geosite_dat(rulesets: Sequence[DomainRuleSet]) -> bytes:
    """Encode resolved rule sets into deterministic `geosite.dat` bytes.

    Wildcard rules are compiled into anchored RE2 regular expressions before
    serialization. The encoded payload is round-trip decoded to verify structural
    integrity prior to returning.

    Args:
        rulesets: Rule sets to include in the output `geosite.dat`.

    Returns:
        Serialized `GeoSiteList` protobuf bytes.
    """
    bundle = _get_proto_bundle()
    geosite_list: Any = bundle.geosite_list_cls()
    geosite_cls: Any = bundle.geosite_cls
    domain_cls: Any = bundle.domain_cls
    attr_cls: Any = bundle.attr_cls

    sorted_rulesets = sorted(rulesets, key=lambda rs: rs.name.upper())
    entry_list = geosite_list.entry

    for ruleset in sorted_rulesets:
        site_msg = geosite_cls(country_code=ruleset.name.upper())
        domain_list = site_msg.domain
        for rule in ruleset.rules:
            if rule.kind is DomainType.WILDCARD:
                proto_type = _DOMAIN_TYPE_REGEX
                proto_value = wildcard_to_regex(rule.value)
            else:
                proto_type = _IR_TO_PROTO_KIND[rule.kind]
                proto_value = rule.value

            attr_msgs = [attr_cls(key=attr, bool_value=True) for attr in sorted(rule.attrs)]
            domain_list.append(domain_cls(type=proto_type, value=proto_value, attribute=attr_msgs))
        entry_list.append(site_msg)

    payload = geosite_list.SerializeToString(deterministic=True)

    # Round-trip sanity check to catch any structural corruption before writing.
    decoded = decode_geosite_dat(payload)
    expected_tags = {rs.name.lower() for rs in sorted_rulesets}
    if set(decoded.keys()) != expected_tags:
        raise ValueError("Round-trip geosite.dat verification failed: tag mismatch")

    return bytes(payload)
