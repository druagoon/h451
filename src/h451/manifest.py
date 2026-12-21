"""Manifest schema and validation powered by Pydantic v2."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import (
    Annotated,
    Literal,
)

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)


class TargetName(StrEnum):
    """Supported build output targets."""

    GEOSITE = "geosite"
    GEOIP = "geoip"
    QUANTUMULTX = "quantumultx"
    CLASH = "clash"


DomainTarget = Literal[TargetName.GEOSITE, TargetName.QUANTUMULTX]
IPTarget = Literal[TargetName.GEOIP, TargetName.QUANTUMULTX]


class RuleListFormat(StrEnum):
    """Supported external rule-list text formats."""

    CLASH_YAML = "clash-yaml"
    QX_LIST = "qx-list"
    SURGE_LIST = "surge-list"
    SURGE_DOMAINSET = "surge-domainset"
    DOMAIN_TEXT = "domain-text"
    IP_TEXT = "ip-text"


class GeositeSourceConfig(BaseModel):
    """Upstream `geosite.dat` binary database source."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["geosite-dat"]
    url: str = Field(min_length=1)
    sha256_url: str | None = None
    aliases: dict[str, str] = Field(default_factory=dict)


class GeoipSourceConfig(BaseModel):
    """Upstream `geoip.dat` binary database source."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["geoip-dat"]
    url: str = Field(min_length=1)
    sha256_url: str | None = None
    aliases: dict[str, str] = Field(default_factory=dict)


class RuleListSourceConfig(BaseModel):
    """External text/YAML rule-list source."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["rule-list"]
    format: RuleListFormat
    url: str = Field(min_length=1)
    sha256_url: str | None = None


SourceConfig = Annotated[
    GeositeSourceConfig | GeoipSourceConfig | RuleListSourceConfig,
    Field(discriminator="type"),
]


def _default_domain_targets() -> list[DomainTarget]:
    return [TargetName.GEOSITE, TargetName.QUANTUMULTX]


def _default_ip_targets() -> list[IPTarget]:
    return [TargetName.GEOIP, TargetName.QUANTUMULTX]


class DomainDefaultsConfig(BaseModel):
    """Default settings for entries in the `domains` section."""

    model_config = ConfigDict(extra="forbid")

    upstream_source: Annotated[str, Field(min_length=1)] | None = None
    targets: list[DomainTarget] = Field(default_factory=_default_domain_targets)


class IPDefaultsConfig(BaseModel):
    """Default settings for entries in the `ips` section."""

    model_config = ConfigDict(extra="forbid")

    upstream_source: Annotated[str, Field(min_length=1)] | None = None
    targets: list[IPTarget] = Field(default_factory=_default_ip_targets)


class DefaultsConfig(BaseModel):
    """Global manifest defaults grouped by rule layer."""

    model_config = ConfigDict(extra="forbid")

    domains: DomainDefaultsConfig = Field(default_factory=DomainDefaultsConfig)
    ips: IPDefaultsConfig = Field(default_factory=IPDefaultsConfig)


class GeositeTargetConfig(BaseModel):
    """Configuration for the `geosite.dat` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output: Path = Path("geosite.dat")


class GeoipTargetConfig(BaseModel):
    """Configuration for the `geoip.dat` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output: Path = Path("geoip.dat")


class QuantumultXTargetConfig(BaseModel):
    """Configuration for the Quantumult X `.list` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output_dir: Path = Path("quantumultx")
    ip_subdir: Path = Path("ip")


class ClashTargetConfig(BaseModel):
    """Configuration for the Mihomo classical extra `.yaml` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output_dir: Path = Path("clash")


class TargetsConfig(BaseModel):
    """Target output configurations."""

    model_config = ConfigDict(extra="forbid")

    geosite: GeositeTargetConfig = Field(default_factory=GeositeTargetConfig)
    geoip: GeoipTargetConfig = Field(default_factory=GeoipTargetConfig)
    quantumultx: QuantumultXTargetConfig = Field(default_factory=QuantumultXTargetConfig)
    clash: ClashTargetConfig = Field(default_factory=ClashTargetConfig)


class DomainRuleSetConfig(BaseModel):
    """Declarative specification for one logical domain rule set."""

    model_config = ConfigDict(extra="forbid")

    upstream: list[str] = Field(default_factory=list)
    external: list[str] = Field(default_factory=list)
    local: list[Path] = Field(default_factory=list)
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    attrs: list[str] = Field(default_factory=list)
    attr_policies: dict[str, str] = Field(default_factory=dict)
    policy: str | None = None
    targets: list[DomainTarget] | None = None


class IPRuleSetConfig(BaseModel):
    """Declarative specification for one logical IP/ASN rule set."""

    model_config = ConfigDict(extra="forbid")

    upstream: list[str] = Field(default_factory=list)
    external: list[str] = Field(default_factory=list)
    local: list[Path] = Field(default_factory=list)
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    policy: str | None = None
    targets: list[IPTarget] | None = None


class ClashExtraRuleSetConfig(BaseModel):
    """Declarative specification for one Mihomo classical extra rule set."""

    model_config = ConfigDict(extra="forbid")

    local: list[Path] = Field(default_factory=list)
    include: list[str] = Field(default_factory=list)


class ExtrasConfig(BaseModel):
    """Client-specific extra rule sets outside cross-client domain/IP IR."""

    model_config = ConfigDict(extra="forbid")

    clash: dict[str, ClashExtraRuleSetConfig] = Field(default_factory=dict)


def _detect_include_cycles(section: str, includes_by_name: dict[str, list[str]]) -> None:
    """Detect cycles in ruleset `include` references within a section."""
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str, trail: list[str]) -> None:
        if node in visited:
            return
        if node in visiting:
            cycle = " -> ".join([*trail, node])
            raise ValueError(f"Cycle detected in {section} include graph: {cycle}")
        visiting.add(node)
        for dep in includes_by_name[node]:
            dfs(dep, [*trail, node])
        visiting.remove(node)
        visited.add(node)

    for key in includes_by_name:
        dfs(key, [])


class ManifestConfig(BaseModel):
    """Root `manifest.yaml` schema."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    sources: dict[str, SourceConfig]
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    domains: dict[str, DomainRuleSetConfig]
    ips: dict[str, IPRuleSetConfig] = Field(default_factory=dict)
    extras: ExtrasConfig = Field(default_factory=ExtrasConfig)

    @model_validator(mode="after")
    def _validate_references_and_graph(self) -> ManifestConfig:
        """Validate cross-references, source types, and acyclic includes."""
        if self.defaults.domains.upstream_source is not None:
            default_geosite = self.sources.get(self.defaults.domains.upstream_source)
            if not isinstance(default_geosite, GeositeSourceConfig):
                raise ValueError(
                    f"defaults.domains.upstream_source '{self.defaults.domains.upstream_source}' "
                    "must reference a 'geosite-dat' source"
                )

        if self.defaults.ips.upstream_source is not None:
            default_geoip = self.sources.get(self.defaults.ips.upstream_source)
            if not isinstance(default_geoip, GeoipSourceConfig):
                raise ValueError(
                    f"defaults.ips.upstream_source '{self.defaults.ips.upstream_source}' "
                    "must reference a 'geoip-dat' source"
                )

        if not (self.domains or self.ips or self.extras.clash):
            raise ValueError("manifest must define at least one ruleset in domains, ips, or extras.clash")

        self._validate_domains()
        self._validate_ips()
        self._validate_clash_extras()
        return self

    def _validate_domains(self) -> None:
        for name, ruleset in self.domains.items():
            if not name or name != name.lower():
                raise ValueError(f"Domain ruleset key '{name}' must be lowercase")
            if not (ruleset.upstream or ruleset.external or ruleset.local or ruleset.include):
                raise ValueError(
                    f"Domain ruleset '{name}' must define at least one of upstream, external, local, or include"
                )

            for ext_name in ruleset.external:
                ext_src = self.sources.get(ext_name)
                if not isinstance(ext_src, RuleListSourceConfig):
                    raise ValueError(
                        f"Domain ruleset '{name}' external '{ext_name}' must reference a 'rule-list' source"
                    )

            for upstream_ref in ruleset.upstream:
                if ":" in upstream_ref:
                    src_name, tag = upstream_ref.split(":", 1)
                    if not tag.strip():
                        raise ValueError(f"Domain ruleset '{name}' has empty tag in upstream '{upstream_ref}'")
                    src = self.sources.get(src_name)
                    if not isinstance(src, GeositeSourceConfig):
                        raise ValueError(
                            f"Domain ruleset '{name}' upstream '{upstream_ref}' references unknown or non-geosite source '{src_name}'"
                        )
                elif self.defaults.domains.upstream_source is None:
                    raise ValueError(
                        f"Domain ruleset '{name}' upstream '{upstream_ref}' "
                        "requires defaults.domains.upstream_source to be configured"
                    )

            for inc in ruleset.include:
                if inc not in self.domains:
                    raise ValueError(f"Domain ruleset '{name}' includes undefined domain ruleset '{inc}'")

            declared_attrs = {attr.strip().lower() for attr in ruleset.attrs}
            for attr_key in ruleset.attr_policies:
                if attr_key.strip().lower() not in declared_attrs:
                    raise ValueError(f"Domain ruleset '{name}' attr_policies key '{attr_key}' is not listed in attrs")

        _detect_include_cycles("domains", {k: v.include for k, v in self.domains.items()})

    def _validate_ips(self) -> None:
        for name, ruleset in self.ips.items():
            if not name or name != name.lower():
                raise ValueError(f"IP ruleset key '{name}' must be lowercase")
            if not (ruleset.upstream or ruleset.external or ruleset.local or ruleset.include):
                raise ValueError(
                    f"IP ruleset '{name}' must define at least one of upstream, external, local, or include"
                )

            for ext_name in ruleset.external:
                ext_src = self.sources.get(ext_name)
                if not isinstance(ext_src, RuleListSourceConfig):
                    raise ValueError(f"IP ruleset '{name}' external '{ext_name}' must reference a 'rule-list' source")

            for upstream_ref in ruleset.upstream:
                if ":" in upstream_ref:
                    src_name, tag = upstream_ref.split(":", 1)
                    if not tag.strip():
                        raise ValueError(f"IP ruleset '{name}' has empty tag in upstream '{upstream_ref}'")
                    src = self.sources.get(src_name)
                    if not isinstance(src, GeoipSourceConfig):
                        raise ValueError(
                            f"IP ruleset '{name}' upstream '{upstream_ref}' references unknown or non-geoip source '{src_name}'"
                        )
                elif self.defaults.ips.upstream_source is None:
                    raise ValueError(
                        f"IP ruleset '{name}' upstream '{upstream_ref}' "
                        "requires defaults.ips.upstream_source to be configured"
                    )

            for inc in ruleset.include:
                if inc not in self.ips:
                    raise ValueError(f"IP ruleset '{name}' includes undefined IP ruleset '{inc}'")

        _detect_include_cycles("ips", {k: v.include for k, v in self.ips.items()})

    def _validate_clash_extras(self) -> None:
        for name, ruleset in self.extras.clash.items():
            if not name or name != name.lower():
                raise ValueError(f"Clash extra ruleset key '{name}' must be lowercase")
            if not (ruleset.local or ruleset.include):
                raise ValueError(f"Clash extra ruleset '{name}' must define at least one of local or include")
            for inc in ruleset.include:
                if inc not in self.extras.clash:
                    raise ValueError(f"Clash extra ruleset '{name}' includes undefined clash extra '{inc}'")

        _detect_include_cycles("extras.clash", {k: v.include for k, v in self.extras.clash.items()})


def load_manifest(manifest_path: Path) -> ManifestConfig:
    """Load and validate `manifest.yaml`.

    Args:
        manifest_path: Path to the manifest YAML file.

    Returns:
        Validated `ManifestConfig`.

    Raises:
        FileNotFoundError: If `manifest_path` does not exist.
        ValueError: If YAML parsing or schema validation fails.
    """
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")

    raw_data: object = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise ValueError(f"Manifest root must be a YAML mapping in {manifest_path}")

    return ManifestConfig.model_validate(raw_data)
