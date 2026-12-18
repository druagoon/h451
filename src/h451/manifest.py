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
    QUANTUMULTX = "quantumultx"


class RuleListFormat(StrEnum):
    """Supported external rule-list text formats."""

    CLASH_YAML = "clash-yaml"
    QX_LIST = "qx-list"
    SURGE_LIST = "surge-list"
    SURGE_DOMAINSET = "surge-domainset"
    DOMAIN_TEXT = "domain-text"


class GeositeSourceConfig(BaseModel):
    """Upstream `geosite.dat` binary database source."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["geosite-dat"]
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
    GeositeSourceConfig | RuleListSourceConfig,
    Field(discriminator="type"),
]


class DefaultsConfig(BaseModel):
    """Global manifest defaults."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1)
    targets: list[TargetName] = Field(default_factory=lambda: [TargetName.GEOSITE, TargetName.QUANTUMULTX])


class GeositeTargetConfig(BaseModel):
    """Configuration for the `geosite.dat` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output: Path = Path("geosite.dat")


class QuantumultXTargetConfig(BaseModel):
    """Configuration for the Quantumult X `.list` emitter."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    output_dir: Path = Path("quantumultx")


class TargetsConfig(BaseModel):
    """Target output configurations."""

    model_config = ConfigDict(extra="forbid")

    geosite: GeositeTargetConfig = Field(default_factory=GeositeTargetConfig)
    quantumultx: QuantumultXTargetConfig = Field(default_factory=QuantumultXTargetConfig)


class RuleSetConfig(BaseModel):
    """Declarative specification for one logical rule set."""

    model_config = ConfigDict(extra="forbid")

    upstream: list[str] = Field(default_factory=list)
    external: list[str] = Field(default_factory=list)
    local: list[Path] = Field(default_factory=list)
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    attrs: list[str] = Field(default_factory=list)
    attr_policies: dict[str, str] = Field(default_factory=dict)
    policy: str | None = None
    targets: list[TargetName] | None = None


class ManifestConfig(BaseModel):
    """Root `manifest.yaml` schema."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    sources: dict[str, SourceConfig]
    defaults: DefaultsConfig
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    rulesets: dict[str, RuleSetConfig]

    @model_validator(mode="after")
    def _validate_references_and_graph(self) -> ManifestConfig:
        """Validate cross-references, source types, and acyclic includes."""
        default_source = self.sources.get(self.defaults.source)
        if not isinstance(default_source, GeositeSourceConfig):
            raise ValueError(f"defaults.source '{self.defaults.source}' must reference a 'geosite-dat' source")

        if not self.rulesets:
            raise ValueError("manifest must define at least one ruleset")

        for name, ruleset in self.rulesets.items():
            if not name or name != name.lower():
                raise ValueError(f"Ruleset key '{name}' must be lowercase")
            if not (ruleset.upstream or ruleset.external or ruleset.local or ruleset.include):
                raise ValueError(f"Ruleset '{name}' must define at least one of upstream, external, local, or include")

            for ext_name in ruleset.external:
                ext_src = self.sources.get(ext_name)
                if not isinstance(ext_src, RuleListSourceConfig):
                    raise ValueError(f"Ruleset '{name}' external '{ext_name}' must reference a 'rule-list' source")

            for upstream_ref in ruleset.upstream:
                if ":" in upstream_ref:
                    src_name, tag = upstream_ref.split(":", 1)
                    if not tag.strip():
                        raise ValueError(f"Ruleset '{name}' has empty tag in upstream '{upstream_ref}'")
                    src = self.sources.get(src_name)
                    if not isinstance(src, GeositeSourceConfig):
                        raise ValueError(
                            f"Ruleset '{name}' upstream '{upstream_ref}' references unknown or non-geosite source '{src_name}'"
                        )

            for inc in ruleset.include:
                if inc not in self.rulesets:
                    raise ValueError(f"Ruleset '{name}' includes undefined ruleset '{inc}'")

            declared_attrs = {attr.strip().lower() for attr in ruleset.attrs}
            for attr_key in ruleset.attr_policies:
                if attr_key.strip().lower() not in declared_attrs:
                    raise ValueError(f"Ruleset '{name}' attr_policies key '{attr_key}' is not listed in attrs")

        self._detect_include_cycles()
        return self

    def _detect_include_cycles(self) -> None:
        """Detect cycles in ruleset `include` references."""
        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(node: str, trail: list[str]) -> None:
            if node in visited:
                return
            if node in visiting:
                cycle = " -> ".join([*trail, node])
                raise ValueError(f"Cycle detected in ruleset include graph: {cycle}")
            visiting.add(node)
            for dep in self.rulesets[node].include:
                dfs(dep, [*trail, node])
            visiting.remove(node)
            visited.add(node)

        for key in self.rulesets:
            dfs(key, [])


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
