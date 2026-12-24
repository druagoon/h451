"""End-to-end validation, compilation, and reporting pipeline."""

from __future__ import annotations

import hashlib
import json
from dataclasses import (
    dataclass,
    field,
)
from typing import (
    TYPE_CHECKING,
    Literal,
)

from h451.emitters.clash import ClashExtraEmitter
from h451.emitters.geoip_dat import GeoipDatEmitter
from h451.emitters.geosite_dat import GeositeDatEmitter
from h451.emitters.quantumultx import QuantumultXEmitter
from h451.fetcher import fetch_source
from h451.geoip_codec import decode_geoip_dat
from h451.geosite_codec import decode_geosite_dat
from h451.ir import (
    ClashExtraRuleSet,
    DomainRule,
    DomainRuleSet,
    DomainType,
    IPRule,
    IPRuleSet,
    IPType,
    apply_exclusions,
    apply_ip_exclusions,
    deduplicate_and_collapse_ips,
    deduplicate_and_prune,
)
from h451.manifest import (
    GeoipSourceConfig,
    GeositeSourceConfig,
    ManifestConfig,
    RuleListSourceConfig,
    TargetName,
    load_manifest,
)
from h451.sources.dsl import (
    ParsedDSL,
    load_dsl_file,
    parse_ip_spec,
    parse_rule_spec,
)
from h451.sources.rule_list import (
    ParsedRuleList,
    parse_rule_list,
)

if TYPE_CHECKING:
    from pathlib import Path

    from h451.emitters import EmitResult


@dataclass(slots=True, frozen=True)
class BuildSummary:
    """Result summary returned by `build_project`."""

    content_hash: str
    domains: tuple[DomainRuleSet, ...]
    ips: tuple[IPRuleSet, ...]
    clash_extras: tuple[ClashExtraRuleSet, ...]
    emit_results: dict[TargetName, EmitResult]
    source_hashes: dict[str, str] = field(default_factory=dict)
    skipped_external_rules: dict[str, dict[str, int]] = field(default_factory=dict)
    metadata_path: Path | None = None
    report_path: Path | None = None


def _resolve_local_path(manifest_path: Path, rel_or_abs: Path) -> Path:
    """Resolve a path relative to the manifest directory unless absolute."""
    if rel_or_abs.is_absolute():
        return rel_or_abs.resolve()
    return (manifest_path.resolve().parent / rel_or_abs).resolve()


def _split_upstream_ref(ref: str, default_source: str) -> tuple[str, str, str | None]:
    """Parse `[source:]tag[@attr]` into `(source_name, tag, attr)`."""
    if ":" in ref:
        source_name, tag_part = ref.split(":", 1)
    else:
        source_name, tag_part = default_source, ref

    if "@" in tag_part:
        tag, attr = tag_part.split("@", 1)
        return source_name.strip(), tag.strip().lower(), attr.strip().lower()
    return source_name.strip(), tag_part.strip().lower(), None


def _has_any_dsl_entries(parsed: ParsedDSL) -> bool:
    return bool(parsed.domains or parsed.domain_excludes or parsed.ips or parsed.ip_excludes or parsed.clash_extras)


def _format_rel_path(manifest_path: Path, path: Path) -> str:
    manifest_dir = manifest_path.resolve().parent
    try:
        return path.relative_to(manifest_dir).as_posix()
    except ValueError:
        return path.as_posix()


def _validate_and_cache_local_files(
    manifest_path: Path,
    manifest: ManifestConfig,
) -> dict[Path, ParsedDSL]:
    """Parse all referenced local DSL files once and verify cross-section completeness."""
    parsed_cache: dict[Path, ParsedDSL] = {}
    domain_refs: set[Path] = set()
    ip_refs: set[Path] = set()
    clash_refs: set[Path] = set()

    def load_cached(raw_path: Path) -> tuple[Path, ParsedDSL]:
        resolved = _resolve_local_path(manifest_path, raw_path)
        if resolved not in parsed_cache:
            parsed_cache[resolved] = load_dsl_file(resolved)
        return resolved, parsed_cache[resolved]

    for name, cfg in manifest.domains.items():
        for local_path in cfg.local:
            resolved, parsed = load_cached(local_path)
            domain_refs.add(resolved)
            if not (parsed.domains or parsed.domain_excludes):
                raise ValueError(
                    f"Domain ruleset '{name}' references '{_format_rel_path(manifest_path, resolved)}' "
                    "which contains no domain rules or exclusions"
                )

    for name, cfg in manifest.ips.items():
        for local_path in cfg.local:
            resolved, parsed = load_cached(local_path)
            ip_refs.add(resolved)
            if not (parsed.ips or parsed.ip_excludes):
                raise ValueError(
                    f"IP ruleset '{name}' references '{_format_rel_path(manifest_path, resolved)}' "
                    "which contains no IP/ASN rules or exclusions"
                )

    for name, cfg in manifest.extras.clash.items():
        for local_path in cfg.local:
            resolved, parsed = load_cached(local_path)
            clash_refs.add(resolved)
            if not parsed.clash_extras:
                raise ValueError(
                    f"Clash extra ruleset '{name}' references '{_format_rel_path(manifest_path, resolved)}' "
                    "which contains no 'clash:' extra rules"
                )

    for path, parsed in sorted(parsed_cache.items()):
        rel = _format_rel_path(manifest_path, path)
        if (parsed.domains or parsed.domain_excludes) and path not in domain_refs:
            raise ValueError(f"Local file '{rel}' contains domain rules but is not referenced by any 'domains' ruleset")
        if (parsed.ips or parsed.ip_excludes) and path not in ip_refs:
            raise ValueError(f"Local file '{rel}' contains IP/ASN rules but is not referenced by any 'ips' ruleset")
        if parsed.clash_extras and path not in clash_refs:
            raise ValueError(
                f"Local file '{rel}' contains 'clash:' rules but is not referenced by any 'extras.clash' ruleset"
            )

    custom_dir = manifest_path.resolve().parent / "rules" / "custom"
    if custom_dir.is_dir():
        unreferenced: list[str] = []
        for candidate in sorted(custom_dir.rglob("*.txt")):
            resolved_candidate = candidate.resolve()
            if resolved_candidate in parsed_cache:
                continue
            parsed = load_dsl_file(resolved_candidate)
            if _has_any_dsl_entries(parsed):
                unreferenced.append(_format_rel_path(manifest_path, resolved_candidate))
        if unreferenced:
            joined = ", ".join(unreferenced)
            raise ValueError(f"Unreferenced local rule file(s) with active rules under rules/custom/: {joined}")

    return parsed_cache


def validate_project(manifest_path: Path) -> ManifestConfig:
    """Validate `manifest.yaml` and all local DSL files offline.

    Args:
        manifest_path: Path to `manifest.yaml`.

    Returns:
        Validated `ManifestConfig`.

    Raises:
        FileNotFoundError: If the manifest or any referenced local file is missing.
        ValueError: If schema, DSL, exclusion, completeness, or RE2 regex validation fails.
    """
    manifest = load_manifest(manifest_path)
    _ = _validate_and_cache_local_files(manifest_path, manifest)

    for name, cfg in manifest.domains.items():
        for excl_spec in cfg.exclude:
            try:
                _ = parse_rule_spec(excl_spec, allow_attrs=False)
            except ValueError as err:
                raise ValueError(f"Invalid exclude '{excl_spec}' in domain ruleset '{name}': {err}") from err

        default_domain_source = manifest.defaults.domains.upstream_source or ""
        for upstream_ref in cfg.upstream:
            _, tag, attr = _split_upstream_ref(upstream_ref, default_domain_source)
            if not tag:
                raise ValueError(f"Empty upstream tag in '{upstream_ref}' for domain ruleset '{name}'")
            if attr is not None and not attr:
                raise ValueError(f"Empty attribute filter in '{upstream_ref}' for domain ruleset '{name}'")

    for name, cfg in manifest.ips.items():
        for excl_spec in cfg.exclude:
            try:
                _ = parse_ip_spec(excl_spec)
            except ValueError as err:
                raise ValueError(f"Invalid exclude '{excl_spec}' in IP ruleset '{name}': {err}") from err

        default_ip_source = manifest.defaults.ips.upstream_source or ""
        for upstream_ref in cfg.upstream:
            _, tag, attr = _split_upstream_ref(upstream_ref, default_ip_source)
            if not tag:
                raise ValueError(f"Empty upstream tag in '{upstream_ref}' for IP ruleset '{name}'")
            if attr is not None:
                raise ValueError(f"Attribute filters ('@{attr}') are not supported in IP upstream '{upstream_ref}'")

    return manifest


def _collect_referenced_sources(manifest: ManifestConfig) -> tuple[set[str], set[str], set[str]]:
    """Return `(geosite_sources, geoip_sources, external_rule_list_sources)` referenced by manifest."""
    geosite_sources: set[str] = set()
    geoip_sources: set[str] = set()
    external_sources: set[str] = set()

    default_domain_source = manifest.defaults.domains.upstream_source or ""
    for cfg in manifest.domains.values():
        for ref in cfg.upstream:
            src_name, _, _ = _split_upstream_ref(ref, default_domain_source)
            geosite_sources.add(src_name)
        external_sources.update(cfg.external)

    default_ip_source = manifest.defaults.ips.upstream_source or ""
    for cfg in manifest.ips.values():
        for ref in cfg.upstream:
            src_name, _, _ = _split_upstream_ref(ref, default_ip_source)
            geoip_sources.add(src_name)
        external_sources.update(cfg.external)

    return geosite_sources, geoip_sources, external_sources


def _render_report(
    manifest: ManifestConfig,
    domains: tuple[DomainRuleSet, ...],
    ips: tuple[IPRuleSet, ...],
    clash_extras: tuple[ClashExtraRuleSet, ...],
    emit_results: dict[TargetName, EmitResult],
    source_hashes: dict[str, str],
    skipped_external: dict[str, dict[str, int]],
    content_hash: str,
) -> str:
    """Render a concise Markdown build report."""
    lines: list[str] = [
        "# h451 Build Report",
        "",
    ]
    if manifest.defaults.domains.upstream_source is not None:
        lines.append(f"- Default domain upstream source: `{manifest.defaults.domains.upstream_source}`")
    if manifest.defaults.ips.upstream_source is not None:
        lines.append(f"- Default IP upstream source: `{manifest.defaults.ips.upstream_source}`")
    lines.extend(
        [
            f"- Aggregate artifact SHA256: `{content_hash}`",
            "",
            "## Sources",
            "",
            "| Source | SHA256 |",
            "| --- | --- |",
        ]
    )
    for name, digest in sorted(source_hashes.items()):
        lines.append(f"| `{name}` | `{digest[:16]}...` |")

    qx_result = emit_results.get(TargetName.QUANTUMULTX)
    geosite_result = emit_results.get(TargetName.GEOSITE)
    geoip_result = emit_results.get(TargetName.GEOIP)
    clash_result = emit_results.get(TargetName.CLASH)

    lines.extend(
        [
            "",
            "## Domain Rulesets",
            "",
            "| Ruleset | Policy | Total IR | Geosite | Quantumult X | QX Skipped Regex |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )

    for rs in domains:
        geo_count = str(geosite_result.counts_by_ruleset.get(rs.name, "-")) if geosite_result else "-"
        qx_count = str(qx_result.counts_by_ruleset.get(rs.name, "-")) if qx_result else "-"
        qx_skipped = len(qx_result.skipped_regex_by_ruleset.get(rs.name, ())) if qx_result else 0
        lines.append(f"| `{rs.name}` | `{rs.policy}` | {len(rs.rules)} | {geo_count} | {qx_count} | {qx_skipped} |")
        if qx_result is not None:
            for attr in rs.attrs:
                attr_key = f"{rs.name}@{attr.lower()}"
                attr_policy = rs.attr_policies.get(attr.lower(), rs.policy)
                attr_count = qx_result.counts_by_ruleset.get(attr_key, 0)
                attr_skipped = len(qx_result.skipped_regex_by_ruleset.get(attr_key, ()))
                lines.append(f"| `{attr_key}` | `{attr_policy}` | - | - | {attr_count} | {attr_skipped} |")

    if ips:
        lines.extend(
            [
                "",
                "## IP Rulesets",
                "",
                "| Ruleset | Policy | Total IR | GeoIP | Quantumult X | GeoIP Skipped ASN |",
                "| --- | --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for rs in ips:
            gi_count = str(geoip_result.counts_by_ruleset.get(rs.name, "-")) if geoip_result else "-"
            qx_count = str(qx_result.counts_by_ruleset.get(f"ip/{rs.name}", "-")) if qx_result else "-"
            gi_skipped = len(geoip_result.skipped_asn_by_ruleset.get(rs.name, ())) if geoip_result else 0
            lines.append(f"| `{rs.name}` | `{rs.policy}` | {len(rs.rules)} | {gi_count} | {qx_count} | {gi_skipped} |")

    if clash_extras:
        lines.extend(
            [
                "",
                "## Clash Extras",
                "",
                "| Ruleset | Rules | Output |",
                "| --- | ---: | --- |",
            ]
        )
        for rs in clash_extras:
            cnt = clash_result.counts_by_ruleset.get(rs.name, len(rs.rules)) if clash_result else len(rs.rules)
            rel_out = f"{manifest.targets.clash.output_dir.as_posix()}/{rs.name}.yaml"
            lines.append(f"| `{rs.name}` | {cnt} | `{rel_out}` |")

    if skipped_external:
        lines.extend(["", "## Skipped External Rules", ""])
        for src_name, counts in sorted(skipped_external.items()):
            summary = ", ".join(f"{rule_type}: {cnt}" for rule_type, cnt in sorted(counts.items()))
            lines.append(f"- `{src_name}`: {summary}")

    if qx_result and qx_result.skipped_regex_by_ruleset:
        lines.extend(["", "## Skipped Regex Rules in Quantumult X", ""])
        for label, patterns in sorted(qx_result.skipped_regex_by_ruleset.items()):
            preview = ", ".join(f"`{pat}`" for pat in patterns[:3])
            suffix = f" (and {len(patterns) - 3} more)" if len(patterns) > 3 else ""
            lines.append(f"- `{label}` ({len(patterns)}): {preview}{suffix}")

    if geoip_result and geoip_result.skipped_asn_by_ruleset:
        lines.extend(["", "## Skipped ASN Rules in GeoIP", ""])
        for label, asns in sorted(geoip_result.skipped_asn_by_ruleset.items()):
            preview = ", ".join(f"`AS{asn}`" for asn in asns[:5])
            suffix = f" (and {len(asns) - 5} more)" if len(asns) > 5 else ""
            lines.append(f"- `{label}` ({len(asns)}): {preview}{suffix}")

    return "\n".join(lines) + "\n"


def _compute_content_hash(output_dir: Path, emitted_files: list[Path]) -> tuple[str, dict[str, str]]:
    """Compute per-file and aggregate deterministic SHA256 digests."""
    file_hashes: dict[str, str] = {}
    for path in sorted(emitted_files, key=lambda item: item.relative_to(output_dir).as_posix()):
        rel = path.relative_to(output_dir).as_posix()
        file_hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()

    hasher = hashlib.sha256()
    for rel, digest in sorted(file_hashes.items()):
        hasher.update(f"{rel}:{digest}\n".encode())
    return hasher.hexdigest(), file_hashes


def build_project(
    manifest_path: Path,
    output_dir: Path,
    *,
    cache_dir: Path,
    offline: bool = False,
) -> BuildSummary:
    """Resolve all domain, IP, and extra rule sets and emit target outputs.

    Args:
        manifest_path: Path to `manifest.yaml`.
        output_dir: Directory where artifacts, metadata, and report are written.
        cache_dir: Directory for cached upstream downloads.
        offline: When `True`, require cached sources and skip network requests.

    Returns:
        `BuildSummary` with content hash, resolved rule sets, and emitter stats.

    Raises:
        ValueError: If any referenced upstream tag is missing or resolves empty.
    """
    manifest = validate_project(manifest_path)
    parsed_local = _validate_and_cache_local_files(manifest_path, manifest)
    geosite_names, geoip_names, ext_names = _collect_referenced_sources(manifest)

    source_hashes: dict[str, str] = {}
    decoded_geosites: dict[str, dict[str, tuple[DomainRule, ...]]] = {}
    decoded_geoips: dict[str, dict[str, tuple[IPRule, ...]]] = {}
    parsed_externals: dict[str, ParsedRuleList] = {}
    skipped_external: dict[str, dict[str, int]] = {}

    for src_name in sorted(geosite_names):
        src_cfg = manifest.sources[src_name]
        if not isinstance(src_cfg, GeositeSourceConfig):
            raise TypeError(f"Expected GeositeSourceConfig for '{src_name}'")
        fetched = fetch_source(src_cfg.url, cache_dir, sha256_url=src_cfg.sha256_url, offline=offline)
        source_hashes[src_name] = fetched.sha256
        decoded_geosites[src_name] = decode_geosite_dat(fetched.data)

    for src_name in sorted(geoip_names):
        src_cfg = manifest.sources[src_name]
        if not isinstance(src_cfg, GeoipSourceConfig):
            raise TypeError(f"Expected GeoipSourceConfig for '{src_name}'")
        fetched = fetch_source(src_cfg.url, cache_dir, sha256_url=src_cfg.sha256_url, offline=offline)
        source_hashes[src_name] = fetched.sha256
        decoded_geoips[src_name] = decode_geoip_dat(fetched.data)

    for src_name in sorted(ext_names):
        src_cfg = manifest.sources[src_name]
        if not isinstance(src_cfg, RuleListSourceConfig):
            raise TypeError(f"Expected RuleListSourceConfig for '{src_name}'")
        fetched = fetch_source(src_cfg.url, cache_dir, sha256_url=src_cfg.sha256_url, offline=offline)
        source_hashes[src_name] = fetched.sha256
        parsed = parse_rule_list(
            fetched.data.decode("utf-8"),
            src_cfg.format,
            source_name=src_name,
        )
        parsed_externals[src_name] = parsed
        if parsed.skipped_by_type:
            skipped_external[src_name] = parsed.skipped_by_type

    resolved_domain_cache: dict[str, DomainRuleSet] = {}

    def resolve_domain(name: str) -> DomainRuleSet:
        if name in resolved_domain_cache:
            return resolved_domain_cache[name]

        cfg = manifest.domains[name]
        collected: list[DomainRule] = []
        excludes: list[DomainRule] = [parse_rule_spec(spec, allow_attrs=False) for spec in cfg.exclude]

        for inc_name in cfg.include:
            collected.extend(resolve_domain(inc_name).rules)

        default_domain_source = manifest.defaults.domains.upstream_source or ""
        for upstream_ref in cfg.upstream:
            src_name, raw_tag, attr_filter = _split_upstream_ref(upstream_ref, default_domain_source)
            src_cfg = manifest.sources[src_name]
            if not isinstance(src_cfg, GeositeSourceConfig):
                raise TypeError(f"Expected GeositeSourceConfig for '{src_name}'")
            effective_tag = src_cfg.aliases.get(raw_tag, raw_tag).lower()
            upstream_map = decoded_geosites[src_name]
            if effective_tag not in upstream_map:
                raise ValueError(
                    f"Domain ruleset '{name}': upstream tag '{effective_tag}' not found in source '{src_name}'"
                )
            site_rules = upstream_map[effective_tag]
            if attr_filter is not None:
                filtered = [rule for rule in site_rules if attr_filter in rule.attrs]
                if not filtered:
                    raise ValueError(
                        f"Domain ruleset '{name}': upstream '{upstream_ref}' matched 0 rules in source '{src_name}'"
                    )
                collected.extend(filtered)
            else:
                collected.extend(site_rules)

        for ext_name in cfg.external:
            collected.extend(parsed_externals[ext_name].domains)

        for local_path in cfg.local:
            parsed_dsl = parsed_local[_resolve_local_path(manifest_path, local_path)]
            collected.extend(parsed_dsl.domains)
            excludes.extend(parsed_dsl.domain_excludes)

        final_rules = deduplicate_and_prune(apply_exclusions(collected, excludes))
        if not final_rules:
            raise ValueError(f"Domain ruleset '{name}' resolved to 0 rules")

        for attr in cfg.attrs:
            normalized_attr = attr.strip().lower()
            if not any(normalized_attr in rule.attrs for rule in final_rules):
                raise ValueError(
                    f"Domain ruleset '{name}' declares attr '{normalized_attr}' but 0 resolved rules carry @{normalized_attr}"
                )

        target_names = cfg.targets if cfg.targets is not None else manifest.defaults.domains.targets
        ruleset = DomainRuleSet(
            name=name,
            rules=final_rules,
            policy=cfg.policy or name,
            attrs=tuple(attr.strip().lower() for attr in cfg.attrs),
            attr_policies={k.strip().lower(): v for k, v in cfg.attr_policies.items()},
            targets=frozenset(target.value for target in target_names),
        )
        resolved_domain_cache[name] = ruleset
        return ruleset

    resolved_ip_cache: dict[str, IPRuleSet] = {}

    def resolve_ip(name: str) -> IPRuleSet:
        if name in resolved_ip_cache:
            return resolved_ip_cache[name]

        cfg = manifest.ips[name]
        collected: list[IPRule] = []
        excludes: list[IPRule] = [parse_ip_spec(spec) for spec in cfg.exclude]

        for inc_name in cfg.include:
            collected.extend(resolve_ip(inc_name).rules)

        default_ip_source = manifest.defaults.ips.upstream_source or ""
        for upstream_ref in cfg.upstream:
            src_name, raw_tag, _ = _split_upstream_ref(upstream_ref, default_ip_source)
            src_cfg = manifest.sources[src_name]
            if not isinstance(src_cfg, GeoipSourceConfig):
                raise TypeError(f"Expected GeoipSourceConfig for '{src_name}'")
            effective_tag = src_cfg.aliases.get(raw_tag, raw_tag).lower()
            upstream_map = decoded_geoips[src_name]
            if effective_tag not in upstream_map:
                raise ValueError(
                    f"IP ruleset '{name}': upstream tag '{effective_tag}' not found in source '{src_name}'"
                )
            collected.extend(upstream_map[effective_tag])

        for ext_name in cfg.external:
            collected.extend(parsed_externals[ext_name].ips)

        for local_path in cfg.local:
            parsed_dsl = parsed_local[_resolve_local_path(manifest_path, local_path)]
            collected.extend(parsed_dsl.ips)
            excludes.extend(parsed_dsl.ip_excludes)

        final_rules = deduplicate_and_collapse_ips(apply_ip_exclusions(collected, excludes))
        if not final_rules:
            raise ValueError(f"IP ruleset '{name}' resolved to 0 rules")

        target_names = cfg.targets if cfg.targets is not None else manifest.defaults.ips.targets
        ruleset = IPRuleSet(
            name=name,
            rules=final_rules,
            policy=cfg.policy or name,
            targets=frozenset(target.value for target in target_names),
        )
        resolved_ip_cache[name] = ruleset
        return ruleset

    resolved_clash_cache: dict[str, ClashExtraRuleSet] = {}

    def resolve_clash_extra(name: str) -> ClashExtraRuleSet:
        if name in resolved_clash_cache:
            return resolved_clash_cache[name]

        cfg = manifest.extras.clash[name]
        collected: list[str] = []
        seen: set[str] = set()

        def add_unique(rule: str) -> None:
            if rule not in seen:
                seen.add(rule)
                collected.append(rule)

        for inc_name in cfg.include:
            for rule in resolve_clash_extra(inc_name).rules:
                add_unique(rule)

        for local_path in cfg.local:
            parsed_dsl = parsed_local[_resolve_local_path(manifest_path, local_path)]
            for rule in parsed_dsl.clash_extras:
                add_unique(rule)

        if not collected:
            raise ValueError(f"Clash extra ruleset '{name}' resolved to 0 rules")

        ruleset = ClashExtraRuleSet(name=name, rules=tuple(collected))
        resolved_clash_cache[name] = ruleset
        return ruleset

    resolved_domains = tuple(resolve_domain(name) for name in manifest.domains)
    resolved_ips = tuple(resolve_ip(name) for name in manifest.ips)
    resolved_clash_extras = tuple(resolve_clash_extra(name) for name in manifest.extras.clash)

    output_dir.mkdir(parents=True, exist_ok=True)
    emit_results: dict[TargetName, EmitResult] = {}
    emitted_files: list[Path] = []

    if manifest.targets.geosite.enabled:
        res = GeositeDatEmitter().emit(resolved_domains, manifest, output_dir)
        emit_results[TargetName.GEOSITE] = res
        emitted_files.extend(res.files)

    if manifest.targets.geoip.enabled and resolved_ips:
        res = GeoipDatEmitter().emit(resolved_ips, manifest, output_dir)
        emit_results[TargetName.GEOIP] = res
        emitted_files.extend(res.files)

    if manifest.targets.quantumultx.enabled:
        res = QuantumultXEmitter().emit(resolved_domains, resolved_ips, manifest, output_dir)
        emit_results[TargetName.QUANTUMULTX] = res
        emitted_files.extend(res.files)

    if manifest.targets.clash.enabled and resolved_clash_extras:
        res = ClashExtraEmitter().emit(resolved_clash_extras, manifest, output_dir)
        emit_results[TargetName.CLASH] = res
        emitted_files.extend(res.files)

    content_hash, file_hashes = _compute_content_hash(output_dir, emitted_files)

    metadata = {
        "version": manifest.version,
        "defaults": {
            "domains": {
                "upstream_source": manifest.defaults.domains.upstream_source,
                "targets": [target.value for target in manifest.defaults.domains.targets],
            },
            "ips": {
                "upstream_source": manifest.defaults.ips.upstream_source,
                "targets": [target.value for target in manifest.defaults.ips.targets],
            },
        },
        "content_hash": content_hash,
        "sources": source_hashes,
        "geosite_tags": [
            {"tag": rs.name, "attrs": list(rs.attrs), "count": len(rs.rules)}
            for rs in resolved_domains
            if manifest.targets.geosite.enabled and TargetName.GEOSITE.value in rs.targets
        ],
        "geoip_tags": [
            {
                "tag": rs.name,
                "count": sum(1 for rule in rs.rules if rule.kind is not IPType.ASN),
            }
            for rs in resolved_ips
            if manifest.targets.geoip.enabled
            and TargetName.GEOIP.value in rs.targets
            and any(rule.kind is not IPType.ASN for rule in rs.rules)
        ],
        "clash_extras": [
            {"name": rs.name, "count": len(rs.rules)} for rs in resolved_clash_extras if manifest.targets.clash.enabled
        ],
        "files": file_hashes,
    }
    metadata_path = output_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    report_text = _render_report(
        manifest,
        resolved_domains,
        resolved_ips,
        resolved_clash_extras,
        emit_results,
        source_hashes,
        skipped_external,
        content_hash,
    )
    report_path = output_dir / "report.md"
    report_path.write_text(report_text, encoding="utf-8", newline="\n")

    return BuildSummary(
        content_hash=content_hash,
        domains=resolved_domains,
        ips=resolved_ips,
        clash_extras=resolved_clash_extras,
        emit_results=emit_results,
        source_hashes=source_hashes,
        skipped_external_rules=skipped_external,
        metadata_path=metadata_path,
        report_path=report_path,
    )


def format_geosite_inspection(dat_path: Path) -> str:
    """Decode a `geosite.dat` file and format a human-readable summary table."""
    if not dat_path.is_file():
        raise FileNotFoundError(f"geosite.dat file not found: {dat_path}")

    sites = decode_geosite_dat(dat_path.read_bytes())
    size_kb = dat_path.stat().st_size / 1024.0
    lines: list[str] = [
        f"File: {dat_path} ({size_kb:.1f} KiB, {len(sites)} tags)",
        "",
        f"{'TAG':<24} {'TOTAL':>8} {'SUFFIX':>8} {'FULL':>8} {'KEYWORD':>8} {'REGEX':>8} {'WITH_ATTR':>10}",
        "-" * 78,
    ]
    total_rules = 0
    for tag, rules in sorted(sites.items()):
        total_rules += len(rules)
        suffix_cnt = sum(1 for r in rules if r.kind is DomainType.SUFFIX)
        full_cnt = sum(1 for r in rules if r.kind is DomainType.FULL)
        kw_cnt = sum(1 for r in rules if r.kind is DomainType.KEYWORD)
        re_cnt = sum(1 for r in rules if r.kind is DomainType.REGEX)
        attr_cnt = sum(1 for r in rules if r.attrs)
        lines.append(f"{tag:<24} {len(rules):>8} {suffix_cnt:>8} {full_cnt:>8} {kw_cnt:>8} {re_cnt:>8} {attr_cnt:>10}")

    lines.append("-" * 78)
    lines.append(f"Total rules across {len(sites)} tags: {total_rules}")
    return "\n".join(lines)


def format_geoip_inspection(dat_path: Path) -> str:
    """Decode a `geoip.dat` file and format a human-readable summary table."""
    if not dat_path.is_file():
        raise FileNotFoundError(f"geoip.dat file not found: {dat_path}")

    entries = decode_geoip_dat(dat_path.read_bytes())
    size_kb = dat_path.stat().st_size / 1024.0
    lines: list[str] = [
        f"File: {dat_path} ({size_kb:.1f} KiB, {len(entries)} tags)",
        "",
        f"{'TAG':<24} {'TOTAL':>10} {'IPV4':>10} {'IPV6':>10}",
        "-" * 58,
    ]
    total_cidrs = 0
    for tag, rules in sorted(entries.items()):
        total_cidrs += len(rules)
        v4_cnt = sum(1 for r in rules if r.kind is IPType.CIDR4)
        v6_cnt = sum(1 for r in rules if r.kind is IPType.CIDR6)
        lines.append(f"{tag:<24} {len(rules):>10} {v4_cnt:>10} {v6_cnt:>10}")

    lines.append("-" * 58)
    lines.append(f"Total CIDRs across {len(entries)} tags: {total_cidrs}")
    return "\n".join(lines)


def format_dat_inspection(
    dat_path: Path,
    *,
    kind: Literal["auto", "geosite", "geoip"] = "auto",
) -> str:
    """Inspect either a `geosite.dat` or `geoip.dat` file."""
    if kind == "geosite":
        return format_geosite_inspection(dat_path)
    if kind == "geoip":
        return format_geoip_inspection(dat_path)

    lower_name = dat_path.name.lower()
    if "geoip" in lower_name:
        return format_geoip_inspection(dat_path)
    return format_geosite_inspection(dat_path)
