"""End-to-end validation, compilation, and reporting pipeline."""

from __future__ import annotations

import hashlib
import json
from dataclasses import (
    dataclass,
    field,
)
from typing import TYPE_CHECKING

from h451.emitters.geosite_dat import GeositeDatEmitter
from h451.emitters.quantumultx import QuantumultXEmitter
from h451.fetcher import fetch_source
from h451.geosite_codec import decode_geosite_dat
from h451.ir import (
    DomainRule,
    DomainType,
    RuleSet,
    apply_exclusions,
    deduplicate_and_prune,
)
from h451.manifest import (
    GeositeSourceConfig,
    ManifestConfig,
    RuleListSourceConfig,
    TargetName,
    load_manifest,
)
from h451.sources.dsl import (
    ParsedDsl,
    load_dsl_file,
    parse_rule_spec,
)
from h451.sources.rule_list import (
    ParsedRuleList,
    parse_rule_list,
)

if TYPE_CHECKING:
    from pathlib import Path

    from h451.emitters import (
        EmitResult,
        Emitter,
    )

_EMITTERS: dict[TargetName, Emitter] = {
    TargetName.GEOSITE: GeositeDatEmitter(),
    TargetName.QUANTUMULTX: QuantumultXEmitter(),
}


@dataclass(slots=True, frozen=True)
class BuildSummary:
    """Result summary returned by `build_project`."""

    content_hash: str
    rulesets: tuple[RuleSet, ...]
    emit_results: dict[TargetName, EmitResult]
    source_hashes: dict[str, str] = field(default_factory=dict)
    skipped_external_rules: dict[str, dict[str, int]] = field(default_factory=dict)
    metadata_path: Path | None = None
    report_path: Path | None = None


def _resolve_local_path(manifest_path: Path, rel_or_abs: Path) -> Path:
    """Resolve a path relative to the manifest directory unless absolute."""
    if rel_or_abs.is_absolute():
        return rel_or_abs
    return manifest_path.resolve().parent / rel_or_abs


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


def validate_project(manifest_path: Path) -> ManifestConfig:
    """Validate `manifest.yaml` and all local DSL files offline.

    Args:
        manifest_path: Path to `manifest.yaml`.

    Returns:
        Validated `ManifestConfig`.

    Raises:
        FileNotFoundError: If the manifest or any referenced local file is missing.
        ValueError: If schema, DSL, exclusion, or RE2 regex validation fails.
    """
    manifest = load_manifest(manifest_path)

    for name, cfg in manifest.rulesets.items():
        for local_path in cfg.local:
            resolved = _resolve_local_path(manifest_path, local_path)
            _ = load_dsl_file(resolved)

        for excl_spec in cfg.exclude:
            try:
                _ = parse_rule_spec(excl_spec, allow_attrs=False)
            except ValueError as err:
                raise ValueError(f"Invalid exclude '{excl_spec}' in ruleset '{name}': {err}") from err

        for upstream_ref in cfg.upstream:
            _, tag, attr = _split_upstream_ref(upstream_ref, manifest.defaults.source)
            if not tag:
                raise ValueError(f"Empty upstream tag in '{upstream_ref}' for ruleset '{name}'")
            if attr is not None and not attr:
                raise ValueError(f"Empty attribute filter in '{upstream_ref}' for ruleset '{name}'")

    return manifest


def _collect_referenced_sources(manifest: ManifestConfig) -> tuple[set[str], set[str]]:
    """Return `(geosite_sources, external_rule_list_sources)` referenced by rulesets."""
    geosite_sources: set[str] = set()
    external_sources: set[str] = set()

    for cfg in manifest.rulesets.values():
        for ref in cfg.upstream:
            src_name, _, _ = _split_upstream_ref(ref, manifest.defaults.source)
            geosite_sources.add(src_name)
        external_sources.update(cfg.external)

    return geosite_sources, external_sources


def _render_report(
    manifest: ManifestConfig,
    rulesets: tuple[RuleSet, ...],
    emit_results: dict[TargetName, EmitResult],
    source_hashes: dict[str, str],
    skipped_external: dict[str, dict[str, int]],
    content_hash: str,
) -> str:
    """Render a concise Markdown build report."""
    lines: list[str] = [
        "# h451 Build Report",
        "",
        f"- Default upstream source: `{manifest.defaults.source}`",
        f"- Aggregate artifact SHA256: `{content_hash}`",
        "",
        "## Sources",
        "",
        "| Source | SHA256 |",
        "| --- | --- |",
    ]
    for name, digest in sorted(source_hashes.items()):
        lines.append(f"| `{name}` | `{digest[:16]}...` |")

    qx_result = emit_results.get(TargetName.QUANTUMULTX)
    geosite_result = emit_results.get(TargetName.GEOSITE)

    lines.extend(
        [
            "",
            "## Rulesets",
            "",
            "| Ruleset | Policy | Total IR | Geosite | Quantumult X | QX Skipped Regex |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )

    for rs in rulesets:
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

    if skipped_external:
        lines.extend(["", "## Skipped Non-Domain External Rules", ""])
        for src_name, counts in sorted(skipped_external.items()):
            summary = ", ".join(f"{rule_type}: {cnt}" for rule_type, cnt in sorted(counts.items()))
            lines.append(f"- `{src_name}`: {summary}")

    if qx_result and qx_result.skipped_regex_by_ruleset:
        lines.extend(["", "## Skipped Regex Rules in Quantumult X", ""])
        for label, patterns in sorted(qx_result.skipped_regex_by_ruleset.items()):
            preview = ", ".join(f"`{pat}`" for pat in patterns[:3])
            suffix = f" (and {len(patterns) - 3} more)" if len(patterns) > 3 else ""
            lines.append(f"- `{label}` ({len(patterns)}): {preview}{suffix}")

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
    """Resolve all rule sets from `manifest.yaml` and emit target outputs.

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
    geo_source_names, ext_source_names = _collect_referenced_sources(manifest)

    source_hashes: dict[str, str] = {}
    decoded_geosites: dict[str, dict[str, tuple[DomainRule, ...]]] = {}
    parsed_externals: dict[str, ParsedRuleList] = {}
    skipped_external: dict[str, dict[str, int]] = {}

    for src_name in sorted(geo_source_names):
        src_cfg = manifest.sources[src_name]
        if not isinstance(src_cfg, GeositeSourceConfig):
            raise TypeError(f"Expected GeositeSourceConfig for '{src_name}'")
        fetched = fetch_source(src_cfg.url, cache_dir, sha256_url=src_cfg.sha256_url, offline=offline)
        source_hashes[src_name] = fetched.sha256
        decoded_geosites[src_name] = decode_geosite_dat(fetched.data)

    for src_name in sorted(ext_source_names):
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

    resolved_cache: dict[str, RuleSet] = {}

    def resolve_ruleset(name: str) -> RuleSet:
        if name in resolved_cache:
            return resolved_cache[name]

        cfg = manifest.rulesets[name]
        collected: list[DomainRule] = []
        excludes: list[DomainRule] = [parse_rule_spec(spec, allow_attrs=False) for spec in cfg.exclude]

        for inc_name in cfg.include:
            collected.extend(resolve_ruleset(inc_name).rules)

        for upstream_ref in cfg.upstream:
            src_name, raw_tag, attr_filter = _split_upstream_ref(upstream_ref, manifest.defaults.source)
            src_cfg = manifest.sources[src_name]
            if not isinstance(src_cfg, GeositeSourceConfig):
                raise TypeError(f"Expected GeositeSourceConfig for '{src_name}'")
            effective_tag = src_cfg.aliases.get(raw_tag, raw_tag).lower()
            upstream_map = decoded_geosites[src_name]
            if effective_tag not in upstream_map:
                raise ValueError(f"Ruleset '{name}': upstream tag '{effective_tag}' not found in source '{src_name}'")
            site_rules = upstream_map[effective_tag]
            if attr_filter is not None:
                filtered = [rule for rule in site_rules if attr_filter in rule.attrs]
                if not filtered:
                    raise ValueError(
                        f"Ruleset '{name}': upstream '{upstream_ref}' matched 0 rules in source '{src_name}'"
                    )
                collected.extend(filtered)
            else:
                collected.extend(site_rules)

        for ext_name in cfg.external:
            collected.extend(parsed_externals[ext_name].rules)

        for local_path in cfg.local:
            parsed_dsl: ParsedDsl = load_dsl_file(_resolve_local_path(manifest_path, local_path))
            collected.extend(parsed_dsl.rules)
            excludes.extend(parsed_dsl.excludes)

        filtered_rules = apply_exclusions(collected, excludes)
        final_rules = deduplicate_and_prune(filtered_rules)
        if not final_rules:
            raise ValueError(f"Ruleset '{name}' resolved to 0 rules")

        for attr in cfg.attrs:
            normalized_attr = attr.strip().lower()
            if not any(normalized_attr in rule.attrs for rule in final_rules):
                raise ValueError(
                    f"Ruleset '{name}' declares attr '{normalized_attr}' but 0 resolved rules carry @{normalized_attr}"
                )

        target_names = cfg.targets if cfg.targets is not None else manifest.defaults.targets
        ruleset = RuleSet(
            name=name,
            rules=final_rules,
            policy=cfg.policy or name,
            attrs=tuple(attr.strip().lower() for attr in cfg.attrs),
            attr_policies={k.strip().lower(): v for k, v in cfg.attr_policies.items()},
            targets=frozenset(target.value for target in target_names),
        )
        resolved_cache[name] = ruleset
        return ruleset

    resolved_rulesets = tuple(resolve_ruleset(name) for name in manifest.rulesets)

    output_dir.mkdir(parents=True, exist_ok=True)
    emit_results: dict[TargetName, EmitResult] = {}
    emitted_files: list[Path] = []

    for target_name, emitter in _EMITTERS.items():
        enabled = (
            manifest.targets.geosite.enabled
            if target_name is TargetName.GEOSITE
            else manifest.targets.quantumultx.enabled
        )
        if not enabled:
            continue
        res = emitter.emit(resolved_rulesets, manifest, output_dir)
        emit_results[target_name] = res
        emitted_files.extend(res.files)

    content_hash, file_hashes = _compute_content_hash(output_dir, emitted_files)

    metadata = {
        "version": manifest.version,
        "default_source": manifest.defaults.source,
        "content_hash": content_hash,
        "sources": source_hashes,
        "geosite_tags": [
            {"tag": rs.name, "attrs": list(rs.attrs), "count": len(rs.rules)}
            for rs in resolved_rulesets
            if TargetName.GEOSITE.value in rs.targets
        ],
        "files": file_hashes,
    }
    metadata_path = output_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    report_text = _render_report(
        manifest,
        resolved_rulesets,
        emit_results,
        source_hashes,
        skipped_external,
        content_hash,
    )
    report_path = output_dir / "report.md"
    report_path.write_text(report_text, encoding="utf-8")

    return BuildSummary(
        content_hash=content_hash,
        rulesets=resolved_rulesets,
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
