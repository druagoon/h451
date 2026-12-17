"""Emitter for Quantumult X `.list` filter files."""

from __future__ import annotations

from typing import TYPE_CHECKING

from h451.emitters import EmitResult
from h451.ir import (
    DomainRule,
    DomainType,
    RuleSet,
    deduplicate_and_prune,
)
from h451.manifest import (
    ManifestConfig,
    TargetName,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

_QX_TYPE_MAP: dict[DomainType, str] = {
    DomainType.FULL: "HOST",
    DomainType.SUFFIX: "HOST-SUFFIX",
    DomainType.KEYWORD: "HOST-KEYWORD",
    DomainType.WILDCARD: "HOST-WILDCARD",
}

_QX_SORT_ORDER: dict[DomainType, int] = {
    DomainType.FULL: 0,
    DomainType.SUFFIX: 1,
    DomainType.KEYWORD: 2,
    DomainType.WILDCARD: 3,
}


def _render_qx_list(
    ruleset_label: str,
    rules: Sequence[DomainRule],
    policy: str,
) -> tuple[str, tuple[str, ...]]:
    """Render Quantumult X filter lines and return skipped regex patterns."""
    skipped_regex: list[str] = []
    supported: list[DomainRule] = []
    for rule in rules:
        if rule.kind is DomainType.REGEX:
            skipped_regex.append(rule.value)
        else:
            supported.append(rule)

    supported.sort(key=lambda item: (_QX_SORT_ORDER[item.kind], item.value))

    lines: list[str] = [
        f"# Ruleset: {ruleset_label}",
        f"# Default Policy: {policy}",
        f"# Total Rules: {len(supported)}",
    ]
    if skipped_regex:
        lines.append(f"# Skipped Regex Rules: {len(skipped_regex)}")

    for rule in supported:
        qx_type = _QX_TYPE_MAP[rule.kind]
        lines.append(f"{qx_type},{rule.value},{policy}")

    return "\n".join(lines) + "\n", tuple(skipped_regex)


class QuantumultXEmitter:
    """Emit per-ruleset and per-attribute (`xxx@attr.list`) Quantumult X files."""

    def emit(self, rulesets: Sequence[RuleSet], manifest: ManifestConfig, output_dir: Path) -> EmitResult:
        """Write `.list` files for every rule set targeting `quantumultx`."""
        qx_dir = output_dir / manifest.targets.quantumultx.output_dir
        qx_dir.mkdir(parents=True, exist_ok=True)

        selected = [rs for rs in rulesets if TargetName.QUANTUMULTX.value in rs.targets]
        files: list[Path] = []
        counts: dict[str, int] = {}
        skipped_by_ruleset: dict[str, tuple[str, ...]] = {}

        for ruleset in selected:
            content, skipped = _render_qx_list(ruleset.name, ruleset.rules, ruleset.policy)
            out_file = qx_dir / f"{ruleset.name}.list"
            out_file.write_text(content, encoding="utf-8", newline="\n")
            files.append(out_file)
            counts[ruleset.name] = len(ruleset.rules) - len(skipped)
            if skipped:
                skipped_by_ruleset[ruleset.name] = skipped

            for attr in ruleset.attrs:
                normalized_attr = attr.strip().lower()
                attr_rules = deduplicate_and_prune(rule for rule in ruleset.rules if normalized_attr in rule.attrs)
                attr_label = f"{ruleset.name}@{normalized_attr}"
                attr_policy = ruleset.attr_policies.get(normalized_attr, ruleset.policy)
                attr_content, attr_skipped = _render_qx_list(attr_label, attr_rules, attr_policy)
                attr_file = qx_dir / f"{attr_label}.list"
                attr_file.write_text(attr_content, encoding="utf-8", newline="\n")
                files.append(attr_file)
                counts[attr_label] = len(attr_rules) - len(attr_skipped)
                if attr_skipped:
                    skipped_by_ruleset[attr_label] = attr_skipped

        return EmitResult(
            target=TargetName.QUANTUMULTX,
            files=tuple(files),
            counts_by_ruleset=counts,
            skipped_regex_by_ruleset=skipped_by_ruleset,
        )
