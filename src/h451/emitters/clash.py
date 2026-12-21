"""Emitter for Mihomo classical extra `.yaml` rule-provider files."""

from __future__ import annotations

from typing import TYPE_CHECKING

import yaml

from h451.emitters import EmitResult
from h451.manifest import (
    ManifestConfig,
    TargetName,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from h451.ir import ClashExtraRuleSet


class _IndentedSafeDumper(yaml.SafeDumper):
    """YAML safe dumper that indents block sequences under mappings."""

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
        super().increase_indent(flow=flow, indentless=False)


class ClashExtraEmitter:
    """Emit Mihomo `behavior: classical` YAML rule-provider files under `clash/`."""

    def emit(
        self,
        rulesets: Sequence[ClashExtraRuleSet],
        manifest: ManifestConfig,
        output_dir: Path,
    ) -> EmitResult:
        """Write `<name>.yaml` files for every Clash extra rule set."""
        if not rulesets:
            return EmitResult(target=TargetName.CLASH, files=(), counts_by_ruleset={})

        clash_dir = output_dir / manifest.targets.clash.output_dir
        clash_dir.mkdir(parents=True, exist_ok=True)

        files: list[Path] = []
        counts: dict[str, int] = {}

        for ruleset in rulesets:
            header = "\n".join(
                [
                    f"# Ruleset: {ruleset.name}",
                    "# Behavior: classical",
                    f"# Total Rules: {len(ruleset.rules)}",
                ]
            )
            body = yaml.dump(
                {"payload": list(ruleset.rules)},
                Dumper=_IndentedSafeDumper,
                allow_unicode=True,
                indent=2,
                sort_keys=False,
                width=1000,
            )
            out_file = clash_dir / f"{ruleset.name}.yaml"
            out_file.write_text(f"{header}\n{body}", encoding="utf-8", newline="\n")
            files.append(out_file)
            counts[ruleset.name] = len(ruleset.rules)

        return EmitResult(
            target=TargetName.CLASH,
            files=tuple(files),
            counts_by_ruleset=counts,
        )
