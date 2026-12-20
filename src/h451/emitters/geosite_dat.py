"""Emitter for custom trimmed `geosite.dat` databases."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from h451.emitters import EmitResult
from h451.geosite_codec import encode_geosite_dat
from h451.manifest import (
    ManifestConfig,
    TargetName,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from h451.ir import DomainRuleSet


class GeositeDatEmitter:
    """Emit a deterministic `geosite.dat` binary and `.sha256sum` file."""

    def emit(self, rulesets: Sequence[DomainRuleSet], manifest: ManifestConfig, output_dir: Path) -> EmitResult:
        """Encode domain rule sets targeted at `geosite` into `geosite.dat`."""
        selected = [rs for rs in rulesets if TargetName.GEOSITE.value in rs.targets]
        out_path = output_dir / manifest.targets.geosite.output
        out_path.parent.mkdir(parents=True, exist_ok=True)

        payload = encode_geosite_dat(selected)
        out_path.write_bytes(payload)

        digest = hashlib.sha256(payload).hexdigest()
        sum_path = out_path.with_name(f"{out_path.name}.sha256sum")
        sum_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8", newline="\n")

        return EmitResult(
            target=TargetName.GEOSITE,
            files=(out_path, sum_path),
            counts_by_ruleset={rs.name: len(rs.rules) for rs in selected},
        )
