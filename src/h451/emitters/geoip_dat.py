"""Emitter for custom trimmed and extended `geoip.dat` databases."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from h451.emitters import EmitResult
from h451.geoip_codec import encode_geoip_dat
from h451.ir import IPType
from h451.manifest import (
    ManifestConfig,
    TargetName,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from h451.ir import IPRuleSet


class GeoipDatEmitter:
    """Emit a deterministic `geoip.dat` binary and `.sha256sum` file."""

    def emit(self, rulesets: Sequence[IPRuleSet], manifest: ManifestConfig, output_dir: Path) -> EmitResult:
        """Encode IP rule sets targeted at `geoip` into `geoip.dat`."""
        selected = [rs for rs in rulesets if TargetName.GEOIP.value in rs.targets]
        out_path = output_dir / manifest.targets.geoip.output
        out_path.parent.mkdir(parents=True, exist_ok=True)

        payload, skipped_asn = encode_geoip_dat(selected)
        out_path.write_bytes(payload)

        digest = hashlib.sha256(payload).hexdigest()
        sum_path = out_path.with_name(f"{out_path.name}.sha256sum")
        sum_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8", newline="\n")

        counts = {rs.name: sum(1 for rule in rs.rules if rule.kind is not IPType.ASN) for rs in selected}
        return EmitResult(
            target=TargetName.GEOIP,
            files=(out_path, sum_path),
            counts_by_ruleset=counts,
            skipped_asn_by_ruleset=skipped_asn,
        )
