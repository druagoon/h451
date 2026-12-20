"""Target emitters for compiled rule sets."""

from __future__ import annotations

from dataclasses import (
    dataclass,
    field,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from h451.manifest import TargetName


@dataclass(slots=True, frozen=True)
class EmitResult:
    """Summary of files and statistics produced by one emitter."""

    target: TargetName
    files: tuple[Path, ...]
    counts_by_ruleset: dict[str, int] = field(default_factory=dict)
    skipped_regex_by_ruleset: dict[str, tuple[str, ...]] = field(default_factory=dict)
    skipped_asn_by_ruleset: dict[str, tuple[str, ...]] = field(default_factory=dict)
