"""Target emitters for compiled rule sets."""

from __future__ import annotations

from dataclasses import (
    dataclass,
    field,
)
from typing import (
    TYPE_CHECKING,
    Protocol,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

    from h451.ir import RuleSet
    from h451.manifest import (
        ManifestConfig,
        TargetName,
    )


@dataclass(slots=True, frozen=True)
class EmitResult:
    """Summary of files and statistics produced by one emitter."""

    target: TargetName
    files: tuple[Path, ...]
    counts_by_ruleset: dict[str, int] = field(default_factory=dict)
    skipped_regex_by_ruleset: dict[str, tuple[str, ...]] = field(default_factory=dict)


class Emitter(Protocol):
    """Protocol implemented by every output target emitter."""

    def emit(self, rulesets: Sequence[RuleSet], manifest: ManifestConfig, output_dir: Path) -> EmitResult:
        """Write target artifacts under `output_dir` and return emission stats."""
        ...
