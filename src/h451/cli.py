"""Command-line interface for `h451`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from h451.pipeline import (
    build_project,
    format_geosite_inspection,
    validate_project,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


def _build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(prog="h451", description="Geosite-based rule compiler for Mihomo and Quantumult X")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_cmd = subparsers.add_parser("validate", help="Validate manifest.yaml and local rule files offline")
    validate_cmd.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifest.yaml"),
        help="Path to manifest.yaml (default: manifest.yaml)",
    )

    build_cmd = subparsers.add_parser("build", help="Build geosite.dat and target rule lists")
    build_cmd.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifest.yaml"),
        help="Path to manifest.yaml (default: manifest.yaml)",
    )
    build_cmd.add_argument(
        "--output",
        type=Path,
        default=Path("dist"),
        help="Output directory (default: dist)",
    )
    build_cmd.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(".cache/sources"),
        help="Upstream download cache directory (default: .cache/sources)",
    )
    build_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Use cached upstream files without making network requests",
    )

    inspect_cmd = subparsers.add_parser("inspect", help="Inspect tags and counts inside a geosite.dat file")
    inspect_cmd.add_argument("dat_file", type=Path, help="Path to geosite.dat")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the `h451` CLI entrypoint."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "validate":
            manifest = validate_project(args.manifest)
            print(
                f"Validated {len(manifest.rulesets)} rulesets in {args.manifest} (default source: {manifest.defaults.source})"
            )
            return 0

        if args.command == "build":
            summary = build_project(
                args.manifest,
                args.output,
                cache_dir=args.cache_dir,
                offline=args.offline,
            )
            print(f"Built {len(summary.rulesets)} rulesets into {args.output} (hash: {summary.content_hash[:12]})")
            return 0

        if args.command == "inspect":
            print(format_geosite_inspection(args.dat_file))
            return 0
    except (OSError, ValueError, TypeError, RuntimeError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
