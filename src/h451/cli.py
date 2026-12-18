"""Command-line interface for `h451`."""

from pathlib import Path
from typing import Annotated

import typer

from h451.pipeline import (
    build_project,
    format_geosite_inspection,
    validate_project,
)

app = typer.Typer(
    name="h451",
    help="Geosite-based rule compiler for Mihomo and Quantumult X",
    no_args_is_help=True,
)


@app.command()
def validate(
    manifest: Annotated[
        Path,
        typer.Option("--manifest", help="Path to manifest.yaml (default: manifest.yaml)"),
    ] = Path("manifest.yaml"),
) -> None:
    """Validate manifest.yaml and local rule files offline."""
    try:
        config = validate_project(manifest)
    except (OSError, ValueError, TypeError, RuntimeError) as err:
        typer.echo(f"Error: {err}", err=True)
        raise typer.Exit(code=1) from err

    typer.echo(f"Validated {len(config.rulesets)} rulesets in {manifest} (default source: {config.defaults.source})")


@app.command()
def build(
    manifest: Annotated[
        Path,
        typer.Option("--manifest", help="Path to manifest.yaml (default: manifest.yaml)"),
    ] = Path("manifest.yaml"),
    output: Annotated[
        Path,
        typer.Option("--output", help="Output directory (default: dist)"),
    ] = Path("dist"),
    cache_dir: Annotated[
        Path,
        typer.Option("--cache-dir", help="Upstream download cache directory (default: .cache/sources)"),
    ] = Path(".cache/sources"),
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Use cached upstream files without making network requests"),
    ] = False,
) -> None:
    """Build geosite.dat and target rule lists."""
    try:
        summary = build_project(
            manifest,
            output,
            cache_dir=cache_dir,
            offline=offline,
        )
    except (OSError, ValueError, TypeError, RuntimeError) as err:
        typer.echo(f"Error: {err}", err=True)
        raise typer.Exit(code=1) from err

    typer.echo(f"Built {len(summary.rulesets)} rulesets into {output} (hash: {summary.content_hash[:12]})")


@app.command()
def inspect(
    dat_file: Annotated[
        Path,
        typer.Argument(help="Path to geosite.dat"),
    ],
) -> None:
    """Inspect tags and counts inside a geosite.dat file."""
    try:
        report = format_geosite_inspection(dat_file)
    except (OSError, ValueError, TypeError, RuntimeError) as err:
        typer.echo(f"Error: {err}", err=True)
        raise typer.Exit(code=1) from err

    typer.echo(report)


def main() -> None:
    """Run the `h451` CLI entrypoint."""
    app()


if __name__ == "__main__":
    main()
