# AGENTS.md - Project Context for h451

## Project Overview

`h451` (HTTP 451 Unavailable For Legal Reasons) compiles curated upstream `geosite.dat` / `geoip.dat` categories, optional external domain/IP rule lists, and unified local rule DSL files into:

- Trimmed custom `geosite.dat` and extended `geoip.dat` (with `.sha256sum`) for **Mihomo / Clash Verge Rev**.
- Mihomo `behavior: classical` extra files under `dist/clash/*.yaml` (for `PROCESS-NAME`, `AND`, etc.).
- Modular domain `.list` filter files (including `<ruleset>@<attr>.list` and `cn-lite.list`) and service IP `.list` files (`dist/quantumultx/ip/*.list`) for **Quantumult X**.
- Processed 144x144 icon assets under `assets/icons/color/`.

## Technologies & Standards

- **Runtime**: Python 3.14 managed via `uv` and `pyproject.toml`.
- **Core Libraries**: `protobuf` (dynamic V2Ray `GeoSiteList` and `GeoIPList` descriptors), `pydantic` v2, `pyyaml`, `typer`.
- **Quality Tooling**: `isort`, `ruff`, `ty`, `pytest`.
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`, `.github/workflows/release-rules.yml`) including `mihomo -t` smoke validation across `geosite.dat`, `geoip.dat`, and `clash/*.yaml`.
- **Image Processing**: `sips` (macOS native tool) via `scripts/resample.sh`.

## Directory Structure

- `manifest.yaml`: Declarative `sources`, `defaults`, `targets`, `domains`, `ips`, and `extras`.
- `rules/custom/`: Unified local DSL files (`.txt`) supporting domain rules, `ip-cidr:`, `ip-asn:`, and `clash:` prefixes.
- `src/h451/`: Rule compiler package (`ir.py`, `geosite_codec.py`, `geoip_codec.py`, `manifest.py`, `fetcher.py`, `sources/`, `emitters/`, `pipeline.py`, `cli.py`).
- `tests/`: Offline `pytest` test suite.
- `assets/icons/`: `source/` high-res icons and `color/` 144x144 icons.
- `scripts/resample.sh`: Batch icon resampler.

## Common Operations

```bash
make sync      # Install/sync Python dependencies
make check     # Run isort, ruff check/format, ty, and pytest
make validate  # Validate manifest.yaml and rules/custom/** offline
make build     # Fetch sources and emit dist/ artifacts
make resample  # Regenerate 144x144 icons
```

## Development Conventions

- **Language Policy**: Conversation is in Simplified Chinese, while all source code, comments, git commits, and repository docs must be in **English**.
- **Three-Layer Architecture**: Keep `domains`, `ips`, and `extras.clash` strictly separated in IR and manifest; validate cross-section consumption completeness offline so no rule in `rules/custom/**/*.txt` is silently ignored.
- **Quantumult X IP Syntax**: Never emit `,no-resolve` in `quantumultx/ip/*.list` (Quantumult X does not support it); always place service IP lists after all domain lists and before `Country.mmdb`.
- **Branch Model**: Develop on `dev` / feature branches, merge into `master` when ready; generated artifacts are published only to the `release` orphan branch and GitHub Releases (never commit `dist/` or `.cache/`).
