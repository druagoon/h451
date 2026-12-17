# AGENTS.md - Project Context for h451

## Project Overview

`h451` (HTTP 451 Unavailable For Legal Reasons) compiles curated upstream `geosite.dat` categories, optional external domain lists, and custom local domain rules into:

- A trimmed custom `geosite.dat` (and `.sha256sum`) for **Mihomo / Clash Verge Rev**.
- Modular `.list` filter files (including `<ruleset>@<attr>.list` splits) for **Quantumult X**.
- Processed 144x144 icon assets under `Assets/IconSet/Color/`.

## Technologies & Standards

- **Runtime**: Python 3.14 managed via `uv` and `pyproject.toml`.
- **Core Libraries**: `protobuf` (dynamic V2Ray `GeoSiteList` descriptor), `pydantic` v2, `pyyaml`.
- **Quality Tooling**: `isort`, `ruff`, `ty`, `pytest`.
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`, `.github/workflows/release-rules.yml`) including `mihomo -t` smoke validation.
- **Image Processing**: `sips` (macOS native tool) via `scripts/resample.sh`.

## Directory Structure

- `manifest.yaml`: Declarative sources, defaults, targets, and ruleset definitions.
- `rules/custom/`: Local domain-only DSL files (`.txt`).
- `src/h451/`: Rule compiler package (`ir.py`, `geosite_codec.py`, `manifest.py`, `fetcher.py`, `sources/`, `emitters/`, `pipeline.py`, `cli.py`).
- `tests/`: Offline `pytest` test suite.
- `Assets/IconSet/`: `Source/` high-res icons and `Color/` 144x144 icons.
- `scripts/resample.sh`: Batch icon resampler.

## Common Operations

```bash
make sync      # Install/sync Python dependencies
make check     # Run isort, ruff check/format, ty, and pytest
make validate  # Validate manifest.yaml and rules/custom/** offline
make build     # Fetch sources and emit dist/geosite.dat + dist/quantumultx/*.list
make resample  # Regenerate 144x144 icons
```

## Development Conventions

- **Language Policy**: Conversation is in Simplified Chinese, while all source code, comments, git commits, and repository docs must be in **English**.
- **Domain-Only Rule Base**: Non-domain rules (such as `PROCESS-NAME`, `IP-CIDR`, `GEOIP`) are intentionally excluded from `rules/custom/` and filtered out from external rule lists; keep client-specific process/IP rules in client configs.
- **Branch Model**: Develop on `dev` / feature branches, merge into `master` when ready; generated artifacts are published only to the `release` orphan branch and GitHub Releases (never commit `dist/` or `.cache/`).
