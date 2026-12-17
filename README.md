# h451

HTTP 451 Unavailable For Legal Reasons — Geosite-based rule compiler and multi-target emitter for **Mihomo (Clash Meta)** and **Quantumult X**.

## Overview

`manifest.yaml` defines upstream `geosite.dat` sources (`MetaCubeX/meta-rules-dat` by default, switchable to `Loyalsoldier/v2ray-rules-dat`), optional external rule lists, and local domain-only DSL files under `rules/custom/`.

From that unified configuration, `h451` emits:

- **`dist/geosite.dat`** (+ `.sha256sum`): A trimmed custom `geosite.dat` containing only the selected categories and custom rules (preserving `@attr` tags such as `@cn`).
- **`dist/quantumultx/*.list`**: Per-ruleset `.list` files for Quantumult X `[filter_remote]`, including attribute splits named `<ruleset>@<attr>.list` (e.g. `apple@cn.list`).

## Development Commands

Requires Python 3.14 and [`uv`](https://docs.astral.sh/uv/).

```shell
# Sync dependencies
make sync

# Run isort, ruff, ty, and pytest
make check

# Validate manifest.yaml and local DSL files offline
make validate

# Build dist/geosite.dat and dist/quantumultx/*.list
make build

# Inspect tags and counts inside a geosite.dat file
uv run h451 inspect dist/geosite.dat
```

## Client Subscriptions (`release` Branch & GitHub Release)

GitHub Actions builds artifacts on changes and on a daily schedule, publishing to the single-commit orphan `release` branch and the `latest` GitHub Release:

- **Mihomo (`geox-url.geosite`)**:
  - `https://github.com/druagoon/h451/releases/download/latest/geosite.dat`
  - or jsDelivr: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/geosite.dat`
- **Quantumult X (`[filter_remote]`)**:
  - `https://raw.githubusercontent.com/druagoon/h451/release/quantumultx/apple@cn.list, tag=Apple-CN, force-policy=China, enabled=true`
  - `https://raw.githubusercontent.com/druagoon/h451/release/quantumultx/bank.list, tag=Bank, force-policy=Bank, enabled=true`

## Icon Assets

```shell
# Resample source icons to 144x144 under Assets/IconSet/Color/
make resample
```
