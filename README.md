# h451

HTTP 451 Unavailable For Legal Reasons — Three-layer rule compiler (`domains`, `ips`, `extras`) and multi-target emitter for **Mihomo (Clash Meta)** and **Quantumult X**.

## Overview

`manifest.yaml` defines upstream `geosite.dat` and `geoip.dat` sources (`MetaCubeX/meta-rules-dat` by default, switchable to `Loyalsoldier/v2ray-rules-dat`), optional external rule lists, and unified local DSL files under `rules/custom/**/*.txt` (supporting domain rules, `ip-cidr:`, `ip-asn:`, and `clash:` extras in the same file with static completeness validation).

From that unified configuration, `h451` emits:

- **`dist/geosite.dat`** (+ `.sha256sum`): Trimmed custom `geosite.dat` preserving `@attr` tags (such as `@cn`).
- **`dist/geoip.dat`** (+ `.sha256sum`): Trimmed and extended `geoip.dat` combining country tags and custom/external service IP tags.
- **`dist/quantumultx/*.list`**: Per-ruleset domain `.list` files (including `<ruleset>@<attr>.list` splits and lightweight `cn-lite.list`).
- **`dist/quantumultx/ip/*.list`**: Service IP/ASN `.list` files for Quantumult X (placed after domain lists and before standard `Country.mmdb`).
- **`dist/clash/*.yaml`**: Mihomo `behavior: classical` rule-provider files for non-domain rules such as `PROCESS-NAME` and `AND` logic rules.

## Development Commands

Requires Python 3.14 and [`uv`](https://docs.astral.sh/uv/).

```shell
# Sync dependencies
make sync

# Run isort, ruff, ty, and pytest
make check

# Validate manifest.yaml and local DSL files offline (with cross-section checks)
make validate

# Build dist/geosite.dat, dist/geoip.dat, dist/quantumultx/**/*.list, and dist/clash/*.yaml
make build

# Inspect tags and counts inside geosite.dat or geoip.dat
uv run h451 inspect dist/geosite.dat
uv run h451 inspect dist/geoip.dat
```

## Client Subscriptions (`release` Branch & GitHub Release)

GitHub Actions builds artifacts on changes and on a daily schedule, publishing to the single-commit orphan `release` branch and the `latest` GitHub Release:

- **Mihomo (`geox-url` & `rule-providers`)**:
  - `geosite`: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/geosite.dat`
  - `geoip`: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/geoip.dat`
  - `clash/*.yaml`: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/clash/game.yaml`
- **Quantumult X (`[filter_remote]`)**:
  - Domain: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/quantumultx/apple@cn.list, tag=Apple-CN, force-policy=China, enabled=true`
  - IP: `https://testingcf.jsdelivr.net/gh/druagoon/h451@release/quantumultx/ip/broker.list, tag=Broker-IP, force-policy=Broker, enabled=true`

## Icon Assets

```shell
# Resample source icons to 144x144 under assets/icons/color/
make resample
```
