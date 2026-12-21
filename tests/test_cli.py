from __future__ import annotations

import hashlib
from pathlib import Path

from typer.testing import CliRunner

from h451.cli import app
from h451.geoip_codec import encode_geoip_dat
from h451.geosite_codec import encode_geosite_dat
from h451.ir import (
    DomainRule,
    DomainRuleSet,
    DomainType,
    IPRule,
    IPRuleSet,
    IPType,
)

runner = CliRunner()


def test_cli_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "validate" in result.stdout
    assert "build" in result.stdout
    assert "inspect" in result.stdout


def test_cli_validate_repo_manifest() -> None:
    repo_manifest = Path(__file__).resolve().parents[1] / "manifest.yaml"
    result = runner.invoke(app, ["validate", "--manifest", str(repo_manifest)])
    assert result.exit_code == 0
    assert "Validated" in result.stdout


def test_cli_validate_missing_manifest_exits_nonzero(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    result = runner.invoke(app, ["validate", "--manifest", str(missing)])
    assert result.exit_code == 1
    assert "Error:" in result.output


def test_cli_build_offline_and_inspect(tmp_path: Path) -> None:
    gs_url = "https://example.invalid/geosite.dat"
    gi_url = "https://example.invalid/geoip.dat"
    gs_payload = encode_geosite_dat(
        [
            DomainRuleSet(
                name="demo",
                policy="Demo",
                rules=(DomainRule(DomainType.SUFFIX, "example.com"),),
            ),
        ]
    )
    gi_payload, _ = encode_geoip_dat(
        [
            IPRuleSet(
                name="demoip",
                policy="DemoIP",
                rules=(IPRule(IPType.CIDR4, "192.0.2.0/24"),),
            ),
        ]
    )

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    for url, payload in ((gs_url, gs_payload), (gi_url, gi_payload)):
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        (cache_dir / f"{key}.bin").write_bytes(payload)
        (cache_dir / f"{key}.sha256").write_text(f"{hashlib.sha256(payload).hexdigest()}\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        f"""
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: {gs_url}
  metacubex_geoip:
    type: geoip-dat
    url: {gi_url}
defaults:
  domains:
    upstream_source: metacubex
  ips:
    upstream_source: metacubex_geoip
domains:
  demo:
    upstream: [demo]
    policy: Demo
ips:
  demoip:
    upstream: [demoip]
    policy: DemoIP
""",
        encoding="utf-8",
    )

    output_dir = tmp_path / "dist"
    build_result = runner.invoke(
        app,
        [
            "build",
            "--manifest",
            str(manifest_path),
            "--output",
            str(output_dir),
            "--cache-dir",
            str(cache_dir),
            "--offline",
        ],
    )
    assert build_result.exit_code == 0
    assert "Built 1 domain, 1 IP, and 0 clash extra rulesets" in build_result.stdout

    gs_file = output_dir / "geosite.dat"
    gi_file = output_dir / "geoip.dat"
    assert gs_file.is_file()
    assert gi_file.is_file()

    inspect_gs = runner.invoke(app, ["inspect", str(gs_file)])
    assert inspect_gs.exit_code == 0
    assert "demo" in inspect_gs.stdout

    inspect_gi = runner.invoke(app, ["inspect", str(gi_file)])
    assert inspect_gi.exit_code == 0
    assert "demoip" in inspect_gi.stdout
