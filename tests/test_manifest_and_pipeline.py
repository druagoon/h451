from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from h451.geosite_codec import (
    decode_geosite_dat,
    encode_geosite_dat,
)
from h451.ir import (
    DomainRule,
    DomainType,
    RuleSet,
)
from h451.pipeline import (
    build_project,
    validate_project,
)


def _stage_mock_sources(cache_dir: Path, urls_and_bytes: dict[str, bytes]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    for url, payload in urls_and_bytes.items():
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        (cache_dir / f"{key}.bin").write_bytes(payload)
        (cache_dir / f"{key}.sha256").write_text(
            f"{hashlib.sha256(payload).hexdigest()}\n",
            encoding="utf-8",
        )


def test_real_repo_manifest_and_local_rules_validate_offline() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    manifest = validate_project(repo_root / "manifest.yaml")
    assert manifest.defaults.source == "metacubex"
    assert "bank" in manifest.rulesets
    assert "broker" in manifest.rulesets


def test_build_pipeline_offline_with_attrs_includes_and_source_pin(tmp_path: Path) -> None:
    metacubex_url = "https://example.invalid/metacubex/geosite.dat"
    loyalsoldier_url = "https://example.invalid/loyalsoldier/geosite.dat"
    external_url = "https://example.invalid/external/broker.yaml"

    metacubex_dat = encode_geosite_dat(
        [
            RuleSet(
                name="apple",
                policy="Apple",
                rules=(
                    DomainRule(DomainType.SUFFIX, "apple.com"),
                    DomainRule(DomainType.SUFFIX, "apple.com.cn", frozenset({"cn"})),
                    DomainRule(DomainType.REGEX, r"^cn-cdn[0-9]+\.apple\.com$", frozenset({"cn"})),
                ),
            ),
            RuleSet(
                name="apple-intelligence",
                policy="AppleProxy",
                rules=(DomainRule(DomainType.FULL, "apple-relay.cloudflare.com"),),
            ),
        ]
    )
    loyalsoldier_dat = encode_geosite_dat(
        [
            RuleSet(
                name="apple",
                policy="Apple",
                rules=(
                    DomainRule(DomainType.SUFFIX, "apple.com"),
                    DomainRule(DomainType.FULL, "apps.mzstatic.com", frozenset({"cn"})),
                ),
            ),
        ]
    )
    external_yaml = b"payload:\n  - DOMAIN-SUFFIX,ext-broker.com\n  - IP-CIDR,10.0.0.0/8\n"

    cache_dir = tmp_path / "cache"
    _stage_mock_sources(
        cache_dir,
        {
            metacubex_url: metacubex_dat,
            loyalsoldier_url: loyalsoldier_dat,
            external_url: external_yaml,
        },
    )

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "ifast.txt").write_text("ifastgb.com\n!bad.ifastgb.com\n", encoding="utf-8")
    (rules_dir / "tiger.txt").write_text("itiger.cn\nwildcard:laohu?.com\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        f"""
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: {metacubex_url}
  loyalsoldier:
    type: geosite-dat
    url: {loyalsoldier_url}
  ext_broker:
    type: rule-list
    format: clash-yaml
    url: {external_url}
defaults:
  source: loyalsoldier
  targets: [geosite, quantumultx]
targets:
  geosite:
    enabled: true
    output: geosite.dat
  quantumultx:
    enabled: true
    output_dir: quantumultx
rulesets:
  apple:
    upstream: [apple]
    attrs: [cn]
    attr_policies:
      cn: China
    policy: Apple
  apple-intelligence:
    upstream: ["metacubex:apple-intelligence"]
    policy: AppleProxy
  ifast:
    local: [rules/ifast.txt]
    policy: iFAST
  tiger:
    local: [rules/tiger.txt]
    policy: Tiger
  bank:
    include: [ifast]
    policy: Bank
  broker:
    external: [ext_broker]
    include: [tiger]
    policy: Broker
""",
        encoding="utf-8",
    )

    output_dir = tmp_path / "dist"
    summary = build_project(manifest_path, output_dir, cache_dir=cache_dir, offline=True)

    assert (output_dir / "geosite.dat").is_file()
    assert (output_dir / "geosite.dat.sha256sum").is_file()
    assert (output_dir / "quantumultx" / "apple.list").is_file()
    assert (output_dir / "quantumultx" / "apple@cn.list").is_file()
    assert (output_dir / "quantumultx" / "ifast.list").is_file()
    assert (output_dir / "quantumultx" / "bank.list").is_file()
    assert (output_dir / "quantumultx" / "broker.list").is_file()

    apple_cn_list = (output_dir / "quantumultx" / "apple@cn.list").read_text(encoding="utf-8")
    assert "HOST,apps.mzstatic.com,China" in apple_cn_list

    broker_list = (output_dir / "quantumultx" / "broker.list").read_text(encoding="utf-8")
    assert "HOST-SUFFIX,ext-broker.com,Broker" in broker_list
    assert "HOST-SUFFIX,itiger.cn,Broker" in broker_list
    assert "HOST-WILDCARD,laohu?.com,Broker" in broker_list

    decoded = decode_geosite_dat((output_dir / "geosite.dat").read_bytes())
    assert "apple-intelligence" in decoded
    assert DomainRule(DomainType.REGEX, r"^laohu.\.com$") in decoded["broker"]

    assert summary.skipped_external_rules == {"ext_broker": {"IP-CIDR": 1}}
    metadata = json.loads((output_dir / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["default_source"] == "loyalsoldier"


def test_missing_upstream_tag_fails_closed(tmp_path: Path) -> None:
    url = "https://example.invalid/empty/geosite.dat"
    cache_dir = tmp_path / "cache"
    _stage_mock_sources(cache_dir, {url: encode_geosite_dat([])})

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        f"""
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: {url}
defaults:
  source: metacubex
rulesets:
  nonexistent:
    upstream: [does-not-exist]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="not found in source"):
        build_project(manifest_path, tmp_path / "dist", cache_dir=cache_dir, offline=True)


def test_include_cycle_rejected(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: https://example.invalid/geosite.dat
defaults:
  source: metacubex
rulesets:
  a:
    include: [b]
  b:
    include: [a]
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Cycle detected"):
        validate_project(manifest_path)
