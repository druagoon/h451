from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from h451.geoip_codec import (
    decode_geoip_dat,
    encode_geoip_dat,
)
from h451.geosite_codec import (
    decode_geosite_dat,
    encode_geosite_dat,
)
from h451.ir import (
    DomainRule,
    DomainRuleSet,
    DomainType,
    IPRule,
    IPRuleSet,
    IPType,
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
    assert manifest.defaults.domains.upstream_source == "metacubex"
    assert manifest.defaults.ips.upstream_source == "metacubex_geoip"
    assert "bank" in manifest.domains
    assert "broker" in manifest.domains
    assert "cn-lite" in manifest.domains
    assert "broker" in manifest.ips
    assert "game" in manifest.extras.clash
    assert "download" in manifest.extras.clash


def test_build_pipeline_offline_three_layers(tmp_path: Path) -> None:
    metacubex_gs_url = "https://example.invalid/metacubex/geosite.dat"
    loyalsoldier_gs_url = "https://example.invalid/loyalsoldier/geosite.dat"
    metacubex_gi_url = "https://example.invalid/metacubex/geoip.dat"
    external_url = "https://example.invalid/external/broker.yaml"

    metacubex_gs_dat = encode_geosite_dat(
        [
            DomainRuleSet(
                name="apple",
                policy="Apple",
                rules=(
                    DomainRule(DomainType.SUFFIX, "apple.com"),
                    DomainRule(DomainType.SUFFIX, "apple.com.cn", frozenset({"cn"})),
                    DomainRule(DomainType.REGEX, r"^cn-cdn[0-9]+\.apple\.com$", frozenset({"cn"})),
                ),
            ),
            DomainRuleSet(
                name="apple-intelligence",
                policy="AppleProxy",
                rules=(DomainRule(DomainType.FULL, "apple-relay.cloudflare.com"),),
            ),
        ]
    )
    loyalsoldier_gs_dat = encode_geosite_dat(
        [
            DomainRuleSet(
                name="apple",
                policy="Apple",
                rules=(
                    DomainRule(DomainType.SUFFIX, "apple.com"),
                    DomainRule(DomainType.FULL, "apps.mzstatic.com", frozenset({"cn"})),
                ),
            ),
        ]
    )
    metacubex_gi_dat, _ = encode_geoip_dat(
        [
            IPRuleSet(
                name="telegram",
                policy="Telegram",
                rules=(
                    IPRule(IPType.CIDR4, "91.108.4.0/22"),
                    IPRule(IPType.CIDR6, "2001:b28:f23d::/48"),
                ),
            ),
            IPRuleSet(
                name="cn",
                policy="China",
                rules=(IPRule(IPType.CIDR4, "1.0.1.0/24"),),
            ),
        ]
    )
    external_yaml = b"payload:\n  - DOMAIN-SUFFIX,ext-broker.com\n  - IP-CIDR,10.0.0.0/8,no-resolve\n  - IP-ASN,62041\n  - PROCESS-NAME,Foo.exe\n"

    cache_dir = tmp_path / "cache"
    _stage_mock_sources(
        cache_dir,
        {
            metacubex_gs_url: metacubex_gs_dat,
            loyalsoldier_gs_url: loyalsoldier_gs_dat,
            metacubex_gi_url: metacubex_gi_dat,
            external_url: external_yaml,
        },
    )

    rules_dir = tmp_path / "rules" / "custom"
    rules_dir.mkdir(parents=True)
    (rules_dir / "ifast.txt").write_text("ifastgb.com\n!bad.ifastgb.com\n", encoding="utf-8")
    (rules_dir / "tiger.txt").write_text(
        "itiger.cn\nwildcard:laohu?.com\nclash:PROCESS-NAME,Tiger.exe\n",
        encoding="utf-8",
    )

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        f"""
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: {metacubex_gs_url}
  loyalsoldier:
    type: geosite-dat
    url: {loyalsoldier_gs_url}
  metacubex_geoip:
    type: geoip-dat
    url: {metacubex_gi_url}
  ext_broker:
    type: rule-list
    format: clash-yaml
    url: {external_url}
defaults:
  domains:
    upstream_source: loyalsoldier
    targets: [geosite, quantumultx]
  ips:
    upstream_source: metacubex_geoip
    targets: [geoip, quantumultx]
targets:
  geosite:
    enabled: true
    output: geosite.dat
  geoip:
    enabled: true
    output: geoip.dat
  quantumultx:
    enabled: true
    output_dir: quantumultx
    ip_subdir: ip
  clash:
    enabled: true
    output_dir: clash
domains:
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
    local: [rules/custom/ifast.txt]
    policy: iFAST
  tiger:
    local: [rules/custom/tiger.txt]
    policy: Tiger
  bank:
    include: [ifast]
    policy: Bank
  broker:
    external: [ext_broker]
    include: [tiger]
    policy: Broker
ips:
  telegram:
    upstream: [telegram]
    policy: Telegram
  broker:
    external: [ext_broker]
    policy: Broker
  cn:
    upstream: [cn]
    policy: China
    targets: [geoip]
extras:
  clash:
    broker:
      local: [rules/custom/tiger.txt]
""",
        encoding="utf-8",
    )

    output_dir = tmp_path / "dist"
    summary = build_project(manifest_path, output_dir, cache_dir=cache_dir, offline=True)

    assert (output_dir / "geosite.dat").is_file()
    assert (output_dir / "geoip.dat").is_file()
    assert (output_dir / "geoip.dat.sha256sum").is_file()
    assert (output_dir / "quantumultx" / "apple@cn.list").is_file()
    assert (output_dir / "quantumultx" / "ip" / "telegram.list").is_file()
    assert (output_dir / "quantumultx" / "ip" / "broker.list").is_file()
    assert not (output_dir / "quantumultx" / "ip" / "cn.list").exists()
    assert (output_dir / "clash" / "broker.yaml").is_file()

    # Quantumult X IP lists must use 3-field syntax without no-resolve.
    qx_broker_ip = (output_dir / "quantumultx" / "ip" / "broker.list").read_text(encoding="utf-8")
    assert "IP-CIDR,10.0.0.0/8,Broker" in qx_broker_ip
    assert "IP-ASN,62041,Broker" in qx_broker_ip
    assert "no-resolve" not in qx_broker_ip

    qx_tg_ip = (output_dir / "quantumultx" / "ip" / "telegram.list").read_text(encoding="utf-8")
    assert "IP6-CIDR,2001:b28:f23d::/48,Telegram" in qx_tg_ip

    clash_broker_text = (output_dir / "clash" / "broker.yaml").read_text(encoding="utf-8")
    assert "payload:\n  - PROCESS-NAME,Tiger.exe\n" in clash_broker_text
    clash_broker = yaml.safe_load(clash_broker_text)
    assert clash_broker == {"payload": ["PROCESS-NAME,Tiger.exe"]}

    decoded_gs = decode_geosite_dat((output_dir / "geosite.dat").read_bytes())
    assert "apple-intelligence" in decoded_gs
    assert DomainRule(DomainType.REGEX, r"^laohu.\.com$") in decoded_gs["broker"]

    decoded_gi = decode_geoip_dat((output_dir / "geoip.dat").read_bytes())
    assert set(decoded_gi.keys()) == {"broker", "cn", "telegram"}

    assert summary.skipped_external_rules == {"ext_broker": {"PROCESS-NAME": 1}}
    metadata = json.loads((output_dir / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["defaults"]["domains"]["upstream_source"] == "loyalsoldier"
    assert metadata["defaults"]["ips"]["upstream_source"] == "metacubex_geoip"
    assert metadata["clash_extras"] == [{"count": 1, "name": "broker"}]


def test_completeness_check_rejects_unconsumed_mixed_entries(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules" / "custom"
    rules_dir.mkdir(parents=True)
    (rules_dir / "game.txt").write_text("wowhead.com\nclash:PROCESS-NAME,CurseForge.exe\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: https://example.invalid/geosite.dat
defaults:
  domains:
    upstream_source: metacubex
domains:
  game:
    local: [rules/custom/game.txt]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="contains 'clash:' rules"):
        validate_project(manifest_path)


def test_completeness_check_rejects_orphan_file_under_custom(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules" / "custom"
    rules_dir.mkdir(parents=True)
    (rules_dir / "used.txt").write_text("example.com\n", encoding="utf-8")
    (rules_dir / "orphan.txt").write_text("unused.example.com\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: https://example.invalid/geosite.dat
defaults:
  domains:
    upstream_source: metacubex
domains:
  used:
    local: [rules/custom/used.txt]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"Unreferenced local rule file.*orphan\.txt"):
        validate_project(manifest_path)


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
  domains:
    upstream_source: metacubex
domains:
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
  domains:
    upstream_source: metacubex
domains:
  a:
    include: [b]
  b:
    include: [a]
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Cycle detected"):
        validate_project(manifest_path)


def test_local_only_manifest_omits_defaults_and_uses_default_targets(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules" / "custom"
    rules_dir.mkdir(parents=True)
    (rules_dir / "local.txt").write_text("example.com\nip-cidr:192.0.2.0/24\n", encoding="utf-8")

    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources: {}
domains:
  demo:
    local: [rules/custom/local.txt]
ips:
  demo:
    local: [rules/custom/local.txt]
""",
        encoding="utf-8",
    )

    manifest = validate_project(manifest_path)
    assert manifest.defaults.domains.upstream_source is None
    assert [t.value for t in manifest.defaults.domains.targets] == ["geosite", "quantumultx"]
    assert manifest.defaults.ips.upstream_source is None
    assert [t.value for t in manifest.defaults.ips.targets] == ["geoip", "quantumultx"]


@pytest.mark.parametrize(("disabled", "enabled"), [("geosite", "geoip"), ("geoip", "geosite")])
def test_metadata_omits_tags_for_disabled_database(tmp_path: Path, disabled: str, enabled: str) -> None:
    (tmp_path / "rules.txt").write_text("example.com\nip-cidr:192.0.2.0/24\n", encoding="utf-8")
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        f"""
version: 1
sources: {{}}
targets:
  {disabled}:
    enabled: false
domains:
  demo:
    local: [rules.txt]
ips:
  demo:
    local: [rules.txt]
""",
        encoding="utf-8",
    )
    output = tmp_path / "dist"
    build_project(manifest_path, output, cache_dir=tmp_path / "cache", offline=True)
    meta = json.loads((output / "metadata.json").read_text(encoding="utf-8"))
    assert meta[f"{disabled}_tags"] == []
    assert [item["tag"] for item in meta[f"{enabled}_tags"]] == ["demo"]


def test_unprefixed_domain_upstream_requires_default_source(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources: {}
domains:
  demo:
    upstream: [apple]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"defaults\.domains\.upstream_source"):
        validate_project(manifest_path)


def test_unprefixed_ip_upstream_requires_default_source(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources: {}
domains: {}
ips:
  demo:
    upstream: [cn]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"defaults\.ips\.upstream_source"):
        validate_project(manifest_path)


def test_old_flat_defaults_keys_rejected(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        """
version: 1
sources:
  metacubex:
    type: geosite-dat
    url: https://example.invalid/geosite.dat
defaults:
  geosite_source: metacubex
domains:
  demo:
    upstream: [apple]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="geosite_source"):
        validate_project(manifest_path)
