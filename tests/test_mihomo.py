"""Exercise the release configuration with the actual Mihomo parser."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


@pytest.fixture
def mihomo() -> str:
    binary = os.environ.get("MIHOMO") or shutil.which("mihomo")
    if not binary:
        pytest.skip("Set MIHOMO or install mihomo to run the client checks")
    return binary


def _direct_rule(rule: str) -> str:
    # A classical provider omits the policy, which precedes any no-resolve option.
    body, _, option = rule.rpartition(",")
    if "," in body and option.strip().lower() == "no-resolve":
        return f"{body},DIRECT,no-resolve"
    return f"{rule},DIRECT"


def _check_config(mihomo: str, dist: Path, config: Path) -> subprocess.CompletedProcess[str]:
    meta = json.loads((dist / "metadata.json").read_text(encoding="utf-8"))
    rules: list[str] = []
    providers = {}
    for item in meta["geosite_tags"]:
        tag = item["tag"]
        rules.append(f"GEOSITE,{tag},DIRECT")
        rules.extend(f"GEOSITE,{tag}@{attr},DIRECT" for attr in item["attrs"])

    for item in meta["clash_extras"]:
        name = item["name"]
        path = f"clash/{name}.yaml"
        providers[f"extra-{name}"] = {"type": "file", "behavior": "classical", "path": path}
        rules.append(f"RULE-SET,extra-{name},DIRECT")
        # Mihomo -t checks file provider references without loading their payloads.
        payload = yaml.safe_load((dist / path).read_text(encoding="utf-8"))["payload"]
        assert len(payload) == item["count"], path
        rules.extend(_direct_rule(rule) for rule in payload)

    rules.extend(f"GEOIP,{item['tag']},DIRECT,no-resolve" for item in meta["geoip_tags"])
    rules.append("MATCH,DIRECT")
    data = {"geodata-mode": True, "geo-auto-update": False, "rule-providers": providers, "rules": rules}
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    return subprocess.run([mihomo, "-t", "-d", dist, "-f", config], capture_output=True, text=True, check=False)


def test_release_artifacts(mihomo: str, tmp_path: Path) -> None:
    if "H451_DIST" not in os.environ:
        pytest.skip("Set H451_DIST to the build output to check release artifacts")
    result = _check_config(mihomo, Path(os.environ["H451_DIST"]), tmp_path / "smoke.yaml")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("kind", ["PROCESS-NAME", "PROCES-NAME"])
def test_clash_provider_rules(mihomo: str, tmp_path: Path, kind: str) -> None:
    meta = {"geosite_tags": [], "geoip_tags": [], "clash_extras": [{"name": "demo", "count": 2}]}
    (tmp_path / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    (tmp_path / "clash").mkdir()
    payload = [f"{kind},Example.exe", "IP-CIDR,192.0.2.0/24,no-resolve"]
    (tmp_path / "clash/demo.yaml").write_text(yaml.safe_dump({"payload": payload}), encoding="utf-8")

    result = _check_config(mihomo, tmp_path, tmp_path / "smoke.yaml")
    log = result.stdout + result.stderr
    if kind == "PROCESS-NAME":
        assert result.returncode == 0, log
    else:
        assert result.returncode != 0 and kind in log, log
