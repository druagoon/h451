"""Exercise the release check with built providers and a real Mihomo binary."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from h451.pipeline import build_project


@pytest.mark.parametrize(
    ("rule", "valid"),
    [
        ("PROCESS-NAME,Example.exe", True),
        ("PROCES-NAME,Example.exe", False),
        ("MATCH,DIRECT", False),
        ("RULE-SET,extra-demo", False),
    ],
)
def test_clash_provider_rules(tmp_path: Path, rule: str, valid: bool) -> None:
    binary = os.environ.get("MIHOMO") or shutil.which("mihomo")
    if not binary:
        pytest.skip("Set MIHOMO or install mihomo to run the client checks")

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        """version: 1
sources: {}
domains: {}
targets:
  clash:
    output_dir: providers
extras:
  clash:
    demo:
      local: [demo.txt]
""",
        encoding="utf-8",
    )
    (tmp_path / "demo.txt").write_text(f"clash:{rule}\nclash:IP-CIDR,192.0.2.0/24,no-resolve\n", encoding="utf-8")
    dist = tmp_path / "dist"
    build_project(manifest, dist, cache_dir=tmp_path / "cache", offline=True)

    script = Path(__file__).resolve().parents[1] / "scripts/check_mihomo.py"
    result = subprocess.run([sys.executable, script, binary, dist], capture_output=True, text=True, check=False)
    log = result.stdout + result.stderr
    if valid:
        assert result.returncode == 0, log
    else:
        assert result.returncode != 0 and rule in log, log
