"""Check built rule databases and classical providers with Mihomo."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml


def check(mihomo: str, dist: Path) -> None:
    """Run Mihomo against the rules listed in the build metadata."""
    meta = json.loads((dist / "metadata.json").read_text(encoding="utf-8"))
    rules: list[str] = []
    providers = {}
    for item in meta["geosite_tags"]:
        tag = item["tag"]
        rules.append(f"GEOSITE,{tag},DIRECT")
        rules.extend(f"GEOSITE,{tag}@{attr},DIRECT" for attr in item["attrs"])

    # Mihomo -t loads inline providers but only checks references to file providers.
    paths = {Path(path).stem: dist / path for path in meta["files"] if path.endswith(".yaml")}
    for item in meta["clash_extras"]:
        name = item["name"]
        path = paths[name]
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))["payload"]
        if not isinstance(payload, list) or len(payload) != item["count"]:
            raise ValueError(f"Expected {item['count']} rules in {path}")
        providers[f"extra-{name}"] = {"type": "inline", "behavior": "classical", "payload": payload}
        rules.append(f"RULE-SET,extra-{name},DIRECT")

    rules.extend(f"GEOIP,{item['tag']},DIRECT,no-resolve" for item in meta["geoip_tags"])
    rules.append("MATCH,DIRECT")
    data = {"geodata-mode": True, "geo-auto-update": False, "rule-providers": providers, "rules": rules}

    # Mihomo can delete invalid databases from its working directory.
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        for kind in ("geosite", "geoip"):
            if meta[f"{kind}_tags"]:
                shutil.copyfile(dist / f"{kind}.dat", work / f"{kind}.dat")
        config = work / "config.yaml"
        config.write_text(yaml.safe_dump(data), encoding="utf-8")
        result = subprocess.run(
            [mihomo, "-t", "-d", work, "-f", config],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    print(result.stdout, end="")
    # Mihomo logs invalid classical rules as warnings and still exits successfully.
    if result.returncode or "parse classical rule [" in result.stdout:
        raise SystemExit(1)


if __name__ == "__main__":
    check(sys.argv[1], Path(sys.argv[2]))
