# SPDX-License-Identifier: GPL-3.0-only
"""Qualify only lane runtime/contracts while checking the digest-pinned offline K210 corpus."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
PROJECT = ROOT / "projects/dcentos-avalon"


def test_k210_corpus_on_lane(tmp_path):
    output = tmp_path / "report.json"
    runner = PROJECT / "scripts/k210_gauntlet.py"
    manifest = PROJECT / "gauntlet/k210_models.json"
    subprocess.run([sys.executable, runner, "--manifest", manifest, "--repo-root", ROOT,
                    "report", "--corpus", "required", "--json-out", output], check=True)
    counts = json.loads(output.read_bytes())["counts"]
    assert counts["targets"] == 21 and counts["production_ready"] == 0
    assert counts["verified_held_profiles"] == counts["held_firmware_profiles"] == 12
    profiles = json.loads(manifest.read_bytes())["firmware_profiles"]
    assert len(profiles) == 12
    out = ROOT / ".b8/08"
    out.mkdir(parents=True, exist_ok=True)
    (out / "gauntlet.json").write_text(json.dumps({"counts": counts, "runner_sha256":
        hashlib.sha256(runner.read_bytes()).hexdigest(), "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "report_sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "repo_root": str(ROOT),
        "policy": "required", "witness_bundles": 0}, indent=2) + "\n")
