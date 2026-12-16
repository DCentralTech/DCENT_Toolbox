"""Run the release BIP320 source gate against the BB owner's actual sources."""

import hashlib
from pathlib import Path
import subprocess


PROJECT = Path(__file__).absolute().parents[2] / "dcentos"


def test_packaged_bip320_guard_and_mutation_controls():
    gate = PROJECT / "scripts/ci_offline_gates.sh"
    control = PROJECT / "scripts/test_bip320_bangate_negative_control.sh"
    owner = PROJECT / "dcentrald/dcentrald/src"
    for name in ("s19j_hybrid_mining", "am3_bb_mining", "serial_mining", "work_dispatcher"):
        source = owner / (name + ".rs")
        print(source.name, hashlib.sha256(source.read_bytes()).hexdigest())

    # Extract the identical production function and its call. The release script
    # also invokes unrelated host-wide gates, which have their own runner.
    lines = gate.read_text().splitlines()
    start = lines.index("bip320_rejection_guard_check() {")
    end = lines.index("bip320_rejection_guard_check", start)
    shell = "\n".join(["set -eu", 'pass() { echo "$1"; }', 'fail() { echo "$1"; exit 1; }',
                       *lines[start:end + 1]])
    safe_env = {"PATH": "/bin:/usr/bin"}
    result = subprocess.run(["sh"], input=shell, cwd=PROJECT, env=safe_env,
                            text=True, capture_output=True, timeout=45)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "W6.5-6 bip320-rejection-guard: no version_bits_raw" in result.stdout

    control_result = subprocess.run(["sh", str(control)], cwd=PROJECT, env=safe_env,
                                    text=True, capture_output=True, timeout=45)
    assert control_result.returncode == 0, control_result.stdout + control_result.stderr
    assert "BIP320_BANGATE_NEGATIVE_CONTROL_OK" in control_result.stdout
