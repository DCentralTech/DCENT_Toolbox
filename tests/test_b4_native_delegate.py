"""Run the integrated release check against the native A126/Plus build wrapper."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2] / "dcentos"
CASES = ("test_actual_nopic_preflight_reaches_only_the_shared_provisioning_transaction",
         "test_nopic_early_success_fake_or_redirected_delegate_and_missing_provision_refuse",
         "test_nopic_requires_the_reviewed_regular_mountpoint_helper")


def test_candidate_delegate_and_redirect_controls(tmp_path):
    ci = PROJECT / "scripts/ci_offline_gates.sh"
    fixture = PROJECT / "scripts/test_media_gate_delegates.py"
    code = """
import importlib.util, pathlib, sys, unittest
testfile, ci, project, *names = sys.argv[1:]
spec = importlib.util.spec_from_file_location("b4_delegate", testfile)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.PROJECT = pathlib.Path(project)
module.CI = pathlib.Path(ci)
suite = unittest.TestSuite(module.MediaDelegateContracts(n) for n in names)
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.testsRun == len(names) and not result.skipped and result.wasSuccessful() else 1)
"""
    result = subprocess.run([sys.executable, "-I", "-c", code, fixture, ci, PROJECT, *CASES],
                            cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    print(json.dumps({"integrated": "B4-07 mountpoint helper SHA-256 and non-symlink guard active",
                      "expected": CASES,
                      "sources": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ci, fixture)}}))
