"""Explicit release qualification. Supply --b10-run-spec, and select a preregistered ID."""
import importlib.util
import json
from pathlib import Path

import pytest


CHECKER = Path(__file__).resolve().parents[4] / "tools/trackb/b10/contract/check_published_mining.py"
spec = importlib.util.spec_from_file_location("b10_release_gate", CHECKER)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def pytest_generate_tests(metafunc):
    name = metafunc.config.getoption("--b10-run-spec")
    if not name:
        raise pytest.UsageError("post-freeze qualification requires --b10-run-spec")
    run = json.loads(Path(name).read_bytes(), object_pairs_hook=gate.unique)
    selected = gate.load(gate.pinned(Path(run["receipt_root"]), run["roster"]))
    rows = gate.selection(selected, run["candidate"])
    names = [row["test_id"] for row in rows.values()]
    if not (names and len(names) == len(set(names)) == run["expected_count"]
            and set(names) == set(run["preregistered_ids"]) and len(names) == len(run["preregistered_ids"])):
        raise pytest.UsageError("literal test IDs and expected count differ from the preregistered roster")
    metafunc.parametrize("shipping_tuple", [(run, ident) for ident in names], ids=names)


def test_shipping_tuple(shipping_tuple):
    run, ident = shipping_tuple
    args = ["post", "--tuple-id", ident, "--candidate", run["candidate"], "--receipt-root", run["receipt_root"],
            "--channels", run["channels"], "--staging", run["staging"], "--rg15-receipts", run["rg15_receipts"],
            "--rg36-receipts", run["rg36_receipts"]]
    for kind in ("roster", "review"):
        args.extend(["--" + kind, run[kind]["file"], "--" + kind + "-sha256", run[kind]["sha256"]])
    assert gate.main(args) == 0
