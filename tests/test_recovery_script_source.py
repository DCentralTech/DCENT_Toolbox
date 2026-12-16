"""Host-only checks of the real companion-script resolver and snapshot."""
from dataclasses import replace
import hashlib
from pathlib import Path

import pytest

from dcent_toolbox.core import recovery_script_source as source


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    root = tmp_path / "dcentos"
    (root / "scripts/lib").mkdir(parents=True)
    files = {
        "scripts/revert_to_stock_xil.sh": b'#!/bin/sh\n. "$(dirname "$0")/lib/revert_common.sh"\n',
        "scripts/lib/revert_common.sh": b"# inert fixture helper\n",
    }
    for name, data in files.items():
        (root / name).write_bytes(data)
    binding = next(item for item in source.EXTERNAL_RECOVERY_SCRIPT_BINDINGS
                   if item.binding_id == "external-revert-script.am2-xil")
    fixture = replace(binding, source_sha256s=tuple(
        ("projects/dcentos/" + name, hashlib.sha256(data).hexdigest())
        for name, data in files.items()))
    monkeypatch.setattr(source, "EXTERNAL_RECOVERY_SCRIPT_BINDINGS", (fixture,))
    return root, files


def test_snapshot_retains_verified_script_and_helper_after_checkout_changes(checkout):
    root, files = checkout
    with source.materialize_pinned_recovery_script(root, "scripts/revert_to_stock_xil.sh") as script:
        snapshot = script.parent.parent
        for name, data in files.items():
            (root / name).write_bytes(b"unreviewed replacement\n")
            assert (snapshot / name).read_bytes() == data
        assert script.read_bytes() == files["scripts/revert_to_stock_xil.sh"]
    assert not snapshot.exists()


@pytest.mark.parametrize("member", ("scripts/revert_to_stock_xil.sh", "scripts/lib/revert_common.sh"))
@pytest.mark.parametrize("mutation", ("edit", "empty", "delete", "directory", "oversize"))
def test_any_script_or_helper_change_refuses_before_snapshot(checkout, member, mutation):
    root, _ = checkout
    path = root / member
    if mutation == "edit":
        path.write_bytes(path.read_bytes() + b"echo unauthorized\n")
    elif mutation == "empty":
        path.write_bytes(b"")
    elif mutation == "oversize":
        path.write_bytes(b"x" * (1024 * 1024 + 1))
    else:
        path.unlink()
        if mutation == "directory":
            path.mkdir()
    with pytest.raises((source.RecoveryScriptSourceError, OSError)):
        with source.materialize_pinned_recovery_script(root, "scripts/revert_to_stock_xil.sh"):
            pytest.fail("unverified script reached the execution boundary")


@pytest.mark.parametrize("relative", (
    "", "scripts/../scripts/revert_to_stock_xil.sh", "/scripts/revert_to_stock_xil.sh",
    "scripts/revert_to_stock_xil.sh ", "scripts/unregistered.sh", "../other.sh",
))
def test_only_exact_registered_script_names_resolve(checkout, relative):
    root, _ = checkout
    with pytest.raises(source.RecoveryScriptSourceError):
        source.read_pinned_recovery_script(root, relative)


def test_cleanup_also_runs_when_child_fails(checkout):
    root, _ = checkout
    with pytest.raises(RuntimeError, match="child interrupted"):
        with source.materialize_pinned_recovery_script(root, "scripts/revert_to_stock_xil.sh") as script:
            snapshot = script.parent.parent
            raise RuntimeError("child interrupted")
    assert not snapshot.exists()


def test_checkout_environment_cannot_supply_new_expected_hash(checkout, monkeypatch):
    root, _ = checkout
    path = root / "scripts/revert_to_stock_xil.sh"
    path.write_bytes(b"unreviewed\n")
    monkeypatch.setenv("DCENT_RECOVERY_SCRIPT_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    monkeypatch.setenv("DCENT_OS_SOURCE", str(root))
    with pytest.raises(source.RecoveryScriptSourceError, match="SHA-256 differs"):
        source.read_pinned_recovery_script(root, "scripts/revert_to_stock_xil.sh")


def test_real_companion_dependency_closure_matches_registry():
    root = Path(__file__).resolve().parents[2] / "dcentos"
    if not root.is_dir():
        pytest.skip("companion source checkout absent")
    for binding in source.EXTERNAL_RECOVERY_SCRIPT_BINDINGS:
        relative = binding.script_path.removeprefix("projects/dcentos/")
        result = source.read_pinned_recovery_script(root, relative)
        assert relative in dict(result.files)
