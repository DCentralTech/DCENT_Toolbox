"""Tests for the DCENT_OS fleet OTA rail (`dcent ota update-fleet`).

These tests cover the promotion of `dcent ota` from a BitAxe-only HTTP push to
a NON-LAB fleet rail that updates installed DCENT_OS Antminer/WhatsMiner fleets
via the PROVEN on-device A/B sysupgrade + fw_setenv slot-swap. The rail reuses
`core.installer.create_install_plan` + `execute_install`; these tests inject
fakes for those seams (`_create_plan_fn` / `_execute_install_fn` / `_observe_fn`)
so NO live miner is ever contacted.

Coverage:
* dry-run plan (no device contact)
* confirmation_required without --yes (JSON/CSV fail-closed)
* proof-ladder climb: blocked -> failed -> flash_verified -> expected_version_observed
* batch fan-out across multiple targets
* the "generic flash success is NOT verified OTA" honesty contract
* package signature gating (unsigned blocked unless lab override)
* AutoUpgrade scheduler reuse (schedule-fleet registers a job, no device contact)
* transport OTAWWW upload-only honesty (BitAxe www.bin)
"""

from __future__ import annotations

from pathlib import Path

import argparse
import asyncio
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


def test_update_fleet_registers_canonical_am2_lab_flag_with_compat_alias(capsys):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)

    canonical = parser.parse_args([
        "ota",
        "update-fleet",
        "203.0.113.109",
        "--package",
        "signed-am2-sysupgrade.tar",
        "--accept-am2-persistent-lab",
    ])
    assert canonical.accept_am2_persistent_beta is True

    compatibility = parser.parse_args([
        "ota",
        "update-fleet",
        "203.0.113.109",
        "--package",
        "signed-am2-sysupgrade.tar",
        "--accept-am2-persistent-beta",
    ])
    assert compatibility.accept_am2_persistent_beta is True

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["ota", "update-fleet", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--accept-am2-persistent-lab" in help_text
    assert "--accept-am2-persistent-beta" not in help_text


# ----------------------------------------------------------------------
# Fakes — never contact a live miner
# ----------------------------------------------------------------------


class _FakePlan:
    """Stand-in for core.installer.InstallPlan."""

    def __init__(self, *, blocked=False, outcome="supported", blockers=None, method="target_sysupgrade"):
        self._blocked = blocked
        self.planner_outcome = outcome
        self.blockers = blockers or []
        self.method = method

    @property
    def is_blocked(self):
        return self._blocked


class _FakeResult:
    """Stand-in for core.installer.InstallResult."""

    def __init__(self, *, success, post_verify="", error="", stage1_log=""):
        self.success = success
        self.post_verify = post_verify
        self.error = error
        self.stage1_log = stage1_log


async def _ladder_present_probe(miner):
    """OTA-2 gate fake: the target reports the U-Boot auto-revert ladder."""
    return ota.LADDER_POSTURE_PRESENT


class _FakeManifest:
    def __init__(self, version="", board_target="", model=""):
        self.version = version
        self.board_target = board_target
        self.model = model
        self.device_model = model


class _FakePackage:
    """Stand-in for core.install_package.InstallPackage."""

    def __init__(self, *, signature_status="signed", errors=None, manifest=None):
        self._signature_status = signature_status
        self._errors = errors or []
        self.manifest = manifest or _FakeManifest()

    @property
    def signature_status(self):
        return self._signature_status

    def validate(self):
        return list(self._errors)


def _patch_package(monkeypatch, package):
    """Make InstallPackage.load (as imported inside run_update_fleet) return our fake."""
    import dcent_toolbox.core.install_package as ipkg

    def load(path):
        package.source_path = str(path)
        package.source_archive_bytes = Path(path).read_bytes()
        return package

    monkeypatch.setattr(ipkg.InstallPackage, "load", staticmethod(load))


def _ns(**kwargs):
    return argparse.Namespace(**kwargs)


def _json_out(capsys):
    out = capsys.readouterr().out
    return json.loads(out)


# ----------------------------------------------------------------------
# Local-only artifact validation + signature gating
# ----------------------------------------------------------------------


def test_fleet_unsigned_package_blocked_without_lab_override(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    _patch_package(monkeypatch, _FakePackage(signature_status="unsigned"))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.1")])

    args = _ns(
        output_format="table",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_unsigned_package_lab_only=False,
        dry_run=True,
    )
    ota.run_update_fleet(args)

    out = capsys.readouterr().out
    assert "requires a signed package" in out
    # Never reached the plan stage.
    assert "Dry-Run" not in out


def test_fleet_invalid_package_blocked_before_contact(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "bad.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    _patch_package(
        monkeypatch,
        _FakePackage(signature_status="signed", errors=["Invalid rootfs magic: deadbeef"]),
    )
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.1")])

    args = _ns(
        output_format="table",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_unsigned_package_lab_only=False,
        dry_run=True,
    )
    ota.run_update_fleet(args)

    out = capsys.readouterr().out
    assert "Package validation failed" in out


# ----------------------------------------------------------------------
# Dry-run plan — no device contact
# ----------------------------------------------------------------------


def test_fleet_dry_run_emits_plan_without_contact(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    manifest = _FakeManifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="S19j Pro")
    _patch_package(monkeypatch, _FakePackage(manifest=manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.1"), Miner(ip="10.0.0.2")])

    # Poison the installer seam: dry-run must NEVER call it.
    async def _boom(*a, **k):  # pragma: no cover - must not be hit
        raise AssertionError("dry-run contacted the installer")

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_unsigned_package_lab_only=False,
        dry_run=True,
        _create_plan_fn=_boom,
        _execute_install_fn=_boom,
    )
    ota.run_update_fleet(args)

    payload = _json_out(capsys)
    rows = payload["results"]
    assert len(rows) == 2
    for row in rows:
        assert row["ota_state"] == ota.OTA_STATE_DRY_RUN_READY
        assert row["proof_ladder_state"] == "dry_run_ready"
        assert row["confirmation_state"] == ota.CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN
        assert row["upload_state"] == ota.OTA_UPLOAD_NOT_STARTED
        assert row["expected_version"] == "1.4.0"
        assert row["expected_board_target"] == "am2-s19jpro-zynq"
        assert row["rollback_state"] == "not_flashed_original_slot_active"


# ----------------------------------------------------------------------
# confirmation_required without --yes (JSON/CSV fail-closed)
# ----------------------------------------------------------------------


def test_fleet_json_without_yes_is_confirmation_required_no_contact(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    _patch_package(monkeypatch, _FakePackage())
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.1")])

    async def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("confirmation_required path contacted the installer")

    # No `yes` attribute (mirrors argparse.SUPPRESS default) and no dry_run.
    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_unsigned_package_lab_only=False,
        dry_run=False,
        _create_plan_fn=_boom,
        _execute_install_fn=_boom,
    )
    ota.run_update_fleet(args)

    payload = _json_out(capsys)
    rows = payload["results"]
    assert len(rows) == 1
    assert rows[0]["ota_state"] == ota.OTA_STATE_CONFIRMATION_REQUIRED
    assert rows[0]["proof_ladder_state"] == "confirmation_required"
    assert rows[0]["confirmation_state"] == ota.CONFIRMATION_STATE_REQUIRED
    assert rows[0]["success"] is False


def test_fleet_csv_without_yes_is_confirmation_required(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    _patch_package(monkeypatch, _FakePackage())
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.1")])

    args = _ns(
        output_format="csv",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_unsigned_package_lab_only=False,
        dry_run=False,
    )
    ota.run_update_fleet(args)

    out = capsys.readouterr().out
    reader = csv.DictReader(io.StringIO(out))
    rows = list(reader)
    assert len(rows) == 1
    assert rows[0]["ota_state"] == ota.OTA_STATE_CONFIRMATION_REQUIRED
    assert rows[0]["proof_ladder_state"] == "confirmation_required"


# ----------------------------------------------------------------------
# Proof-ladder climb — direct classification unit tests
# ----------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def test_classify_blocked_plan_reports_failed_no_write():
    miner = Miner(ip="10.0.0.5")
    blocked_plan = _FakePlan(blocked=True, outcome="evidence-gap", blockers=["gate 8a: unsigned"])

    async def fake_create(*a, **k):
        return blocked_plan

    async def fake_execute(*a, **k):  # pragma: no cover - must not run on a blocked plan
        raise AssertionError("execute_install must not run when the plan is blocked")

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="",
            accept_am2_persistent_beta=False,
            am2_recovery_staged=False,
            accept_unsigned_package_lab_only=False,
            expected_metadata={},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_BLOCKED
    assert data["proof_ladder_state"] == "failed"  # blocked is NOT progress
    assert data["rollback_state"] == "not_flashed_original_slot_active"
    assert results[0].success is False


def test_runtime_only_plan_is_blocked_before_fleet_ota_execute():
    miner = Miner(ip="10.0.0.55")

    async def fake_create(*a, **k):
        return _FakePlan(outcome="runtime-only", method="runtime")

    async def fake_execute(*a, **k):  # pragma: no cover - must not run on a runtime-only plan
        raise AssertionError("fleet OTA must not execute runtime-only plans")

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata={"version": "1.4.0"},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
        )
    )

    data = results[0].data
    assert results[0].success is False
    assert data["ota_state"] == ota.OTA_STATE_BLOCKED
    assert data["upload_state"] == "not_attempted"
    assert data["verification_state"] == "not_attempted"
    assert data["proof_scope"] == "planner_refused_no_write"
    assert data["rollback_state"] == "not_flashed_original_slot_active"
    assert "outcome=runtime-only" in data["detail"]
    assert "install_method=runtime" in data["detail"]


def test_classify_failed_flash_is_fail_closed_original_slot_active():
    miner = Miner(ip="10.0.0.6")

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(success=False, error="V1-V14 verification failed")

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata={"version": "1.4.0"},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FAILED
    assert data["proof_ladder_state"] == "failed"
    # Fail-closed: env never flipped, original slot still booting.
    assert data["rollback_state"] == "not_flashed_original_slot_active"
    assert "original slot still active" in data["detail"]


def test_classify_flash_verified_without_telemetry_does_not_claim_version():
    """HONESTY: a successful A/B flash whose telemetry can't be read stays at
    flash_verified — it MUST NOT be promoted to expected_version_observed."""
    miner = Miner(ip="10.0.0.7")

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(
            success=True,
            post_verify="Target sysupgrade dual-slot flash + V1-V14 cold-boot proof verified",
            stage1_log='{"match": true, "uboot": "[4/5] U-Boot env updated: firmware=2"}',
        )

    async def fake_observe(_miner):
        return {}  # telemetry unreadable

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata={"version": "1.4.0", "board_target": "am2-s19jpro-zynq", "device_model": "S19j Pro"},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
            observe_fn=fake_observe,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    # On the canonical ladder, flash_verified maps to upload_accepted (NOT
    # expected_version_observed). This is the crux of the honesty contract.
    assert data["proof_ladder_state"] == "upload_accepted"
    assert data["proof_ladder_state"] != "expected_version_observed"
    assert data["flipped_slot"] == "2"
    assert data["rollback_state"] == "slot_committed_after_readback"
    assert results[0].success is True  # the flash itself succeeded


def test_classify_expected_version_observed_only_on_telemetry_match():
    miner = Miner(ip="10.0.0.8")
    expected = {"version": "1.4.0", "board_target": "am2-s19jpro-zynq", "device_model": "S19j Pro"}

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(
            success=True,
            post_verify="A/B sysupgrade verified",
            stage1_log='{"match": true} [4/5] U-Boot env updated: firmware=1',
        )

    async def fake_observe(_miner):
        return {"version": "v1.4.0", "board_target": "am2-s19jpro-zynq", "device_model": "S19j Pro"}

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata=expected,
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
            observe_fn=fake_observe,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert data["proof_ladder_state"] == "expected_version_observed"
    assert data["flipped_slot"] == "1"
    # Honest scope: rollback/mining proof still NOT claimed.
    assert "rollback and mining proof not observed" in data["detail"]
    assert data["proof_scope"] == "expected_version_board_model_after_ab_flash"


def test_classify_version_mismatch_stays_flash_verified():
    """A telemetry read that DISAGREES with the manifest must not promote to
    expected_version_observed — the flash is verified but the version is wrong."""
    miner = Miner(ip="10.0.0.9")
    expected = {"version": "1.4.0", "board_target": "am2-s19jpro-zynq", "device_model": "S19j Pro"}

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(success=True, post_verify="A/B sysupgrade verified")

    async def fake_observe(_miner):
        return {"version": "1.3.0", "board_target": "am2-s19jpro-zynq", "device_model": "S19j Pro"}

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata=expected,
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
            observe_fn=fake_observe,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    assert data["proof_ladder_state"] == "upload_accepted"
    assert "NOT observed" in data["detail"]


def test_classify_observe_exception_does_not_downgrade_real_flash():
    miner = Miner(ip="10.0.0.10")

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(success=True, post_verify="A/B sysupgrade verified")

    async def fake_observe(_miner):
        raise RuntimeError("network down")

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata={"version": "1.4.0"},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
            observe_fn=fake_observe,
        )
    )
    data = results[0].data
    # The flash succeeded; an observation failure keeps us at flash_verified,
    # it does NOT flip the result to FAILED.
    assert data["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    assert results[0].success is True
    assert "telemetry read failed" in data["detail"]


def test_classify_create_plan_raises_is_failed_before_plan():
    miner = Miner(ip="10.0.0.11")

    async def fake_create(*a, **k):
        raise RuntimeError("ssh exploded")

    async def fake_execute(*a, **k):  # pragma: no cover
        raise AssertionError("execute must not run when create_plan raised")

    results = _run(
        ota._run_fleet_ota(
            [miner],
            package=_FakePackage(),
            password="",
            artifact_dir="",
            accept_am2_persistent_beta=False,
            am2_recovery_staged=False,
            accept_unsigned_package_lab_only=False,
            expected_metadata={},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
        )
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FAILED
    assert data["proof_scope"] == "failed_before_plan"


# ----------------------------------------------------------------------
# Batch fan-out
# ----------------------------------------------------------------------


def test_fleet_batch_fan_out_mixed_outcomes():
    miners = [Miner(ip="10.0.0.20"), Miner(ip="10.0.0.21"), Miner(ip="10.0.0.22")]
    expected = {"version": "1.4.0", "board_target": "am2", "device_model": "S19j"}

    async def fake_create(miner, *a, **k):
        if miner.ip == "10.0.0.22":
            return _FakePlan(blocked=True, outcome="evidence-gap", blockers=["no root ssh"])
        return _FakePlan()

    async def fake_execute(miner, *a, **k):
        if miner.ip == "10.0.0.21":
            return _FakeResult(success=False, error="flash failed")
        return _FakeResult(success=True, post_verify="A/B sysupgrade verified")

    async def fake_observe(miner):
        if miner.ip == "10.0.0.20":
            return {"version": "1.4.0", "board_target": "am2", "device_model": "S19j"}
        return {}

    results = _run(
        ota._run_fleet_ota(
            miners,
            package=_FakePackage(),
            password="",
            artifact_dir="/art",
            accept_am2_persistent_beta=True,
            am2_recovery_staged=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata=expected,
            signature_status="signed",
            concurrency=3,
            show_progress=False,
            create_plan_fn=fake_create,
            ladder_probe_fn=_ladder_present_probe,
            execute_install_fn=fake_execute,
            observe_fn=fake_observe,
        )
    )
    by_ip = {r.miner.ip: r.data for r in results}
    assert by_ip["10.0.0.20"]["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert by_ip["10.0.0.21"]["ota_state"] == ota.OTA_STATE_FAILED
    assert by_ip["10.0.0.22"]["ota_state"] == ota.OTA_STATE_BLOCKED
    # Order is preserved by run_batch.
    assert [r.miner.ip for r in results] == ["10.0.0.20", "10.0.0.21", "10.0.0.22"]


def test_fleet_end_to_end_yes_executes_and_reports_json(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    manifest = _FakeManifest(version="1.4.0", board_target="am2", model="S19j")
    _patch_package(monkeypatch, _FakePackage(manifest=manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.30")])

    async def fake_create(*a, **k):
        return _FakePlan()

    async def fake_execute(*a, **k):
        return _FakeResult(success=True, post_verify="A/B verified [4/5] U-Boot env updated: firmware=2")

    async def fake_observe(_miner):
        return {"version": "1.4.0", "board_target": "am2", "device_model": "S19j"}

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="/art",
        accept_am2_persistent_beta=True,
        am2_recovery_staged=True,
        accept_unsigned_package_lab_only=False,
        dry_run=False,
        yes=True,
        concurrency=2,
        password=None,
        _create_plan_fn=fake_create,
        _execute_install_fn=fake_execute,
        _observe_fn=fake_observe,
        _ladder_probe_fn=_ladder_present_probe,
    )
    ota.run_update_fleet(args)

    payload = _json_out(capsys)
    row = payload["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert row["proof_ladder_state"] == "expected_version_observed"
    assert row["flipped_slot"] == "2"
    assert row["observed_version"] == "1.4.0"


# ----------------------------------------------------------------------
# Honesty: rollback_committed / mining_proof_observed are never emitted
# ----------------------------------------------------------------------


def test_fleet_never_emits_rollback_or_mining_proof_ladder_states():
    """The fleet rail must never CLIMB to rollback_committed or
    mining_proof_observed — those require evidence the OTA rail does not
    collect. The proof-ladder mapper has no path to them."""
    # Exhaustively map every fleet ota_state through the canonical mapper.
    states = [
        ota.OTA_STATE_DRY_RUN_READY,
        ota.OTA_STATE_CONFIRMATION_REQUIRED,
        ota.OTA_STATE_FLASH_VERIFIED,
        ota.OTA_STATE_EXPECTED_VERSION_OBSERVED,
        ota.OTA_STATE_BLOCKED,
        ota.OTA_STATE_FAILED,
    ]
    mapped = {ota._fleet_proof_ladder_state(s) for s in states}
    assert ota.PROOF_LADDER_ROLLBACK_COMMITTED not in mapped
    assert ota.PROOF_LADDER_MINING_PROOF_OBSERVED not in mapped


def test_fleet_proof_ladder_blocked_is_failed_not_confirmation():
    assert ota._fleet_proof_ladder_state(ota.OTA_STATE_BLOCKED) == "failed"


def test_fleet_flash_verified_is_upload_accepted_not_observed():
    assert ota._fleet_proof_ladder_state(ota.OTA_STATE_FLASH_VERIFIED) == "upload_accepted"


# ----------------------------------------------------------------------
# Slot-flip parsing helper
# ----------------------------------------------------------------------


def test_parse_flipped_slot_from_stage1_log():
    assert ota._parse_flipped_slot("", '{"uboot": "[4/5] U-Boot env updated: firmware=7"}') == "7"


def test_parse_flipped_slot_absent_is_empty_never_fabricated():
    assert ota._parse_flipped_slot("A/B verified", "{}") == ""


def test_expected_metadata_from_package_reads_manifest():
    pkg = _FakePackage(manifest=_FakeManifest(version="2.0", board_target="am3-aml-s21", model="S21"))
    md = ota._expected_metadata_from_package(pkg)
    assert md == {"version": "2.0", "board_target": "am3-aml-s21", "device_model": "S21"}


# ----------------------------------------------------------------------
# AutoUpgrade scheduler reuse — schedule-fleet registers a job, no contact
# ----------------------------------------------------------------------


def test_schedule_fleet_registers_job_no_device_contact(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    from dcent_toolbox.core.upgrade.scheduler import ScheduleStore, UpgradeState

    store = ScheduleStore(path=tmp_path / "sched.json")
    monkeypatch.setattr(
        ota, "get_targets", lambda args: [Miner(ip="10.0.0.40"), Miner(ip="10.0.0.41")]
    )

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        window_start="02:00",
        window_end="04:00",
        jitter_minutes=10,
        max_concurrent=2,
        _schedule_store=store,
    )
    ota.run_schedule_fleet(args)

    payload = _json_out(capsys)
    assert payload["device_contact"] == "none"
    assert payload["fires_via"] == "dcent upgrade run-due"
    assert set(payload["targets"]) == {"10.0.0.40", "10.0.0.41"}

    # The job actually landed in the store, all targets pending.
    schedule = store.load()
    assert len(schedule.jobs) == 1
    job = schedule.jobs[0]
    assert job.pkg_path == str(pkg_file)
    assert job.max_concurrent == 2
    assert all(t.state == UpgradeState.PENDING for t in job.targets)


def test_schedule_fleet_rejects_bad_window(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    from dcent_toolbox.core.upgrade.scheduler import ScheduleStore

    store = ScheduleStore(path=tmp_path / "sched.json")
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.40")])

    args = _ns(
        output_format="table",
        package=str(pkg_file),
        window_start="bogus",
        window_end="04:00",
        jitter_minutes=0,
        max_concurrent=1,
        _schedule_store=store,
    )
    ota.run_schedule_fleet(args)
    out = capsys.readouterr().out
    assert "Cannot schedule fleet OTA" in out
    # Nothing persisted.
    assert store.load().jobs == []


def test_scheduler_executor_drives_fleet_via_create_plan_and_execute(tmp_path):
    """The AutoUpgrade executor reuse: run_due_targets drives the SAME
    create_install_plan + execute_install seam the fleet rail uses, so a
    scheduled fleet OTA flashes via the proven path with injectable fakes."""
    from dcent_toolbox.core.upgrade.scheduler import ScheduleStore, UpgradeState
    from dcent_toolbox.core.upgrade import executor
    from datetime import datetime, timedelta

    store = ScheduleStore(path=tmp_path / "sched.json")
    store.add_job(
        "pkg.tar",
        ["10.0.0.50"],
        "00:00",
        "23:59",
        max_concurrent=1,
    )
    # Force the target's fire-time into the past so it's immediately due
    # (add_job's window math pushes future-only fire times to tomorrow).
    schedule = store.load()
    schedule.jobs[0].targets[0].fire_time_iso = (
        datetime.now() - timedelta(minutes=5)
    ).isoformat(timespec="seconds")
    store.save(schedule)

    calls = {"plan": 0, "execute": 0}

    async def fake_create(miner, package, **k):
        calls["plan"] += 1
        return _FakePlan()

    async def fake_execute(miner, plan, package, password):
        calls["execute"] += 1
        return _FakeResult(success=True)

    fired = _run(
        executor.run_due_targets(
            store=store,
            create_plan_fn=fake_create,
            execute_install_fn=fake_execute,
            package_loader=lambda path: _FakePackage(),
        )
    )
    assert calls["plan"] == 1
    assert calls["execute"] == 1
    assert len(fired) == 1
    assert fired[0][2] == UpgradeState.DONE


# ----------------------------------------------------------------------
# Transport: BitAxe OTAWWW upload-only honesty
# ----------------------------------------------------------------------


def test_otawww_missing_file_fails_before_upload(tmp_path):
    from dcent_toolbox.transport import ota as transport_ota

    result = _run(transport_ota.otawww_update_detailed("10.0.0.60", tmp_path / "nope.bin"))
    assert result.state == transport_ota.OTA_UPLOAD_FAILED_BEFORE_UPLOAD
    assert "Cannot read" in result.message


def test_otawww_accepted_is_upload_only_not_verified(tmp_path, monkeypatch):
    import httpx

    from dcent_toolbox.transport import ota as transport_ota

    www = tmp_path / "www.bin"
    www.write_bytes(b"WWWBUNDLE")

    async def fake_get_json(url, **kwargs):
        return {}  # no password set

    monkeypatch.setattr(transport_ota, "http_get_json", fake_get_json)

    class _FakeResp:
        status_code = 200
        text = "OK"

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, content=None, headers=None):
            assert url.endswith("/api/system/OTAWWW")
            return _FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    result = _run(transport_ota.otawww_update_detailed("10.0.0.61", www))
    assert result.state == transport_ota.OTA_UPLOAD_ACCEPTED
    # Honesty: the message must not claim the swap is verified.
    assert "not yet verified" in result.message


def test_otawww_connection_loss_is_unknown_after_upload(tmp_path, monkeypatch):
    import httpx

    from dcent_toolbox.transport import ota as transport_ota

    www = tmp_path / "www.bin"
    www.write_bytes(b"WWWBUNDLE")

    async def fake_get_json(url, **kwargs):
        return {}

    monkeypatch.setattr(transport_ota, "http_get_json", fake_get_json)

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, content=None, headers=None):
            raise httpx.ReadError("connection lost")

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    result = _run(transport_ota.otawww_update_detailed("10.0.0.62", www))
    assert result.state == transport_ota.OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
