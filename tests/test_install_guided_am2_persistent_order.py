"""Order/fail-closed pins for the guided AM2 persistent-lab preproof.

`install._run_guided_am2_persistent_preproof` is the producer that the
`--guided-am2-persistent-lab` flow runs BEFORE normal install planning. Its
safety contract is an ordering contract:

    read-only preflight  ->  (refuse on any BLOCKER)
      ->  baseline evidence
      ->  full-NAND backup + readback
      ->  restore-action proof
      ->  inspect -> restore_verified

The existing `test_install_w15_am2_persistent_lab.py` suite pins the producer
return shapes and the per-gate refusals, but nothing pinned the *order* — in
particular that a degraded-hardware preflight blocker (untrusted EEPROM 0x51 /
fw=0x86 / dsPIC silent) refuses BEFORE any read-only evidence is captured, and
that an unverified full-NAND backup refuses BEFORE the restore-action proof.
A refactor that ran the producers first (or skipped the preflight gate) would
contact/alter a degraded unit before the safety check; these tests fail closed
on that regression.

Everything below mocks the planner, the three producers, and the inspector, so
no miner is ever contacted.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from rich.console import Console

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import Severity
from tests.authority_package_fixtures import make_signed_authority_package


def _fake_plan(*, checks, board_target="am2-s19jpro-zynq", caps=("auth-ssh", "root-ssh")):
    return SimpleNamespace(
        checks=list(checks),
        board_family="am2",
        board_target=board_target,
        available_capabilities=list(caps),
    )


def _blocker_check(label: str, detail: str):
    return SimpleNamespace(severity=Severity.BLOCKER, label=label, detail=detail)


def _patch_planner(monkeypatch, plan):
    async def _plan(*a, **kw):
        return plan

    monkeypatch.setattr(install_command, "create_install_plan", _plan)


def _patch_producers(
    monkeypatch,
    calls,
    *,
    baseline=lambda: {"ok": True},
    full_nand=lambda: {"readback_verified": True},
    restore=lambda: {"restore_action_proof": {"verified": True}},
    inspect_result=("restore_verified", "ok"),
):
    async def _baseline(*a, **kw):
        calls.append("baseline")
        return baseline()

    async def _full_nand(*a, **kw):
        calls.append("full_nand")
        return full_nand()

    async def _restore(*a, **kw):
        calls.append("restore_action")
        return restore()

    def _inspect(*a, **kw):
        calls.append("inspect")
        return inspect_result

    monkeypatch.setattr(install_command, "capture_am2_lab_evidence", _baseline)
    monkeypatch.setattr(install_command, "capture_am2_full_nand_backup", _full_nand)
    monkeypatch.setattr(install_command, "capture_am2_restore_action_proof", _restore)
    monkeypatch.setattr(install_command, "inspect_am2_artifact_state", _inspect)


def _run(tmp_path, package=None):
    args = SimpleNamespace(accept_degraded_hardware=False, route=None)
    miner = Miner(ip="203.0.113.109", model="Antminer S19j Pro")
    pkg = package if package is not None else make_signed_authority_package(
        rootfs=b"hsqs-guided-test-rootfs",
        board_family="am2",
        board_target="am2-s19j",
    )
    return asyncio.run(
        install_command._run_guided_am2_persistent_preproof(
            args,
            miner,
            pkg,
            artifact_dir=tmp_path / "artifacts",
            password="root",
            console=Console(quiet=True),
            fmt="json",
        )
    )


def test_guided_preproof_degraded_hardware_blocks_before_any_producer(monkeypatch, tmp_path):
    # A degraded-hardware BLOCKER from the read-only preflight (the live lab unit
    # condition: untrusted EEPROM 0x51) must refuse BEFORE baseline / full-NAND
    # / restore-action ever run. The producers are wired to fail the test if
    # called at all.
    plan = _fake_plan(
        checks=[_blocker_check("EEPROM at 0x51 untrusted header",
                               "EEPROM read returned unknown/unreadable byte placeholders")]
    )
    _patch_planner(monkeypatch, plan)

    async def _must_not_run(*a, **kw):
        raise AssertionError("producer ran despite a preflight BLOCKER")

    monkeypatch.setattr(install_command, "capture_am2_lab_evidence", _must_not_run)
    monkeypatch.setattr(install_command, "capture_am2_full_nand_backup", _must_not_run)
    monkeypatch.setattr(install_command, "capture_am2_restore_action_proof", _must_not_run)

    result = _run(tmp_path)

    assert result["success"] is False
    assert result["code"] == "guided_am2_preflight_blocked"
    assert result["phase"] == "preflight"
    blockers = result["details"]["blockers"]
    assert any("0x51 untrusted header" in b for b in blockers)


def test_guided_preproof_runs_producers_in_order_baseline_nand_restore(monkeypatch, tmp_path):
    calls: list[str] = []
    _patch_planner(monkeypatch, _fake_plan(checks=[]))
    _patch_producers(monkeypatch, calls)

    result = _run(tmp_path)

    assert result["success"] is True
    # The exact safety ordering: preflight passed, then baseline -> full-NAND ->
    # restore-action -> inspect. No producer may run before the one above it.
    assert calls == ["baseline", "full_nand", "restore_action", "inspect"]


def test_guided_preproof_requires_immutable_archive_before_producers(
    monkeypatch,
    tmp_path,
):
    _patch_planner(monkeypatch, _fake_plan(checks=[]))

    async def _must_not_run(*args, **kwargs):
        raise AssertionError("producer ran without an immutable package archive")

    monkeypatch.setattr(install_command, "capture_am2_lab_evidence", _must_not_run)
    monkeypatch.setattr(install_command, "capture_am2_full_nand_backup", _must_not_run)
    monkeypatch.setattr(
        install_command,
        "capture_am2_restore_action_proof",
        _must_not_run,
    )

    result = _run(tmp_path, package=InstallPackage(rootfs=b"hsqs-root-only"))

    assert result["success"] is False
    assert result["code"] == "guided_am2_package_identity_invalid"
    assert result["phase"] == "preflight"


def test_guided_preproof_unverified_full_nand_blocks_restore_action(monkeypatch, tmp_path):
    # The restore-action proof is destructive-adjacent (it round-trips the slot
    # to prove rollback). It must NEVER run until the full-NAND backup has a
    # verified readback. An unverified backup must stop the flow first.
    calls: list[str] = []
    _patch_planner(monkeypatch, _fake_plan(checks=[]))

    async def _restore_must_not_run(*a, **kw):
        raise AssertionError("restore-action ran before a verified full-NAND backup")

    _patch_producers(
        monkeypatch,
        calls,
        full_nand=lambda: {"readback_verified": False},
    )
    monkeypatch.setattr(
        install_command, "capture_am2_restore_action_proof", _restore_must_not_run
    )

    result = _run(tmp_path)

    assert result["success"] is False
    assert result["code"] == "guided_am2_full_nand_failed"
    assert calls == ["baseline", "full_nand"]
