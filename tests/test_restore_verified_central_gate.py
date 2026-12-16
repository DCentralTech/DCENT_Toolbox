# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CE-018 — central fail-closed restore-verified write gate.

The operative install-write gate (a per-artifact ``restore_manifest.json``
promoting to ``artifact_state == "restore_verified"``) used to live ONLY as
three decentralized inline inspector calls inside ``execute_install`` — one per
platform branch. CE-018 promotes it to a single central chokepoint,
``installer.require_restore_verified_for_write``, called PRE-DISPATCH in
``execute_install`` and routed strictly by ``plan.method`` (NOT
``plan.board_family``) so the TARGET_SYSUPGRADE board_family nesting hole cannot
recur.

These tests pin, all offline:

* the map of restore-gated methods → inspector key,
* refusal when a gated method has no ``artifact_dir``,
* refusal when the artifact is present but not restore_verified,
* pass-through (``None``) when a restore_verified artifact exists,
* pass-through for NON-restore-gated methods (byte-identical / no regression),
* route-by-method: a TARGET_SYSUPGRADE plan whose ``board_family`` would slip
  the inline nested ``if plan.board_family == "am2"`` check is STILL gated,
* the ``execute_install`` chokepoint blocks the destructive write (writer never
  called) on refusal, and lets it proceed on a restore_verified artifact.

The additive gate must NOT weaken any existing inline inspector call — those
stay in place as defense-in-depth. Absent a restore-gated method the gate is a
no-op.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    InstallPlan,
    InstallResult,
    require_restore_verified_for_write,
    _METHODS_REQUIRING_RESTORE_VERIFIED,
    _RESTORE_VERIFIED_STATE,
)
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.stage1_builder import InstallMethod

# Reuse the canonical, source-of-truth AM2 restore-verified artifact builder +
# signed-package fixtures from the W15 persistent-lab test (the same reuse
# pattern test_installer_target_sysupgrade_emission.py already uses). Building
# an AM2 restore_verified fixture by hand risks drift from the real inspector's
# multi-manifest / MAC-identity / full-NAND / restore-action-proof contract.
from tests.test_install_w15_am2_persistent_lab import (  # noqa: E402
    _GATHER_FIXTURE_MAC,
    _SIGNED_SYSUPGRADE_BYTES,
    _SIGNED_SYSUPGRADE_SHA256,
    _SignedSysupgradePackage,
    _write_am2_artifacts,
)


# ── Fixtures ─────────────────────────────────────────────────────────────────


def _make_target_sysupgrade_plan(
    *,
    artifact_dir: str = "",
    board_family: str = "am2",
    accepted: bool = True,
    root_ssh: bool = True,
    mac: str = _GATHER_FIXTURE_MAC,
) -> InstallPlan:
    miner = Miner(
        ip="203.0.113.109",
        model="Antminer S19j Pro",
        mac=mac,
        firmware=FirmwareType.DCENTOS,
    )
    miner.platform.board_family = "am2"
    miner.platform.board_target = "am2-s19jpro-zynq"
    plan = InstallPlan(
        miner=miner,
        method=InstallMethod.TARGET_SYSUPGRADE,
        # TARGET_SYSUPGRADE is executable only as a DCENT_OS-source self-update.
        # Vendor-source AM2 first install remains an evidence-gap before this
        # central execution gate.
        source_firmware="dcentos",
        board_family=board_family,
        board_target="am2-s19jpro-zynq",
    )
    plan.am2_persistent_beta_accepted = accepted
    plan.am2_recovery_staged = accepted
    plan.artifact_dir = artifact_dir
    plan.available_capabilities = ["auth-ssh"] + (["root-ssh"] if root_ssh else [])
    # Bypass the outer is_blocked / planner_outcome guards so execute_install
    # reaches the central chokepoint (production sets these via the planner).
    plan.planner_outcome = "supported"
    plan.execution_mode = "persistent"
    return plan


def _make_amlogic_plan(*, artifact_dir: str = "", root_ssh: bool = True) -> InstallPlan:
    plan = InstallPlan(
        miner=Miner(ip="203.0.113.25", model="S19j Pro"),
        method=InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-s19jpro",
    )
    plan.artifact_dir = artifact_dir
    plan.available_capabilities = ["auth-ssh"] + (["root-ssh"] if root_ssh else [])
    plan.planner_outcome = "supported"
    plan.execution_mode = "persistent"
    return plan


def _write_amlogic_restore_verified(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    image = b"synthetic Amlogic backup"
    digest = hashlib.sha256(image).hexdigest()
    identity = {"miner_ip": "203.0.113.25", "board_target": "amlogic-s19j"}
    (d / "backup.uimage").write_bytes(image)
    (d / "restore_readback.uimage").write_bytes(image)
    (d / "manifest.json").write_text(json.dumps({**identity, "backup_sha256": digest}))
    (d / "restore_manifest.json").write_text(json.dumps({
        **identity, "match": True, "actual_sha256": digest, "expected_sha256": digest, "size": len(image),
    }))
    return d


def _write_amlogic_backup_only(d: Path) -> Path:
    # manifest.json present but NO restore_manifest → "backup_captured".
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    return d


# ── The map itself ───────────────────────────────────────────────────────────


def test_map_gates_exactly_the_two_persistent_write_methods():
    assert _METHODS_REQUIRING_RESTORE_VERIFIED == {
        InstallMethod.AMLOGIC_ROOTFS_WINDOW: "amlogic",
        InstallMethod.TARGET_SYSUPGRADE: "am2",
    }
    assert _RESTORE_VERIFIED_STATE == "restore_verified"


# ── require_restore_verified_for_write: AMLOGIC_ROOTFS_WINDOW ────────────────


def test_amlogic_no_artifact_dir_refuses():
    plan = _make_amlogic_plan(artifact_dir="")
    refusal = require_restore_verified_for_write(plan)
    assert refusal is not None
    assert "restore_verified" in refusal
    assert InstallMethod.AMLOGIC_ROOTFS_WINDOW.value in refusal


def test_amlogic_backup_only_refuses(tmp_path):
    art = _write_amlogic_backup_only(tmp_path / "aml")
    plan = _make_amlogic_plan(artifact_dir=str(art))
    refusal = require_restore_verified_for_write(plan)
    assert refusal is not None
    assert "restore_verified" in refusal


def test_amlogic_restore_verified_passes(tmp_path):
    art = _write_amlogic_restore_verified(tmp_path / "aml")
    plan = _make_amlogic_plan(artifact_dir=str(art))
    assert require_restore_verified_for_write(plan) is None
    (art / "restore_manifest.json").write_text(json.dumps({"match": True}))
    assert "backup_captured" in require_restore_verified_for_write(plan)


# ── require_restore_verified_for_write: TARGET_SYSUPGRADE ────────────────────


def test_target_sysupgrade_no_artifact_dir_refuses():
    plan = _make_target_sysupgrade_plan(artifact_dir="")
    refusal = require_restore_verified_for_write(plan)
    assert refusal is not None
    assert "restore_verified" in refusal
    assert InstallMethod.TARGET_SYSUPGRADE.value in refusal


def test_target_sysupgrade_not_verified_refuses(tmp_path):
    # baseline + rollback present but NO restore_manifest → not restore_verified.
    art = _write_am2_artifacts(tmp_path, with_restore=False)
    plan = _make_target_sysupgrade_plan(artifact_dir=str(art))
    refusal = require_restore_verified_for_write(
        plan, expected_package_sha256=_SIGNED_SYSUPGRADE_SHA256
    )
    assert refusal is not None
    assert "restore_verified" in refusal


def test_target_sysupgrade_restore_verified_passes(tmp_path):
    art = _write_am2_artifacts(tmp_path, with_restore=True)
    plan = _make_target_sysupgrade_plan(artifact_dir=str(art))
    assert (
        require_restore_verified_for_write(
            plan, expected_package_sha256=_SIGNED_SYSUPGRADE_SHA256
        )
        is None
    )


# ── Non-restore-gated methods: byte-identical no-op ─────────────────────────


@pytest.mark.parametrize(
    "method",
    [
        InstallMethod.UBI_REPLACE,
        InstallMethod.UBI_CREATE,
        InstallMethod.UBI_CREATE_INACTIVE,
        InstallMethod.SYSUPGRADE,
        InstallMethod.STOCK_PHASE1,
        InstallMethod.STOCK_PHASE2,
    ],
)
def test_non_restore_gated_method_returns_none(method):
    # No artifact_dir, no restore evidence at all — still None, because the
    # method is not restore-gated. This is the no-regression / byte-identical
    # guarantee for every existing (non-am2/non-amlogic) install path.
    plan = _make_target_sysupgrade_plan(artifact_dir="")
    plan.method = method
    assert require_restore_verified_for_write(plan) is None


def test_none_method_returns_none():
    plan = _make_target_sysupgrade_plan(artifact_dir="")
    plan.method = None
    assert require_restore_verified_for_write(plan) is None


# ── Route-by-method, NOT board_family (the nesting-hole pin) ─────────────────


@pytest.mark.parametrize("board_family", ["unknown", "am3-bb", "amlogic", ""])
def test_target_sysupgrade_gated_regardless_of_board_family(tmp_path, board_family):
    """The inline TARGET_SYSUPGRADE branch only runs its am2 restore check
    under ``if plan.board_family == "am2"``; a non-"am2" family slips it. The
    central gate routes by ``plan.method`` so it is STILL gated."""
    art = _write_am2_artifacts(tmp_path, with_restore=False)  # not verified
    plan = _make_target_sysupgrade_plan(
        artifact_dir=str(art), board_family=board_family
    )
    refusal = require_restore_verified_for_write(
        plan, expected_package_sha256=_SIGNED_SYSUPGRADE_SHA256
    )
    assert refusal is not None
    assert "restore_verified" in refusal


# ── execute_install central chokepoint (integration) ────────────────────────


def test_execute_install_amlogic_no_artifact_dir_blocks_no_write(monkeypatch):
    plan = _make_amlogic_plan(artifact_dir="")
    package = InstallPackage(rootfs=b"rootfs-bytes")

    async def boom(*a, **kw):
        raise AssertionError("write_amlogic_rootfs_window must NOT be called")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", boom)

    result = asyncio.run(installer.execute_install(plan.miner, plan, package))
    assert isinstance(result, InstallResult)
    assert result.success is False
    assert "--accept-risk" in result.error and "am3-s19jpro-aml" in result.error
    # A real but mismatched method cannot borrow this row's acknowledged writer.
    plan.method = InstallMethod.STOCK_PHASE1
    plan.accept_risk = True
    result = asyncio.run(installer.execute_install(plan.miner, plan, package))
    assert result.success is False
    assert "persistent installation is not enabled for am3-s19jpro-aml" in result.error
    # An unstamped stock target with only a marketing model reaches the
    # independent identity gate. Keep the same forbidden writer for all attempts.
    plan.board_target = "unknown"
    result = asyncio.run(installer.execute_install(plan.miner, plan, package))
    assert result.success is False
    # 2026-09 identity honesty: the ambiguous marketing-S19 identity
    # (model "S19j Pro" with no observed control board) now refuses BEFORE
    # the restore-verified artifact gate can run. Both gates are fail-closed
    # and the write hook must never be reached; the restore-verified refusal
    # itself stays pinned by test_amlogic_no_artifact_dir_refuses and the
    # target_sysupgrade execute test below.
    assert "marketing S19 name is not a control board" in result.error


def test_execute_install_target_sysupgrade_not_verified_blocks_no_write(
    monkeypatch, tmp_path
):
    art = _write_am2_artifacts(tmp_path, with_restore=False)  # not verified
    plan = _make_target_sysupgrade_plan(artifact_dir=str(art))
    package = _SignedSysupgradePackage()

    async def boom(*a, **kw):
        raise AssertionError("write_target_sysupgrade must NOT be called")

    monkeypatch.setattr(installer, "write_target_sysupgrade", boom)

    result = asyncio.run(
        installer.execute_install(plan.miner, plan, package, password="root")
    )
    assert result.success is False
    assert "restore_verified" in result.error


def test_execute_install_target_sysupgrade_nesting_hole_still_blocks(
    monkeypatch, tmp_path
):
    """board_family="unknown" would skip the inline ``if board_family == "am2"``
    restore check and reach the writer WITHOUT restore-verified evidence. The
    central gate catches it — the writer is never called."""
    art = _write_am2_artifacts(tmp_path, with_restore=False)  # not verified
    plan = _make_target_sysupgrade_plan(
        artifact_dir=str(art), board_family="unknown"
    )
    package = _SignedSysupgradePackage()

    async def boom(*a, **kw):
        raise AssertionError(
            "central gate must block the nesting-hole write before the writer"
        )

    monkeypatch.setattr(installer, "write_target_sysupgrade", boom)

    result = asyncio.run(
        installer.execute_install(plan.miner, plan, package, password="root")
    )
    assert result.success is False
    # Both defense-in-depth gates block board_family="unknown" before any write:
    # the early AM2 source/route guard refuses the non-AM2 plan immediately, and
    # the central restore-verified gate independently refuses by plan.method.
    assert "Target sysupgrade plan is not an admitted AM2" in result.error
    central_refusal = require_restore_verified_for_write(
        plan, expected_package_sha256=_SIGNED_SYSUPGRADE_SHA256
    )
    assert central_refusal is not None and "restore_verified" in central_refusal


def test_execute_install_target_sysupgrade_restore_verified_proceeds_to_writer(
    monkeypatch, tmp_path
):
    """A restore_verified artifact passes the central gate; dispatch proceeds
    to the real method executor (proven by the writer being reached)."""
    art = _write_am2_artifacts(tmp_path, with_restore=True)  # restore_verified
    plan = _make_target_sysupgrade_plan(artifact_dir=str(art))
    package = _SignedSysupgradePackage()

    called = {}

    async def fake_writer(miner, image_path, artifact_dir, password=None, **kw):
        called["hit"] = True
        return {"match": True, "readback_path": str(Path(artifact_dir))}

    monkeypatch.setattr(installer, "write_target_sysupgrade", fake_writer)

    result = asyncio.run(
        installer.execute_install(plan.miner, plan, package, password="root")
    )
    assert called.get("hit") is True, "central gate should have let the write proceed"
    assert result.success is True
