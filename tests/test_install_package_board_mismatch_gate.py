"""Package board-mismatch override gate for planner routes (C1 F3, 2026-09-15).

``_apply_package_board_mismatch_override_gate`` (wired in ``_finalize_plan``)
keeps the diagnostic-only ``DCENT_ALLOW_PACKAGE_BOARD_MISMATCH`` override
honest: the override suppresses the raw package/board blockers, but a
DESTRUCTIVE method still refuses to write. These planner-gate behaviors lost
their only coverage when the retained June beta bytes became
``dcentos.sysupgrade-authority/v1``-refused at load
(``tests/test_beta_signed_artifacts.py`` now pins the loader boundary
instead); this module restores the planner-side pins:

- the "diagnostic-only for destructive installs" blocker fires
  (``_finalize_plan`` convention, mirroring
  ``tests/test_install_rail_hard_gate.py``);
- runtime-only / method-less plans are NOT over-blocked;
- the gate is inert without the override stamp;
- the override suppresses the raw board blockers at gather time
  (``create_install_plan`` with a mismatched package, mock-session
  convention of ``tests/test_install_gather_node_fallback.py``).
"""

from __future__ import annotations

import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import DeploymentState, MinerState
from dcent_toolbox.core.stage1_builder import InstallMethod
from tests.test_preflight_dcentos_disk_identity import _FakeSSHSession, _gather


def _destructive_stock_plan(
    *,
    method: InstallMethod | None = InstallMethod.STOCK_PHASE1,
    model: str = "Antminer S9",
    fw: str = "Tue May 14 11:00:00 CST 2019",
):
    miner = Miner(ip="10.0.0.9", model=model)
    plan = installer.InstallPlan(
        miner=miner,
        method=method,
        source_firmware="stock",
        board_family="am1",
        board_target="am1-s9",
        deployment_state=DeploymentState.SAFE_TO_DEPLOY,
        available_capabilities=["auth-ssh", "root-ssh", "persistent-install"],
        miner_state=MinerState(model=model, firmware_version=fw),
    )
    return plan


def test_board_mismatch_override_blocks_destructive_stock_route():
    plan = _destructive_stock_plan()
    plan._package_board_mismatch_override = True

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "blocked"
    assert any(
        "Package board mismatch override is diagnostic-only" in b
        for b in finalized.blockers
    )
    assert "package_board_mismatch:override" in finalized.planner_evidence


def test_board_mismatch_override_diagnostic_only_for_runtime_plan():
    plan = _destructive_stock_plan(method=None)
    plan.execution_mode = "runtime_only"
    plan._package_board_mismatch_override = True

    finalized = installer._finalize_plan(plan)

    assert not any(
        "Package board mismatch override is diagnostic-only" in b
        for b in finalized.blockers
    )
    assert "package_board_mismatch:override" in finalized.planner_evidence


def test_board_mismatch_override_gate_inert_without_override():
    plan = _destructive_stock_plan()

    finalized = installer._finalize_plan(plan)

    assert not any(
        "Package board mismatch override is diagnostic-only" in b
        for b in finalized.blockers
    )
    assert "package_board_mismatch:override" not in finalized.planner_evidence


# ---------------------------------------------------------------------------
# Gather-time suppression: DCENT_ALLOW_PACKAGE_BOARD_MISMATCH=1 removes the
# raw "Package targets board_*" blockers and stamps the override on the plan
# (the gate above then keeps any destructive method refused).
# ---------------------------------------------------------------------------


def _mismatched_am1_package() -> InstallPackage:
    manifest = PackageManifest(
        version="0.9.0",
        package_type="sysupgrade",
        board_family="am1",
        board_target="am1-s9",
    )
    return InstallPackage(
        rootfs=b"hsqs" + b"\x00" * 16,
        manifest=manifest,
        manifest_bytes=b'{"board_target": "am1-s9", "board_family": "am1"}',
    )


def _plan_with_mismatched_package(monkeypatch) -> installer.InstallPlan:
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        # lab unit-shaped daemon-down DCENT_OS gather → detected am2-s19j, so an
        # am1-s9 package is a genuine cross-family mismatch.
        return _FakeSSHSession(_gather())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    return asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_mismatched_am1_package(),
        )
    )


def test_override_suppresses_raw_package_board_blockers(monkeypatch):
    monkeypatch.setenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", "1")

    plan = _plan_with_mismatched_package(monkeypatch)

    assert getattr(plan, "_package_board_mismatch_override", False) is True
    assert "package_board_mismatch:override" in plan.planner_evidence
    assert not any("Package targets board_" in b for b in plan.blockers)
    assert not any("Package manifest is missing board_family" in b for b in plan.blockers)


def test_without_override_package_board_mismatch_blocks(monkeypatch):
    monkeypatch.delenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", raising=False)

    plan = _plan_with_mismatched_package(monkeypatch)

    assert not getattr(plan, "_package_board_mismatch_override", False)
    assert any("Package targets board_" in b for b in plan.blockers)
