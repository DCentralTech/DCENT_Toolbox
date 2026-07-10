"""R11-8 install-rail hard gates for destructive planner routes."""

from __future__ import annotations

from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import DeploymentState, MinerState
from dcent_toolbox.core.stage1_builder import InstallMethod


def _stock_plan(
    *,
    board_family: str = "am1",
    board_target: str = "am1-s9",
    method: InstallMethod | None = InstallMethod.STOCK_PHASE1,
    model: str = "Antminer S9",
    fw: str = "Tue May 14 11:00:00 CST 2019",
):
    miner = Miner(ip="10.0.0.9", model=model)
    plan = installer.InstallPlan(
        miner=miner,
        method=method,
        source_firmware="stock",
        board_family=board_family,
        board_target=board_target,
        deployment_state=DeploymentState.SAFE_TO_DEPLOY,
        available_capabilities=["auth-ssh", "root-ssh", "persistent-install"],
        miner_state=MinerState(model=model, firmware_version=fw),
    )
    return plan


def test_flashable_stock_route_not_blocked():
    plan = _stock_plan()

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "supported"
    assert finalized.blockers == []
    assert "install_rail:FLASHABLE" in finalized.planner_evidence


def test_rsa_wall_blocks_supported_destructive_stock_route():
    plan = _stock_plan(
        board_family="amlogic",
        board_target="amlogic-stock",
        method=InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        model="Antminer S21",
        fw="Mon Sep 1 12:00:00 CST 2025",
    )
    plan.artifact_state = "restore_verified"
    plan.available_capabilities += ["backup", "restore-verified"]

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "blocked"
    assert any("RSA_WALL" in b for b in finalized.blockers)
    assert "install_rail:RSA_WALL" in finalized.planner_evidence


def test_unknown_install_rail_blocks_supported_destructive_stock_route():
    plan = _stock_plan(fw="")

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "blocked"
    assert any("UNKNOWN_NEEDS_HARDWARE" in b for b in finalized.blockers)
    assert "install_rail:UNKNOWN_NEEDS_HARDWARE" in finalized.planner_evidence


def test_wrong_rail_shift_blocks_destructive_stock_route():
    plan = _stock_plan(fw="Thu Aug 15 10:00:00 CST 2019")

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "blocked"
    assert any("Install rail mismatch" in b for b in finalized.blockers)
    assert "install_rail:RAIL_SHIFT" in finalized.planner_evidence
    assert "install_rail_target:sd_card" in finalized.planner_evidence
    assert "install_rail_selected:web_cgi" in finalized.planner_evidence


def test_runtime_only_plan_not_overblocked_by_unknown_rail():
    plan = _stock_plan(method=None, fw="")
    plan.execution_mode = "runtime_only"

    finalized = installer._finalize_plan(plan)

    assert not any("UNKNOWN_NEEDS_HARDWARE" in b for b in finalized.blockers)
    assert finalized.planner_outcome != "blocked"


def test_evidence_gap_plan_not_overblocked_by_rsa_wall():
    plan = _stock_plan(
        board_family="cv1835",
        board_target="cv1835-s19kpro",
        method=None,
        model="Antminer S19k Pro",
        fw="",
    )

    finalized = installer._finalize_plan(plan)

    assert finalized.planner_outcome == "evidence-gap"
    assert not any("RSA_WALL" in b for b in finalized.blockers)
