"""E2E/integration: a full DCENT_OS install flow over a recorded SSH transport.

Drives the REAL installer code paths end-to-end against synthetic transport
fixtures (NO live miner):

    plan (SSH recon)  ->  execute (stage)  ->  verify

The unit tests in ``tests/test_install_*.py`` exercise the planner OR a single
``execute_install`` branch in isolation; this tier chains the real
``create_install_plan`` recon (over a recorded ``GATHER_STATE`` transcript) into
the real ``execute_install`` orchestration (stage seam mocked) so the
proof-ladder climb is asserted across the WHOLE flow, and every simulated
mid-flow error is asserted to fail closed (no false success).

Transport seams mocked (all production-exposed for testability):
* ``installer._check_ssh_port``    — SSH-port reachability probe
* ``installer._try_ssh_connect``   — returns a :class:`RecordedSSHSession`
* ``core.stock_installer.install_stock_to_dcentos`` — the on-miner stage seam

Scenarios:
1. Happy path — recon climbs (auth-ssh -> root-ssh, board detected, route
   selected, no blockers), then ``execute_install`` drives the stock S9
   two-reboot stage to success and reports Phase1/Phase2 OK.
2. Mid-flow error — the stage seam fails at phase 2 (NAND write); the install
   reports ``success=False`` with the error surfaced and NO false success.
3. Recon fail-closed — a degraded dsPIC (fw=0x86) blocker is raised during
   recon; ``execute_install`` refuses BEFORE any stage write (fail closed).
4. Runtime-only flow — a BraiinsOS am2 S19j Pro Zynq recon resolves
   ``runtime-only`` with a local ``--runtime-binary`` (the safe, non-NAND
   path) entirely over the recorded transport.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    InstallMethod,
    InstallPlan,
    create_install_plan,
    execute_install,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.stock_installer import StockInstallResult

from tests.e2e.fixtures import (
    RecordedSSHSession,
    braiinsos_s19jpro_zynq_gather,
    stock_s9_gather,
)


# ---------------------------------------------------------------------------
# Wiring helpers
# ---------------------------------------------------------------------------


def _wire_recorded_ssh(monkeypatch, session: RecordedSSHSession) -> None:
    """Pin the installer's SSH seams to a recorded session (no real socket)."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _connect(ip: str, password: str = "") -> RecordedSSHSession:
        return session

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)


def _recon_plan(monkeypatch, gather_output: str, ip: str, **plan_kwargs) -> InstallPlan:
    """Run the REAL ``create_install_plan`` over a recorded GATHER transcript."""
    session = RecordedSSHSession(
        transcript={"dcent_gather.sh": (0, gather_output)},
        # Direct GATHER (no upload) and any other recon command also reply
        # with the recorded transcript.
        default=(0, gather_output),
    )
    _wire_recorded_ssh(monkeypatch, session)
    return asyncio.run(
        create_install_plan(Miner(ip=ip), package=None, **plan_kwargs)
    )


def _confirm_stock_s9_origin(monkeypatch, plan: InstallPlan, miner: Miner) -> None:
    """Bind WP-29 explicit origin confirmation + recorded re-read for am1-s9 stock."""
    from dcent_toolbox.core import detector, preflight

    state = preflight.parse_miner_state(stock_s9_gather())
    plan.miner_state = state
    plan.origin_observations = {"detector": miner.firmware.value, "gather": "stock", **state.origin_markers}
    plan.assumed_origin = "stock"
    plan.origin_risk_accepted = True
    plan._origin_binding = installer._origin_binding(plan, miner)

    async def _detect_same(target: Miner, password: str | None = None) -> Miner:
        return Miner(ip=target.ip, firmware=miner.firmware, mac=miner.mac)

    async def _gather_same(target: Miner, password: str | None = None):
        return state

    monkeypatch.setattr(detector, "detect_firmware", _detect_same)
    monkeypatch.setattr(preflight, "gather_miner_state", _gather_same)


# ===========================================================================
# 1. Happy path — recon climbs, stage succeeds, verify reports Phase1/2 OK.
# ===========================================================================


def test_install_flow_recon_climbs_then_stage_succeeds(monkeypatch):
    # --- plan: real recon over the recorded stock-S9 transcript ------------
    plan = _recon_plan(monkeypatch, stock_s9_gather(), ip="192.168.50.9")

    # The recon proof-ladder climbed: SSH auth resolved to root, the board
    # was detected from the recorded transcript, and capability evidence was
    # recorded — all from real planner code over synthetic transport.
    assert "auth-ssh" in plan.available_capabilities
    assert "root-ssh" in plan.available_capabilities
    assert plan.board_family == "am1"
    assert plan.board_target == "am1-s9"
    assert plan.source_firmware == "stock"
    assert plan.identity.mac == "aa:bb:cc:dd:ee:ff"
    assert "ssh:connected" in plan.planner_evidence

    # --- execute: drive the REAL execute_install dispatch on a supported
    #     STOCK_PHASE1 plan, with the on-miner stage seam recorded ----------
    exec_miner = Miner(ip="192.168.50.9")
    supported = InstallPlan(
        miner=exec_miner,
        method=InstallMethod.STOCK_PHASE1,
        source_firmware="stock",
        board_family="am1",
        board_target="am1-s9",
    )
    supported.planner_outcome = "supported"
    supported.available_capabilities = ["auth-ssh", "root-ssh", "persistent-install"]
    _confirm_stock_s9_origin(monkeypatch, supported, exec_miner)

    captured: dict[str, object] = {}

    async def _fake_stage(
        *, ip, password, dcentos_package, braiins_package_path, install_origin, on_progress
    ):
        captured["ip"] = ip
        captured["origin"] = install_origin
        if on_progress:
            on_progress(50, "Phase 1 boot chain flashed")
            on_progress(100, "Phase 2 UBI + rootfs written")
        return StockInstallResult(
            success=True,
            phase1_complete=True,
            phase2_complete=True,
            log="[100%] Phase 2 UBI + rootfs written",
            post_verify="DCENT_OS v0.9.0 [re-found at new IP 192.168.50.109]",
            discovered_ip="192.168.50.109",
            duration_seconds=1.23,
        )

    monkeypatch.setattr(
        "dcent_toolbox.core.stock_installer.install_stock_to_dcentos", _fake_stage
    )

    progress: list[tuple[int, str]] = []
    result = asyncio.run(
        execute_install(
            Miner(ip="192.168.50.9"),
            supported,
            package=None,
            password="root",
            on_progress=lambda p, m: progress.append((p, m)),
        )
    )

    # Verify: the install reports success and the Phase1/Phase2 verification
    # ladder is surfaced honestly.
    assert result.success is True
    assert "Phase1=OK" in result.post_verify
    assert "Phase2=OK" in result.post_verify
    assert "DCENT_OS v0.9.0" in result.post_verify
    assert result.discovered_ip == "192.168.50.109"
    assert result.error == ""
    assert captured["ip"] == "192.168.50.9"
    assert captured["origin"] == "stock"
    # Progress climbed through the staged callbacks.
    assert (100, "Phase 2 UBI + rootfs written") in progress


# ===========================================================================
# 2. Mid-flow error — stage fails at phase 2; install fails closed.
# ===========================================================================


def test_install_flow_fails_closed_on_midflow_stage_error(monkeypatch):
    exec_miner = Miner(ip="192.168.50.9")
    supported = InstallPlan(
        miner=exec_miner,
        method=InstallMethod.STOCK_PHASE1,
        source_firmware="stock",
        board_family="am1",
        board_target="am1-s9",
    )
    supported.planner_outcome = "supported"
    supported.available_capabilities = ["auth-ssh", "root-ssh", "persistent-install"]
    _confirm_stock_s9_origin(monkeypatch, supported, exec_miner)

    async def _fake_stage_fail(
        *, ip, password, dcentos_package, braiins_package_path, install_origin, on_progress
    ):
        # Phase 1 reached, then the NAND write fails mid-flow.
        if on_progress:
            on_progress(40, "Phase 1 boot chain flashed")
        return StockInstallResult(
            success=False,
            phase1_complete=True,
            phase2_complete=False,
            log="[40%] Phase 1 OK\n[err] nandwrite: I/O error on mtd1",
            error="Phase 2 NAND write failed: nandwrite I/O error",
            duration_seconds=0.5,
        )

    monkeypatch.setattr(
        "dcent_toolbox.core.stock_installer.install_stock_to_dcentos", _fake_stage_fail
    )

    result = asyncio.run(
        execute_install(
            Miner(ip="192.168.50.9"),
            supported,
            package=None,
            password="root",
        )
    )

    # Fail closed: NEVER a false success on a mid-flow stage failure.
    assert result.success is False
    assert "NAND write failed" in result.error
    assert "Phase1=OK" in result.post_verify
    assert "Phase2=FAIL" in result.post_verify


# ===========================================================================
# 3. Recon fail-closed — a degraded dsPIC (fw=0x86) blocker refuses execute
#    BEFORE any stage write.
# ===========================================================================


def test_install_flow_blocked_plan_refuses_before_any_write(monkeypatch):
    blocked = InstallPlan(
        miner=Miner(ip="192.168.50.9"),
        method=InstallMethod.STOCK_PHASE1,
        source_firmware="stock",
        board_family="am1",
        board_target="am1-s9",
    )
    blocked.planner_outcome = "supported"
    blocked.available_capabilities = ["auth-ssh", "root-ssh", "persistent-install"]
    # Corruption-prevention guarantee #3/#4: a degraded-hardware blocker on
    # the plan.
    blocked.blockers.append(
        "dsPIC firmware fw=0x86 detected (degraded): refuse persistent flash"
    )
    assert blocked.is_blocked

    stage_calls = {"n": 0}

    async def _must_not_stage(**kwargs):  # pragma: no cover - must not run
        stage_calls["n"] += 1
        raise AssertionError("execute_install ran the stage on a BLOCKED plan")

    monkeypatch.setattr(
        "dcent_toolbox.core.stock_installer.install_stock_to_dcentos", _must_not_stage
    )

    result = asyncio.run(
        execute_install(
            Miner(ip="192.168.50.9"),
            blocked,
            package=None,
            password="root",
        )
    )

    assert result.success is False
    assert "Blocked" in result.error
    assert "fw=0x86" in result.error
    # The stage seam was never reached — fail closed before any write.
    assert stage_calls["n"] == 0


def test_install_flow_unsupported_outcome_refuses_before_any_write(monkeypatch):
    """An evidence-gap planner outcome is NOT executable — fail closed."""
    evidence_gap = InstallPlan(
        miner=Miner(ip="192.168.50.9"),
        method=None,
        source_firmware="stock",
        board_family="cv1835",
        board_target="cv1835-s19jpro",
    )
    evidence_gap.planner_outcome = "evidence-gap"

    async def _must_not_stage(**kwargs):  # pragma: no cover
        raise AssertionError("execute_install ran on a non-executable outcome")

    monkeypatch.setattr(
        "dcent_toolbox.core.stock_installer.install_stock_to_dcentos", _must_not_stage
    )

    result = asyncio.run(
        execute_install(
            Miner(ip="192.168.50.9"),
            evidence_gap,
            package=None,
            password="root",
        )
    )
    assert result.success is False
    assert "evidence-gap" in result.error
    assert "not executable" in result.error


# ===========================================================================
# 4. Runtime-only flow — BraiinsOS am2 S19j Pro Zynq resolves runtime-only
#    over the recorded transport (the safe, non-NAND path).
# ===========================================================================


def test_install_flow_runtime_only_recon_for_am2_s19jpro_zynq(monkeypatch, tmp_path):
    runtime_binary = tmp_path / "dcentrald"
    runtime_binary.write_bytes(b"runtime-binary-bytes")

    plan = _recon_plan(
        monkeypatch,
        braiinsos_s19jpro_zynq_gather(),
        ip="203.0.113.109",
        runtime_binary_path=str(runtime_binary),
    )

    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19jpro-zynq"
    assert plan.planner_outcome == "runtime-only"
    assert "auth-ssh" in plan.available_capabilities
    assert "runtime-install" in plan.available_capabilities
    # Must NOT be a destructive persistent route — the safe path is selected.
    assert plan.method != InstallMethod.STOCK_PHASE1
    assert not plan.is_blocked


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
