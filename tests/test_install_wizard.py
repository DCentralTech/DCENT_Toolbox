"""Tests for the multi-step Install Wizard (tui.widgets.install_wizard).

Covers:

* Wizard mounts under App.run_test and the step machine advances
* Step 4 (Plan) calls the tool bridge with plan_only=True
* Step 5 (Execute) only fires after authorise (Y), with plan_only=False
* lab unit evidence-gap target requires DOUBLE Y to advance from Plan
* Bulk-select narrows routes to the intersection
* Verify step renders rows from the info call
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

import pytest

from dcent_toolbox.tui.catalog import FirmwareArtifact
from dcent_toolbox.tui.install import RoutePlan
from dcent_toolbox.tui.install.wizard_steps import (
    STEP_ORDER,
    ArtifactStep,
    ExecuteStep,
    PlanStep,
    RouteStep,
    TargetStep,
    VerifyStep,
)
from dcent_toolbox.tui.install.wizard_steps.plan import (
    EVIDENCE_GAP_TARGETS,
    has_evidence_gap_target,
)
from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.install_wizard import (
    InstallWizard,
    WizardOutcome,
)


# ---------------------------------------------------------------------------
# Mock tool bridge
# ---------------------------------------------------------------------------


class _MockBridge:
    """Captures every run_tool call and returns a scripted ToolResult."""

    def __init__(self):
        self.calls: list[dict] = []
        self.next_result: Optional[ToolResult] = None

    async def __call__(
        self, name, targets, args, *, plan_only=False, on_log=None
    ):
        self.calls.append({
            "name": name,
            "targets": list(targets),
            "args": dict(args or {}),
            "plan_only": plan_only,
        })
        if self.next_result is not None:
            return self.next_result
        # Default: dry_run_ready for plan, completed for execute.
        if plan_only:
            return ToolResult(
                ok=True,
                proof_ladder_state="dry_run_ready",
                proof_scope="not_target_contacted",
                summary=f"plan for {len(targets)} target(s)",
                targets=list(targets),
            )
        return ToolResult(
            ok=True,
            proof_ladder_state="upload_accepted",
            proof_scope="execution_attempted_only",
            summary=f"executed on {len(targets)} target(s)",
            targets=list(targets),
        )


def _empty_catalog():
    return []


# ---------------------------------------------------------------------------
# Step transition tests (no Textual app needed — pure state machine)
# ---------------------------------------------------------------------------


def test_wizard_default_step_is_target():
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    assert w.step_key == "target"


def test_wizard_can_advance_target_when_targets_present():
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    state = w.state
    state["targets"] = ["10.0.0.1"]
    assert TargetStep.can_advance(state)


def test_wizard_route_step_populated_from_classifier():
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    # Mounting normally happens in on_mount; we simulate.
    w._refresh_route_plans()
    plans = w.state["route_plans"]
    assert plans
    assert plans[0].route_key == "stock-s9-two-reboot"


def test_wizard_bulk_select_narrows_to_intersection():
    """If two targets have different firmware, only shared routes appear."""
    w = InstallWizard(
        targets=["10.0.0.1", "10.0.0.2"],
        contexts={
            "10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"},
            "10.0.0.2": {"firmware_type": "braiinsos", "family": "am1-s9"},
        },
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    w._refresh_route_plans()
    # Stock → stock-s9-two-reboot; braiinsos → am1-braiinsos-ubi-replace.
    # They share nothing, so the intersection is empty.
    assert w.state["route_plans"] == []


def test_admit_wizard_artifacts_uses_expected_names_not_first_catalog():
    from dcent_toolbox.core.wizard_identity import admit_wizard_artifacts

    s9 = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am1-s9.tar"),
        family="am1-s9",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="x" * 64,
        size_bytes=1,
        signed=False,
        supported_routes=("am1-sysupgrade-ab",),
    )
    s21 = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am3-s21.tar"),
        family="am3-aml-s21",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="y" * 64,
        size_bytes=1,
        signed=False,
        supported_routes=("am3-control-board-replacement",),
    )
    shared = {
        "status": "experimental",
        "board_target": "am1-s9",
        "artifact": {
            "status": "missing",
            "expected_filenames": ["dcentos-sysupgrade-am1-s9.tar"],
        },
    }
    decision = admit_wizard_artifacts([s21, s9], shared)
    assert [item.path.name for item in decision["admitted"]] == [
        "dcentos-sysupgrade-am1-s9.tar"
    ]
    assert decision["chosen_path"].endswith("dcentos-sysupgrade-am1-s9.tar")
    blocked = admit_wizard_artifacts(
        [s21, s9],
        {"status": "ambiguous", "board_target": "", "artifact": {"expected_filenames": []}},
    )
    assert blocked["admitted"] == []
    assert blocked["chosen_path"] is None


def test_wizard_artifact_filter_matches_family():
    fake_artifact = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am1-s9.tar"),
        family="am1-s9",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="x" * 64,
        size_bytes=22_000_000,
        signed=False,
        supported_routes=("am1-sysupgrade-ab",),
    )
    wrong_family = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am3-s21.tar"),
        family="am3-aml-s21",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="y" * 64,
        size_bytes=42_000_000,
        signed=False,
        supported_routes=("am3-control-board-replacement",),
    )
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=lambda: [fake_artifact, wrong_family],
    )
    w._refresh_route_plans()
    w._scan_catalog()
    w._refresh_filtered_artifacts()
    filtered = w.state["filtered_artifacts"]
    assert len(filtered) == 1
    assert filtered[0].family == "am1-s9"
    assert filtered[0].path.name == "dcentos-sysupgrade-am1-s9.tar"


def test_wizard_ambiguous_identity_admits_no_package():
    from dcent_toolbox.tui.install.wizard_steps.artifact import ArtifactStep

    s9 = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am1-s9.tar"),
        family="am1-s9",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="x" * 64,
        size_bytes=22_000_000,
        signed=False,
        supported_routes=("am1-sysupgrade-ab",),
    )
    s21 = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am3-s21.tar"),
        family="am3-aml-s21",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="y" * 64,
        size_bytes=42_000_000,
        signed=False,
        supported_routes=("am3-control-board-replacement",),
    )
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"model": "Antminer S19j Pro"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=lambda: [s9, s21],
    )
    w._scan_catalog()
    w._refresh_filtered_artifacts()
    shared = (w.state.get("shared_profiles") or {}).get("10.0.0.1") or {}
    assert shared.get("status") == "ambiguous"
    assert ((shared.get("artifact") or {}).get("expected_filenames") or []) == []
    assert w.state["filtered_artifacts"] == []
    assert w.state.get("chosen_artifact_path") is None
    assert ArtifactStep.can_advance(w.state) is False


def test_wizard_s19k_refuses_s21_package():
    s21 = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am3-s21.tar"),
        family="am3-aml-s21",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="y" * 64,
        size_bytes=42_000_000,
        signed=False,
        supported_routes=("am3-control-board-replacement",),
    )
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={
            "10.0.0.1": {
                "firmware_type": "stock",
                "family": "amlogic-s19k",
                "board_target": "amlogic-s19k",
            }
        },
        run_tool_async=_MockBridge(),
        catalog_scanner=lambda: [s21],
    )
    w._scan_catalog()
    w._refresh_filtered_artifacts()
    names = [item.path.name for item in w.state["filtered_artifacts"]]
    assert "dcentos-sysupgrade-am3-s21.tar" not in names
    assert w.state.get("chosen_artifact_path") is None
    expected = (
        ((w.state.get("shared_profiles") or {}).get("10.0.0.1") or {})
        .get("artifact") or {}
    ).get("expected_filenames") or []
    assert expected
    assert not any("s21" in str(name).lower() for name in expected)
    w.state["chosen_artifact_path"] = str(s21.path)
    w.state["all_artifacts"] = [s21]
    from dcent_toolbox.tui.install.wizard_steps.artifact import ArtifactStep

    assert ArtifactStep.can_advance(w.state) is False


def test_admit_braiins_ssh_only_for_unique_s9_stock_route():
    from dcent_toolbox.core.wizard_identity import admit_wizard_artifacts

    ssh = FirmwareArtifact(
        path=Path("/tmp/braiins-os-2019-06-05-0-dev-ssh.tar"),
        family="am1-s9",
        kind="braiinsos-ssh",
        version="2019-06-05",
        sha256="z" * 64,
        size_bytes=1,
        signed=False,
        supported_routes=("stock-s9-two-reboot",),
    )
    s9 = {
        "status": "experimental",
        "board_target": "am1-s9",
        "artifact": {
            "status": "missing",
            "expected_filenames": ["dcentos-sysupgrade-am1-s9.tar"],
        },
    }
    ok = admit_wizard_artifacts([ssh], s9, chosen_route_key="stock-s9-two-reboot")
    assert [item.path.name for item in ok["admitted"]] == [
        "braiins-os-2019-06-05-0-dev-ssh.tar"
    ]
    none = admit_wizard_artifacts([ssh], s9, chosen_route_key=None)
    assert none["admitted"] == []
    s19k = {
        "status": "experimental",
        "board_target": "amlogic-s19k",
        "artifact": {
            "status": "missing",
            "expected_filenames": ["dcentos-sysupgrade-am3-s19k.tar"],
        },
    }
    blocked = admit_wizard_artifacts(
        [ssh], s19k, chosen_route_key="stock-s9-two-reboot"
    )
    assert blocked["admitted"] == []


# ---------------------------------------------------------------------------
# Plan step — verifies plan_only=True is passed to the bridge
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_step_plan_calls_run_tool_with_plan_only_true():
    bridge = _MockBridge()
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    w._refresh_route_plans()
    # Direct async call into the plan worker.
    await w._run_plan.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls
    plan_call = bridge.calls[0]
    assert plan_call["name"] == "install"
    assert plan_call["plan_only"] is True
    assert plan_call["targets"] == ["10.0.0.1"]
    # Recorded plan_result on state.
    assert w.state["plan_result"] is not None
    assert w.state["plan_result"].ok is True


@pytest.mark.asyncio
async def test_step_execute_calls_run_tool_with_plan_only_false():
    bridge = _MockBridge()
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    w._refresh_route_plans()
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    # We expect at least one call with plan_only=False.
    exec_calls = [c for c in bridge.calls if c["plan_only"] is False]
    assert exec_calls
    assert exec_calls[0]["name"] == "install"
    assert exec_calls[0]["args"].get("yes") is True
    assert w.state["execute_result"].ok is True


@pytest.mark.asyncio
async def test_wizard_execute_refuses_s19k_before_install_tool():
    from dcent_toolbox.core.wizard_identity import wizard_execute_block

    bridge = _MockBridge()
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={
            "10.0.0.1": {
                "firmware_type": "stock",
                "family": "amlogic-s19k",
                "board_target": "amlogic-s19k",
            }
        },
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    reason = wizard_execute_block(w.state)
    assert reason
    assert "s19k" in reason.lower()
    w.state["plan_result"] = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        targets=["10.0.0.1"],
    )
    w.state["authorised"] = True
    assert PlanStep.can_advance(w.state) is False
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls == []
    assert w.state["execute_result"].ok is False
    assert w.state["execute_result"].device_contact == "none"


def test_wizard_execute_block_ambiguous_s19j_and_unique_s9():
    from dcent_toolbox.core.wizard_identity import (
        attach_shared_profiles,
        wizard_execute_block,
    )

    amb = {"targets": ["10.0.0.1"], "contexts": {"10.0.0.1": {"model": "Antminer S19j Pro"}}}
    attach_shared_profiles(amb)
    assert wizard_execute_block(amb)
    s9 = {"targets": ["10.0.0.1"], "contexts": {"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}}}
    attach_shared_profiles(s9)
    assert wizard_execute_block(s9) is None


@pytest.mark.asyncio
async def test_wizard_execute_refuses_ambiguous_s19j_and_base_s19():
    bridge = _MockBridge()
    s19j = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"model": "Antminer S19j Pro"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await s19j._run_execute.__wrapped__(s19j)  # type: ignore[attr-defined]
    assert bridge.calls == []
    assert s19j.state["execute_result"].device_contact == "none"

    base = InstallWizard(
        targets=["10.0.0.1"],
        contexts={
            "10.0.0.1": {
                "firmware_type": "stock",
                "family": "am2-s19",
                "board_target": "am2-s19",
            }
        },
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await base._run_execute.__wrapped__(base)  # type: ignore[attr-defined]
    assert bridge.calls == []
    assert base.state["execute_result"].ok is False
    assert "evidence-gap" in (base.state["execute_result"].summary or "")


def test_g51_wizard_bulk_mixed_identities_refuse():
    from dcent_toolbox.core.wizard_identity import (
        attach_shared_profiles,
        wizard_artifact_can_advance,
        wizard_execute_block,
    )

    mixed = {
        "targets": ["10.0.0.1", "10.0.0.2"],
        "contexts": {
            "10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"},
            "10.0.0.2": {
                "firmware_type": "stock",
                "family": "am2-s19jpro-zynq",
                "board_target": "am2-s19jpro-zynq",
            },
        },
    }
    attach_shared_profiles(mixed)
    reason = wizard_execute_block(mixed)
    assert reason and "mixed" in reason.lower()
    mixed["chosen_artifact_path"] = "/tmp/xil1.tar"
    assert wizard_artifact_can_advance(mixed) is False

    twins = {
        "targets": ["10.0.0.1", "10.0.0.2"],
        "contexts": {
            "10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"},
            "10.0.0.2": {"firmware_type": "stock", "family": "am1-s9"},
        },
    }
    attach_shared_profiles(twins)
    assert wizard_execute_block(twins) is None


@pytest.mark.asyncio
async def test_g51_wizard_execute_refuses_s9_plus_zynq():
    bridge = _MockBridge()
    w = InstallWizard(
        targets=["10.0.0.1", "10.0.0.2"],
        contexts={
            "10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"},
            "10.0.0.2": {
                "firmware_type": "stock",
                "family": "am2-s19jpro-zynq",
                "board_target": "am2-s19jpro-zynq",
            },
        },
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls == []
    assert w.state["execute_result"].ok is False
    assert w.state["execute_result"].device_contact == "none"
    assert "mixed" in (w.state["execute_result"].summary or "").lower()


def test_confirm_install_execute_block_helper():
    from dcent_toolbox.core.wizard_identity import confirm_install_execute_block

    assert confirm_install_execute_block("reboot", ["10.0.0.1"], {}) is None
    assert confirm_install_execute_block("install", ["10.0.0.1"], {}) is None
    assert confirm_install_execute_block(
        "install",
        ["10.0.0.1"],
        {"source": "auto", "runtime_only": False, "skip_backup": False},
    ) is None
    assert confirm_install_execute_block(
        "install", ["10.0.0.1"], {"board": "am1-s9", "source": "auto"}
    ) is None
    s19k = confirm_install_execute_block(
        "install",
        ["10.0.0.1"],
        {"board": "amlogic-s19k", "source": "auto"},
    )
    assert s19k and "s19k" in s19k.lower()
    s19j = confirm_install_execute_block(
        "install", ["10.0.0.1"], {"model": "Antminer S19j Pro"}
    )
    assert s19j
    base = confirm_install_execute_block(
        "install", ["10.0.0.1"], {"board": "am2-s19"}
    )
    assert base and "evidence-gap" in base


@pytest.mark.asyncio
async def test_confirm_install_s19k_does_not_stream(monkeypatch):
    from dcent_toolbox.tui.tools import ToolSpec
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    streamed: list[str] = []

    async def boom(name, targets, args, plan_only=False):
        streamed.append(name)
        if False:
            yield "no"

    monkeypatch.setattr(
        "dcent_toolbox.tui.widgets.confirm.stream_tool", boom
    )
    spec = ToolSpec(
        name="install",
        title="Install",
        risk="destructive",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=True,
        args=(),
        description="install",
        category="install",
    )
    modal = ProofLadderConfirm(
        spec, ["10.0.0.1"], {"board": "amlogic-s19k"}
    )
    modal._phase = "plan-ready"
    await modal._run_execute_phase.__wrapped__(modal)
    assert streamed == []
    assert modal._final_result is not None
    assert modal._final_result.ok is False
    assert modal._final_result.device_contact == "none"
    assert "s19k" in (modal._final_result.summary or "").lower()


# ---------------------------------------------------------------------------
# G50 — palette / device-menu / fleet thread miner identity into Confirm
# ---------------------------------------------------------------------------


def _argprompt_install_defaults() -> dict:
    """Real ArgPrompt shape: source=auto plus shipped bool defaults."""

    from dcent_toolbox.tui.tools.wrappers.install import _INSTALL_SPEC

    out: dict = {}
    for arg in _INSTALL_SPEC.args:
        if arg.default is not None:
            out[arg.name] = arg.default
    assert out.get("source") == "auto"
    return out


def _core_miner(ip: str, model: str, board: str = "", family: str = ""):
    from dcent_toolbox.core.miner import FirmwareType, Miner, PlatformProfile

    return Miner(
        ip=ip,
        model=model,
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(
            board_target=board or "unknown",
            board_family=family or "unknown",
        ),
    )


class _DisplayRow:
    def __init__(self, ip: str, model: str) -> None:
        self.name = f"{ip} · {model}"
        self.ip = ip
        self.model = ""
        self.firmware = "stock"


def test_g50_bind_argprompt_identity_s19k_s19j_am2_s19_s9():
    from dcent_toolbox.core.wizard_identity import (
        bind_install_identity_args,
        confirm_install_execute_block,
    )

    defaults = _argprompt_install_defaults()
    ip = "10.0.0.50"

    s19k = bind_install_identity_args(
        defaults,
        [ip],
        devices=[_DisplayRow(ip, "Antminer S19k Pro")],
        core_miners={
            ip: _core_miner(ip, "Antminer S19k Pro", "amlogic-s19k", "amlogic-s19k")
        },
    )
    assert s19k["source"] == "auto"
    assert s19k["model"] == "Antminer S19k Pro"
    assert s19k["board"] == "amlogic-s19k"
    s19k_block = confirm_install_execute_block("install", [ip], s19k)
    assert s19k_block and "s19k" in s19k_block.lower()

    s19j = bind_install_identity_args(
        defaults,
        [ip],
        devices=[_DisplayRow(ip, "Antminer S19j Pro")],
        core_miners={ip: _core_miner(ip, "Antminer S19j Pro")},
    )
    assert s19j["model"] == "Antminer S19j Pro"
    assert not s19j.get("board")
    assert confirm_install_execute_block("install", [ip], s19j)

    base = bind_install_identity_args(
        defaults,
        [ip],
        devices=[_DisplayRow(ip, "Antminer S19")],
        core_miners={ip: _core_miner(ip, "Antminer S19", "am2-s19", "am2-s19")},
    )
    base_block = confirm_install_execute_block("install", [ip], base)
    assert base_block and "evidence-gap" in base_block

    s9 = bind_install_identity_args(
        defaults,
        [ip],
        devices=[_DisplayRow(ip, "Antminer S9")],
        core_miners={ip: _core_miner(ip, "Antminer S9", "am1-s9", "am1-s9")},
    )
    assert s9["board"] == "am1-s9"
    assert confirm_install_execute_block("install", [ip], s9) is None


def test_g50_display_name_only_model_s19k_and_s9():
    from dcent_toolbox.core.wizard_identity import (
        bind_install_identity_args,
        confirm_install_execute_block,
    )

    defaults = _argprompt_install_defaults()
    ip = "10.0.0.51"
    s19k = bind_install_identity_args(
        defaults, [ip], devices=[_DisplayRow(ip, "Antminer S19k Pro")]
    )
    assert s19k["model"] == "Antminer S19k Pro"
    assert confirm_install_execute_block("install", [ip], s19k)
    s9 = bind_install_identity_args(
        defaults, [f"{ip} · Antminer S9"], devices=[_DisplayRow(ip, "Antminer S9")]
    )
    assert s9["model"] == "Antminer S9"
    assert confirm_install_execute_block("install", [ip], s9) is None


def test_g50_after_args_and_fleet_thread_identity_into_confirm():
    from dcent_toolbox.tui.screens.main import MainScreen
    from dcent_toolbox.tui.tools.wrappers.install import _INSTALL_SPEC
    from dcent_toolbox.tui.wave4_fleet_screen_mixin import _after_fleet_args
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    from dcent_toolbox.tui.widgets.fleet_plan import FleetPlanTable
    from dcent_toolbox.core.wizard_identity import confirm_install_execute_block

    ip = "10.0.0.52"
    defaults = _argprompt_install_defaults()

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, _cb=None):
            self.pushed.append(modal)

    class _Data:
        def __init__(self) -> None:
            self._miners = {
                ip: _core_miner(ip, "Antminer S19k Pro", "amlogic-s19k", "amlogic-s19k")
            }

        def devices(self):
            return [_DisplayRow(ip, "Antminer S19k Pro")]

    class _Host:
        def __init__(self) -> None:
            self.app = _App()
            self._enable_fx = False
            self._data = _Data()
            self.direct: list[str] = []

        def _start_output_panel(self, spec, targets):
            return None

        def _run_tool_direct(self, spec, targets, args):
            self.direct.append(spec.name)

    host = _Host()
    MainScreen._after_args(host, _INSTALL_SPEC, [ip], dict(defaults))  # type: ignore[arg-type]
    assert host.direct == []
    assert isinstance(host.app.pushed[0], ProofLadderConfirm)
    confirm_args = host.app.pushed[0]._args
    assert confirm_args["source"] == "auto"
    assert confirm_args["board"] == "amlogic-s19k"
    assert confirm_install_execute_block("install", [ip], confirm_args)

    fleet = _Host()
    _after_fleet_args(fleet, _INSTALL_SPEC, [ip], dict(defaults))
    assert isinstance(fleet.app.pushed[0], FleetPlanTable)
    fleet_args = fleet.app.pushed[0]._args
    assert fleet_args["board"] == "amlogic-s19k"
    assert confirm_install_execute_block("install", [ip], fleet_args)


def test_g50_after_args_unique_s9_not_blocked():
    from dcent_toolbox.tui.screens.main import MainScreen
    from dcent_toolbox.tui.tools.wrappers.install import _INSTALL_SPEC
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    from dcent_toolbox.core.wizard_identity import confirm_install_execute_block

    ip = "10.0.0.53"
    defaults = _argprompt_install_defaults()

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, _cb=None):
            self.pushed.append(modal)

    class _Data:
        def __init__(self) -> None:
            self._miners = {ip: _core_miner(ip, "Antminer S9", "am1-s9", "am1-s9")}

        def devices(self):
            return [_DisplayRow(ip, "Antminer S9")]

    class _Host:
        def __init__(self) -> None:
            self.app = _App()
            self._enable_fx = False
            self._data = _Data()
            self.direct: list[str] = []

        def _start_output_panel(self, spec, targets):
            return None

        def _run_tool_direct(self, spec, targets, args):
            self.direct.append(spec.name)

    host = _Host()
    MainScreen._after_args(host, _INSTALL_SPEC, [ip], dict(defaults))  # type: ignore[arg-type]
    assert isinstance(host.app.pushed[0], ProofLadderConfirm)
    assert confirm_install_execute_block(
        "install", [ip], host.app.pushed[0]._args
    ) is None


def test_g50_wizard_contexts_use_core_board_target():
    from dcent_toolbox.tui.wave4_install_screen_mixin import InstallWizardScreenMixin

    ip = "10.0.0.54"

    class _Data:
        def __init__(self) -> None:
            self._miners = {
                ip: _core_miner(ip, "Antminer S19", "am2-s19", "am2-s19")
            }

        def devices(self):
            return [_DisplayRow(ip, "Antminer S19")]

    class _Host(InstallWizardScreenMixin):
        def __init__(self) -> None:
            self._data = _Data()

    ctx = _Host()._build_install_contexts([ip])
    assert ctx[ip]["model"] == "Antminer S19"
    assert ctx[ip]["board_target"] == "am2-s19"


@pytest.mark.asyncio
async def test_g50_confirm_execute_refuses_merged_s19k_not_s9(monkeypatch):
    from dcent_toolbox.core.wizard_identity import bind_install_identity_args
    from dcent_toolbox.tui.tools.wrappers.install import _INSTALL_SPEC
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    streamed: list[str] = []

    async def boom(name, targets, args, plan_only=False):
        streamed.append(name)
        if False:
            yield "no"

    monkeypatch.setattr("dcent_toolbox.tui.widgets.confirm.stream_tool", boom)
    defaults = _argprompt_install_defaults()
    ip = "10.0.0.55"
    s19k_args = bind_install_identity_args(
        defaults,
        [ip],
        core_miners={
            ip: _core_miner(ip, "Antminer S19k Pro", "amlogic-s19k", "amlogic-s19k")
        },
    )
    modal = ProofLadderConfirm(_INSTALL_SPEC, [ip], s19k_args)
    modal._phase = "plan-ready"
    await modal._run_execute_phase.__wrapped__(modal)
    assert streamed == []
    assert modal._final_result is not None
    assert modal._final_result.ok is False
    assert modal._final_result.device_contact == "none"

    streamed.clear()
    s9_args = bind_install_identity_args(
        defaults,
        [ip],
        core_miners={ip: _core_miner(ip, "Antminer S9", "am1-s9", "am1-s9")},
    )
    s9_modal = ProofLadderConfirm(_INSTALL_SPEC, [ip], s9_args)
    s9_modal._phase = "plan-ready"
    await s9_modal._run_execute_phase.__wrapped__(s9_modal)
    assert streamed == ["install"]


def test_g50_bulk_s9_plus_s19k_refuses_confirm():
    from dcent_toolbox.core.wizard_identity import (
        bind_install_identity_args,
        confirm_install_execute_block,
    )

    defaults = _argprompt_install_defaults()
    s9 = "10.0.0.60"
    s19k = "10.0.0.61"
    cores = {
        s9: _core_miner(s9, "Antminer S9", "am1-s9", "am1-s9"),
        s19k: _core_miner(s19k, "Antminer S19k Pro", "amlogic-s19k", "amlogic-s19k"),
    }
    merged = bind_install_identity_args(defaults, [s9, s19k], core_miners=cores)
    blocked = confirm_install_execute_block("install", [s9, s19k], merged)
    assert blocked
    assert "s19k" in blocked.lower()
    inverse = bind_install_identity_args(defaults, [s19k, s9], core_miners=cores)
    assert confirm_install_execute_block("install", [s19k, s9], inverse)

    twins = bind_install_identity_args(
        defaults,
        [s9, "10.0.0.62"],
        core_miners={
            s9: cores[s9],
            "10.0.0.62": _core_miner("10.0.0.62", "Antminer S9", "am1-s9", "am1-s9"),
        },
    )
    assert confirm_install_execute_block(
        "install", [s9, "10.0.0.62"], twins
    ) is None

    mixed_ok = bind_install_identity_args(
        defaults,
        [s9, "10.0.0.63"],
        core_miners={
            s9: cores[s9],
            "10.0.0.63": _core_miner(
                "10.0.0.63", "Antminer S19j Pro", "am2-s19jpro-zynq", "am2-s19jpro-zynq"
            ),
        },
    )
    mixed_reason = confirm_install_execute_block(
        "install", [s9, "10.0.0.63"], mixed_ok
    )
    assert mixed_reason and "mixed" in mixed_reason.lower()

    unbound = confirm_install_execute_block(
        "install", [s9, s19k], dict(defaults)
    )
    assert unbound and "bulk" in unbound.lower()


@pytest.mark.asyncio
async def test_g50_confirm_execute_refuses_s9_plus_s19k(monkeypatch):
    from dcent_toolbox.core.wizard_identity import bind_install_identity_args
    from dcent_toolbox.tui.tools.wrappers.install import _INSTALL_SPEC
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    streamed: list[str] = []

    async def boom(name, targets, args, plan_only=False):
        streamed.append(name)
        if False:
            yield "no"

    monkeypatch.setattr("dcent_toolbox.tui.widgets.confirm.stream_tool", boom)
    s9 = "10.0.0.70"
    s19k = "10.0.0.71"
    args = bind_install_identity_args(
        _argprompt_install_defaults(),
        [s9, s19k],
        core_miners={
            s9: _core_miner(s9, "Antminer S9", "am1-s9", "am1-s9"),
            s19k: _core_miner(s19k, "Antminer S19k Pro", "amlogic-s19k", "amlogic-s19k"),
        },
    )
    modal = ProofLadderConfirm(_INSTALL_SPEC, [s9, s19k], args)
    modal._phase = "plan-ready"
    await modal._run_execute_phase.__wrapped__(modal)
    assert streamed == []
    assert modal._final_result is not None
    assert modal._final_result.ok is False
    assert modal._final_result.device_contact == "none"


# ---------------------------------------------------------------------------
# lab unit evidence-gap double-Y gate
# ---------------------------------------------------------------------------


def test_evidence_gap_detection():
    assert has_evidence_gap_target(["192.168.1.78"]) is True
    assert has_evidence_gap_target(["192.168.1.1", "192.168.1.78"]) is True
    assert has_evidence_gap_target(["10.0.0.1"]) is False
    assert has_evidence_gap_target([]) is False


def test_78_target_requires_double_y_to_advance_plan_step():
    w = InstallWizard(
        targets=["192.168.1.78"],
        contexts={"192.168.1.78": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    # Simulate completed plan.
    w.state["plan_result"] = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=["192.168.1.78"],
    )
    # First Y press — increments counter, can_advance still False.
    w.state["double_y_count"] = 1
    assert PlanStep.can_advance(w.state) is False
    # Second Y press — counter at 2, can_advance True.
    w.state["double_y_count"] = 2
    assert PlanStep.can_advance(w.state) is True


def test_normal_target_only_needs_single_authorise_flag():
    state = {
        "targets": ["10.0.0.1"],
        "plan_result": ToolResult(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary="plan ok",
            targets=["10.0.0.1"],
        ),
        "authorised": False,
    }
    assert PlanStep.can_advance(state) is False
    state["authorised"] = True
    assert PlanStep.can_advance(state) is True


def test_78_target_renders_red_banner():
    w = InstallWizard(
        targets=["192.168.1.78"],
        contexts={"192.168.1.78": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    assert w.has_evidence_gap_target is True
    body = PlanStep.render(w.state)
    assert "192.168.1.78" in body
    assert "DOUBLE-Y" in body
    assert "the project docs safety rule" in body


# ---------------------------------------------------------------------------
# Route step selection
# ---------------------------------------------------------------------------


def test_route_step_select_next_wraps():
    plan_a = RoutePlan(route_key="r-a", family="am1-s9",
                       label="A", risk="safe", recommended=True)
    plan_b = RoutePlan(route_key="r-b", family="am1-s9",
                       label="B", risk="safe")
    state = {"route_plans": [plan_a, plan_b], "chosen_route_key": "r-a"}
    RouteStep.select_next(state, 1)
    assert state["chosen_route_key"] == "r-b"
    RouteStep.select_next(state, 1)
    assert state["chosen_route_key"] == "r-a"  # wraps


def test_route_step_no_plans_uses_real_command_not_internal_slash_command():
    # The no-route hint must point at a REAL user command, never the
    # internal /DCENT_RE agent slash-command.
    state = {
        "targets": ["10.0.0.7"],
        "contexts": {"10.0.0.7": {"firmware_type": "unknown", "family": "unknown"}},
        "route_plans": [],
    }
    body = RouteStep.render(state)
    assert "/DCENT_RE" not in body
    assert "dcent detect 10.0.0.7" in body or "dcent fingerprint 10.0.0.7" in body


def test_route_step_no_plans_redirects_bitaxe_to_esp_rail():
    # A Bitaxe/ESP target must get the actionable ESP redirect, not a dead-end.
    state = {
        "targets": ["10.0.0.42"],
        "contexts": {"10.0.0.42": {"firmware_type": "bitaxe", "family": "esp32-bitaxe"}},
        "route_plans": [],
    }
    body = RouteStep.render(state)
    assert "/DCENT_RE" not in body
    assert "Bitaxe" in body
    assert "Ctrl+Shift+A" in body
    assert "dcent install 10.0.0.42 -f" in body


# ---------------------------------------------------------------------------
# Cancel / outcome
# ---------------------------------------------------------------------------


def test_wizard_outcome_default_is_cancelled():
    outcome = WizardOutcome()
    assert outcome.cancelled is True
    assert outcome.executed is False
    assert outcome.success is False


# ---------------------------------------------------------------------------
# Step rendering smoke tests
# ---------------------------------------------------------------------------


def test_target_step_renders_targets_list():
    state = {
        "targets": ["10.0.0.1"],
        "contexts": {"10.0.0.1": {
            "firmware_type": "stock",
            "family": "am1-s9",
            "asic": "bm1387",
        }},
    }
    body = TargetStep.render(state)
    assert "10.0.0.1" in body
    assert "am1-s9" in body
    assert "bm1387" in body


def test_target_step_marks_78_target():
    state = {"targets": ["192.168.1.78"], "contexts": {}}
    body = TargetStep.render(state)
    assert "evidence-gap" in body


def test_verify_step_renders_rows():
    """S2.7: Verify step renders mining-proof verdict rows."""
    state = {
        "verify_running": False,
        "verify_result": ToolResult(
            ok=True,
            proof_ladder_state="expected_version_observed",
            proof_scope="target_observed_partial",
            summary="verify_mining_proof ok",
            rows=[{
                "ip": "10.0.0.1",
                "status": "partial",
                "board_family": "am1-s9",
                "checks": [
                    {"name": "chain_enum", "outcome": "pass",
                     "detail": "60 chips >= 60"},
                ],
            }],
            targets=["10.0.0.1"],
        ),
        "verify_rows": [
            {"ip": "10.0.0.1", "status": "partial", "board_family": "am1-s9"}
        ],
    }
    body = VerifyStep.render(state)
    assert "expected_version_observed" in body
    assert "10.0.0.1" in body
    # PARTIAL verdict banner is present.
    assert "PARTIAL" in body


# ---------------------------------------------------------------------------
# Textual run_test — mount the wizard inside a tiny App
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wizard_mounts_under_run_test():
    from textual.app import App
    from textual.binding import Binding

    bridge = _MockBridge()

    class _Host(App):
        BINDINGS = []

        async def on_mount(self) -> None:
            await self.push_screen(
                InstallWizard(
                    targets=["10.0.0.1"],
                    contexts={"10.0.0.1": {
                        "firmware_type": "dcentos",
                        "family": "am1-s9",
                    }},
                    run_tool_async=bridge,
                    catalog_scanner=_empty_catalog,
                )
            )

    app = _Host()
    async with app.run_test() as pilot:
        # Let the screen mount.
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, InstallWizard)
        assert screen.step_key == "target"
        # Advance Target → Method (the novice SD-vs-Network fork).
        await pilot.press("enter")
        await pilot.pause()
        assert app.screen.step_key in {"method", "target"}


# ---------------------------------------------------------------------------
# Wave-4 audit SAFETY-3a — Backspace must reset lab unit double-Y counter
# ---------------------------------------------------------------------------


def test_back_from_plan_resets_double_y_counter_for_78_target():
    """SAFETY-3a — Operator must not bypass lab unit double-Y by backtracking.

    Sequence the audit found exploitable:
        1. Advance to Plan, press Y once  → counter=1, can_advance False
        2. Press Backspace to Artifact step
        3. Advance forward to Plan again
        4. Press Y once  → counter=2, can_advance True (BUG)

    Post-fix: leaving Plan via Back resets the counter to 0 (and any
    authorised flag), so the second Y press only takes the counter to
    1 — still below the gate. Double-Y is preserved.
    """
    w = InstallWizard(
        targets=["192.168.1.78"],
        contexts={"192.168.1.78": {
            "firmware_type": "stock", "family": "am1-s9"
        }},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    # Drive the state machine directly: forward to plan with a fake
    # completed plan result and a single accumulated Y press.
    w._step_idx = STEP_ORDER.index("plan")
    w.state["plan_result"] = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=["192.168.1.78"],
    )
    w.state["double_y_count"] = 1  # one Y press
    assert PlanStep.can_advance(w.state) is False

    # Operator now presses Backspace → action_back().
    w.action_back()
    # We should now be on the Artifact step, with counter reset.
    assert w.step_key == "artifact"
    assert w.state["double_y_count"] == 0
    assert w.state.get("authorised") is False


def test_back_from_plan_keeps_state_consistent_for_normal_targets():
    """A normal (non-lab unit) target also has the authorised flag reset.

    This is a deliberate defensive choice: the audit's exploit relies on
    counter persistence, and the simplest invariant is "Back nukes
    Plan-step authorisation in either case".
    """
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )
    w._step_idx = STEP_ORDER.index("plan")
    w.state["plan_result"] = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=["10.0.0.1"],
    )
    w.state["authorised"] = True
    w.action_back()
    assert w.step_key == "artifact"
    assert w.state.get("authorised") is False


# ---------------------------------------------------------------------------
# S2.7 — Verify step as terminal mining-proof gate
# ---------------------------------------------------------------------------


def _make_verify_result(verdict: str, *, ok: bool | None = None) -> ToolResult:
    """Build a ToolResult that resembles what the verify_mining_proof
    wrapper would emit. Used by S2.7 tests."""
    ladder_map = {
        "proven": ("mining_proof_observed", "target_observed_all_passed"),
        "partial": ("expected_version_observed", "target_observed_partial"),
        "failed": ("failed", "mining_proof_failed"),
        "unverifiable": ("unknown_after_upload", "mining_proof_unverifiable"),
    }
    ladder, scope = ladder_map[verdict]
    if ok is None:
        ok = verdict in ("proven", "partial")
    return ToolResult(
        ok=ok,
        proof_ladder_state=ladder,
        proof_scope=scope,
        summary=f"verify_mining_proof aggregate={verdict}",
        rows=[{
            "ip": "10.0.0.1",
            "status": verdict,
            "board_family": "am1-s9",
            "checks": [
                {"name": "chain_enum", "outcome": "pass",
                 "detail": "60 chips ok"},
                {"name": "first_nonce", "outcome": "pass",
                 "detail": "+45.2s"},
                {"name": "first_share", "outcome": "pass",
                 "detail": "+120.3s"},
            ],
        }],
        targets=["10.0.0.1"],
    )


@pytest.mark.asyncio
async def test_step_verify_calls_verify_mining_proof_tool():
    """S2.7 load-bearing: Step 6 dispatches verify_mining_proof, NOT info."""
    bridge = _MockBridge()
    bridge.next_result = _make_verify_result("proven")
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    w._refresh_route_plans()
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    # The bridge must have been called with verify_mining_proof.
    names = [c["name"] for c in bridge.calls]
    assert "verify_mining_proof" in names
    # Should NOT have been called with the legacy "info" name.
    assert "info" not in names


@pytest.mark.asyncio
async def test_step_verify_proven_schedules_auto_dismiss():
    """PROVEN verdict sets verify_auto_dismiss_in for 3s countdown."""
    bridge = _MockBridge()
    bridge.next_result = _make_verify_result("proven")
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_result"] is not None
    # PROVEN → auto-dismiss countdown scheduled.
    assert w.state["verify_auto_dismiss_in"] == 3
    # VerifyStep can_advance returns True for PROVEN immediately.
    assert VerifyStep.can_advance(w.state) is True


@pytest.mark.asyncio
async def test_step_verify_partial_offers_retry_or_accept():
    """PARTIAL verdict requires operator action (V retry or A accept)."""
    bridge = _MockBridge()
    bridge.next_result = _make_verify_result("partial")
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    # PARTIAL — wizard does NOT auto-dismiss.
    assert w.state["verify_auto_dismiss_in"] is None
    # can_advance is False until operator accepts partial proof.
    assert VerifyStep.can_advance(w.state) is False
    # Operator presses A → accept partial.
    w.state["verify_partial_accepted"] = True
    assert VerifyStep.can_advance(w.state) is True


@pytest.mark.asyncio
async def test_step_verify_failed_escalates_to_proof_ladder_confirm():
    """FAILED verdict triggers escalation flag — never closes silently."""
    bridge = _MockBridge()
    bridge.next_result = _make_verify_result("failed")
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    # FAILED → wizard tries to push ProofLadderConfirm. Without an App
    # attached the push falls back gracefully; the escalating flag
    # tracks the attempt.
    assert w.state["verify_escalating"] is True
    # can_advance is False until the operator authorises the
    # mining_proof_pending close via the confirm modal.
    assert VerifyStep.can_advance(w.state) is False


@pytest.mark.asyncio
async def test_step_verify_unverifiable_escalates_to_proof_ladder_confirm():
    """UNVERIFIABLE verdict (SSH timeout / no s99verify.json) also
    escalates — operator must explicitly authorise close."""
    bridge = _MockBridge()
    bridge.next_result = _make_verify_result("unverifiable", ok=False)
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_escalating"] is True
    assert VerifyStep.can_advance(w.state) is False
    # After operator authorises close-with-pending, can_advance flips.
    w.state["verify_proof_pending_authorised"] = True
    assert VerifyStep.can_advance(w.state) is True


@pytest.mark.asyncio
async def test_step_verify_surfaces_progress_lines():
    """Progress lines from the on_log callback land in verify_progress."""
    bridge = _MockBridge()
    # Custom bridge that emits progress.
    async def _progress_bridge(name, targets, args, *, plan_only=False, on_log=None):
        bridge.calls.append({
            "name": name, "targets": list(targets), "args": dict(args or {}),
            "plan_only": plan_only,
        })
        if on_log:
            on_log("[10.0.0.1] Waiting for chain enum (target ≤60s)...")
            on_log("[10.0.0.1] Waiting for first nonce (≤120s)...")
            on_log("[10.0.0.1] Waiting for first share (≤180s)...")
        return _make_verify_result("proven")

    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=_progress_bridge,
        catalog_scanner=_empty_catalog,
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    progress = w.state["verify_progress"]
    assert any("chain enum" in line for line in progress)
    assert any("first nonce" in line for line in progress)
    assert any("first share" in line for line in progress)


def test_step_verify_can_advance_blocks_close_when_pending():
    """Load-bearing: can_advance is False for FAILED/UNVERIFIABLE
    until the operator authorises mining_proof_pending close.
    """
    failed = {
        "verify_result": _make_verify_result("failed"),
        "verify_partial_accepted": False,
        "verify_proof_pending_authorised": False,
    }
    assert VerifyStep.can_advance(failed) is False
    failed["verify_proof_pending_authorised"] = True
    assert VerifyStep.can_advance(failed) is True

    unverifiable = {
        "verify_result": _make_verify_result("unverifiable", ok=False),
        "verify_partial_accepted": False,
        "verify_proof_pending_authorised": False,
    }
    assert VerifyStep.can_advance(unverifiable) is False


def test_step_verify_render_contains_terminal_banner():
    """Render emits the verdict banner for each terminal state."""
    for verdict in ("proven", "partial", "failed", "unverifiable"):
        state = {
            "verify_result": _make_verify_result(
                verdict, ok=verdict in ("proven", "partial")
            ),
            "verify_partial_accepted": False,
            "verify_proof_pending_authorised": False,
            "verify_escalating": False,
            "verify_auto_dismiss_in": None,
        }
        body = VerifyStep.render(state)
        # Banner contains the verdict name (uppercased).
        assert verdict.upper() in body


def test_step_verify_render_no_verify_pending_string():
    """LOAD-BEARING: rendered verify step never says 'verify pending'.

    Step 6 must ALWAYS render a verdict — `pending` only appears as the
    transient state when verify hasn't been kicked off yet. We assert
    that whenever a verify_result is present, the rendered body never
    contains the legacy 'verify pending' placeholder.
    """
    for verdict in ("proven", "partial", "failed", "unverifiable"):
        state = {
            "verify_result": _make_verify_result(
                verdict, ok=verdict in ("proven", "partial")
            ),
        }
        body = VerifyStep.render(state)
        assert "verify pending" not in body.lower()


# ---------------------------------------------------------------------------
# S2.7 — pre-existing test sanity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wizard_install_args_include_firmware_path():
    """The args passed to run_tool include the picked firmware path."""
    bridge = _MockBridge()
    fake_artifact = FirmwareArtifact(
        path=Path("/tmp/dcentos-sysupgrade-am1-s9.tar"),
        family="am1-s9",
        kind="dcentos-sysupgrade",
        version="0.5.0",
        sha256="x" * 64,
        size_bytes=22_000_000,
        signed=False,
        supported_routes=("am1-dcentos-ab-sysupgrade",),
    )
    w = InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "dcentos", "family": "am1-s9"}},
        run_tool_async=bridge,
        catalog_scanner=lambda: [fake_artifact],
    )
    w._refresh_route_plans()
    w._scan_catalog()
    w._refresh_filtered_artifacts()
    await w._run_plan.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls
    plan_call = bridge.calls[0]
    assert "firmware" in plan_call["args"]
    assert plan_call["args"]["firmware"].endswith("dcentos-sysupgrade-am1-s9.tar")
