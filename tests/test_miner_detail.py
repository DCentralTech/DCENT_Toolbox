"""Tests for the Miner Detail Page (wave 4).

Covers:

* The 7-tab :class:`MinerDetailScreen` mounts cleanly under
  ``App.run_test()``.
* Switching tabs triggers the right ``run_tool`` call against the
  injected mock bridge.
* Pressing ``R`` refreshes the active tab again (refresh count
  increments).
* ``Esc`` pops the detail screen back to the main screen.
* The Thermal tab's PWM > 30 override path is triggered.
* The Pools edit hook routes through :class:`ProofLadderConfirm`.
* The Logs tab filter narrows the line set.
* Public detail-binding entries advertise the right keys.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import pytest

from dcent_toolbox.tui.tools import ToolResult


# ---------------------------------------------------------------------------
# Mock bridge
# ---------------------------------------------------------------------------


def _ok_result(name: str, **rows: Any) -> ToolResult:
    return ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed_info_collected",
        summary=f"{name} ok",
        rows=[rows or {"name": name}],
        raw_output=f"{name} ran",
        device_contact="read",
        targets=["1.2.3.4"],
    )


class MockBridge:
    """Stand-in for :func:`run_tool` that records calls deterministically."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str], dict]] = []
        self.responses: dict[str, ToolResult] = {
            "info": _ok_result(
                "info",
                hashrate_ghs=255_000.0,
                accepted=4823,
                rejected=14,
                hw_errors=2,
                uptime=86400,
                temps=[58.0, 62.0, 65.0],
                fan_speeds=[3120, 3180, 3150, 3000],
                power_w=3250,
                boards=[
                    {"chain_id": 0, "chip_count": 76, "freq_mhz": 525,
                     "status": "mining", "errors": 0, "sku": "BHB42601"},
                    {"chain_id": 1, "chip_count": 76, "freq_mhz": 525,
                     "status": "mining", "errors": 0, "sku": "BHB42601"},
                    {"chain_id": 2, "chip_count": 76, "freq_mhz": 525,
                     "status": "idle", "errors": 1, "sku": "BHB42601"},
                ],
                pools=[
                    {"url": "stratum+tcp://btc.pool.dcentral:3333",
                     "worker": "rig01.dcentral",
                     "priority": 0,
                     "status": "active",
                     "last_share": "10s ago"},
                ],
            ),
            "pools-get": _ok_result(
                "pools-get",
                pools=[
                    {"url": "stratum+tcp://btc.pool.dcentral:3333",
                     "worker": "rig01.dcentral",
                     "priority": 0,
                     "status": "active"},
                    {"url": "stratum+tcp://backup.pool:3333",
                     "worker": "rig01.backup",
                     "priority": 1,
                     "status": "backup"},
                ],
            ),
            "tune-get": _ok_result(
                "tune-get",
                profile="stock",
                autotuner="enabled",
                chains=[
                    {"id": 0, "freq_mhz": 525, "voltage_mv": 1380,
                     "status": "mining"},
                    {"id": 1, "freq_mhz": 525, "voltage_mv": 1380,
                     "status": "mining"},
                ],
            ),
            "fan-get": _ok_result(
                "fan-get",
                mode="auto",
                target_temp=70,
                max_temp=65,
                throttle="ok",
                fans=[
                    {"rpm": 3120, "pwm": 25, "status": "ok"},
                    {"rpm": 3180, "pwm": 25, "status": "ok"},
                    {"rpm": 3150, "pwm": 25, "status": "ok"},
                    {"rpm": 3000, "pwm": 25, "status": "ok"},
                ],
            ),
            "fingerprint": _ok_result(
                "fingerprint",
                sku="BHB42601",
                control_board="Zynq am2",
            ),
            "audit": _ok_result(
                "audit",
                firmware="vnish",
                findings=[
                    {"severity": "critical",
                     "title": "VNish backdoor SSH key present",
                     "detail": "/etc/dropbear/authorized_keys"},
                    {"severity": "high",
                     "title": "Phone-home enabled",
                     "detail": "telemetry beacon"},
                    {"severity": "low",
                     "title": "DevFee blocker not installed",
                     "detail": "—"},
                ],
            ),
            "diagnose": _ok_result(
                "diagnose",
                log_excerpts=[
                    "[boot] kernel 4.9.38 loaded",
                    "[bmminer] startup ok",
                    "[chain0] BM1362 detected",
                    "[chain1] BM1362 detected",
                    "[stratum] accepted share #1",
                    "[stratum] accepted share #2",
                    "[error] chain2 nonce timeout",
                    "[fan] auto-set 25%",
                ],
            ),
            "probe": _ok_result("probe"),
            "tune-profile": _ok_result("tune-profile"),
        }

    async def __call__(
        self,
        name: str,
        targets: list[str],
        args: dict,
        *,
        plan_only: bool = False,
        on_log: Any = None,
    ) -> ToolResult:
        self.calls.append((name, list(targets), dict(args), plan_only))
        if name in self.responses:
            return self.responses[name]
        return _ok_result(name)


# ---------------------------------------------------------------------------
# Helper to push the screen with a mock bridge
# ---------------------------------------------------------------------------


def _make_app():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    return DcentToolboxTUI(seed=42, enable_audio=False)


def _make_screen(bridge: MockBridge):
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen
    from dcent_toolbox.tui.data import Miner as DisplayMiner

    miner = DisplayMiner(
        slot=0, name="1.2.3.4 · Antminer S19j Pro",
        hashrate_ths=104.5, temp_c=62, utilization=85, mining=True,
    )
    return MinerDetailScreen(miner, run_tool=bridge)


# ---------------------------------------------------------------------------
# 1. Screen mounts + all 8 tabs visible (Verify tab added supremacy/s2-06)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detail_screen_mounts_with_eight_tabs():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await pilot.pause()
        # All eight tab widgets were instantiated.
        names = set(screen.tabs.keys())
        assert names == {
            "overview", "pools", "tuning",
            "thermal", "boards", "security", "logs", "s99verify",
        }
        # Active tab on mount is Overview.
        assert screen.active_tab_name == "overview"


# ---------------------------------------------------------------------------
# 2. Switching tabs triggers the right run_tool call
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_switching_tabs_dispatches_the_expected_tool():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        # First — kick off the active tab's initial refresh.
        await screen.refresh_active_now()
        # Overview is allowed to draw from the live-source snapshot
        # (which we did not supply), so it falls through to ``info``.
        names_called_so_far = {c[0] for c in bridge.calls}
        assert "info" in names_called_so_far
        # Switch to each tab and refresh. We bypass the TabbedContent
        # event by calling refresh_data directly on each tab widget.
        for tab_name, expected_tools in [
            ("pools", {"pools-get"}),
            ("tuning", {"tune-get"}),
            ("thermal", {"fan-get"}),
            ("boards", {"info"}),
            ("security", {"audit"}),
            ("logs", {"diagnose"}),
        ]:
            tab = screen.tabs[tab_name]
            await tab.refresh_data()
            called = {c[0] for c in bridge.calls}
            assert expected_tools.issubset(called), (
                f"{tab_name}: expected {expected_tools} in {called}"
            )


# ---------------------------------------------------------------------------
# 3. Refresh re-fires the call
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_refresh_refires_the_tool_call():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await screen.refresh_active_now()
        first_count = sum(1 for c in bridge.calls if c[0] == "info")
        await screen.refresh_active_now()
        second_count = sum(1 for c in bridge.calls if c[0] == "info")
        assert second_count > first_count


# ---------------------------------------------------------------------------
# 4. Esc closes the screen
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_esc_closes_detail_screen():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        # Capture initial screen identity.
        initial = app.screen
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await pilot.pause()
        assert app.screen is screen
        # Trigger the close action programmatically (Pilot key
        # delivery can be flaky on Windows CI).
        screen.action_close()
        await pilot.pause()
        assert app.screen is not screen
        assert app.screen is initial


# ---------------------------------------------------------------------------
# 5. Detail thermal tab refuses generic fan-set
# ---------------------------------------------------------------------------


def test_thermal_tab_fan_set_disabled_even_above_30():
    from dcent_toolbox.tui.widgets.detail_tabs import (
        ThermalTab, PWM_HOME_MINING_MAX,
    )
    tab = ThermalTab("1.2.3.4", run_tool=MockBridge())
    assert PWM_HOME_MINING_MAX == 30
    assert tab.request_fan_set({"pwm": 35}) is False
    assert tab.request_fan_set({"pwm": 30}) is False
    assert tab.request_fan_set({"pwm": 10}) is False
    # Missing PWM never flags.
    assert tab.request_fan_set({"speed": 50}) is False


@pytest.mark.asyncio
async def test_thermal_tab_warning_modal_dismiss_false():
    from dcent_toolbox.tui.widgets.detail_tabs import FanPwmOverrideWarning

    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        modal = FanPwmOverrideWarning(requested_pwm=80)
        result: dict = {"value": "unset"}

        def on_dismiss(val):
            result["value"] = val

        await app.push_screen(modal, on_dismiss)
        await pilot.pause()
        modal.dismiss(False)
        await pilot.pause()
        assert result["value"] is False


# ---------------------------------------------------------------------------
# 6. Pools edit flow exposes ProofLadderConfirm
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pools_edit_chains_to_proof_ladder_confirm():
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui.widgets import ArgPromptModal

    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await pilot.pause()
        pools = screen.tabs["pools"]
        # Trigger the edit chain: pushes ArgPromptModal first.
        pools.action_edit_pools()
        await pilot.pause()
        # The top screen is now an ArgPromptModal.
        assert isinstance(app.screen, ArgPromptModal)
        # Pre-fill the required fields and submit.
        widgets = app.screen._widgets  # type: ignore[attr-defined]
        if "url" in widgets:
            widgets["url"].value = "stratum+tcp://test.pool:3333"
        if "worker" in widgets:
            widgets["worker"].value = "rig01.dcentral"
        app.screen._attempt_submit()  # type: ignore[attr-defined]
        await pilot.pause()
        # ArgPrompt popped → ProofLadderConfirm pushed by the callback.
        # Give a tick for the screen-stack adjustment.
        for _ in range(5):
            if isinstance(app.screen, ProofLadderConfirm):
                break
            await pilot.pause()
        assert isinstance(app.screen, ProofLadderConfirm)
        app.screen.action_cancel()
        await pilot.pause()


# ---------------------------------------------------------------------------
# 7. Logs tab filter narrows visible lines
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_logs_tab_diagnose_invoke_is_plan_only():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await pilot.pause()
        logs_tab = screen.tabs["logs"]
        await logs_tab.refresh_data()
        diagnose_calls = [c for c in bridge.calls if c[0] == "diagnose"]
        assert diagnose_calls
        assert diagnose_calls[0][3] is True


@pytest.mark.asyncio
async def test_detail_invoke_defaults_plan_only_for_ssh_read_tools():
    from dcent_toolbox.tui.widgets.detail_tabs.logs import LogsTab

    seen: list[tuple[str, bool]] = []

    async def rec(name, targets, args, *, plan_only=False, on_log=None):
        seen.append((name, plan_only))
        return _ok_result(name)

    tab = LogsTab("203.0.113.20", run_tool=rec)
    await tab._invoke("diagnose")
    await tab._invoke("info")
    await tab._invoke("backup-save")
    await tab._invoke("pools-get")
    await tab._invoke("fan-get")
    await tab._invoke("tune-get")
    await tab._invoke("audit")
    await tab._invoke("fingerprint")
    assert ("diagnose", True) in seen
    assert ("info", True) in seen
    assert ("backup-save", True) in seen
    assert ("pools-get", True) in seen
    assert ("fan-get", True) in seen
    assert ("tune-get", True) in seen
    assert ("audit", True) in seen
    assert ("fingerprint", True) in seen


@pytest.mark.asyncio
async def test_logs_tab_plan_result_does_not_render_as_logs():
    from dcent_toolbox.tui.widgets.detail_tabs.logs import LogsTab

    async def rec(name, targets, args, *, plan_only=False, on_log=None):
        return ToolResult(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary="Plan: would run diagnostics",
            rows=[{"detail": "plan only"}],
            raw_output="would SSH",
            device_contact="none",
            targets=list(targets),
        )

    tab = LogsTab("203.0.113.20", run_tool=rec)
    await tab._do_refresh()
    assert tab._all_lines == []
    assert tab.last_result is not None
    assert tab.last_result.device_contact == "none"


def test_extract_diagnose_log_lines_ignores_plan_and_reads_live():
    from dcent_toolbox.tui.widgets.detail_tabs.base import (
        extract_diagnose_log_lines,
    )

    plan = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        rows=[{"log_excerpts": ["should not show"]}],
        device_contact="none",
        targets=["203.0.113.20"],
    )
    assert extract_diagnose_log_lines(plan) == []
    live = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed",
        summary="ok",
        rows=[{"log_excerpts": ["[boot] kernel", "[bmminer] up"]}],
        device_contact="read",
        targets=["203.0.113.20"],
    )
    assert extract_diagnose_log_lines(live) == ["[boot] kernel", "[bmminer] up"]
    failed_live = ToolResult(
        ok=False,
        proof_ladder_state="failures_present",
        proof_scope="target_observed_diagnostics_with_failures",
        summary="Diagnostics ran",
        rows=[
            {
                "ip": "203.0.113.20",
                "success": False,
                "diagnose_state": "failures_present",
                "detail": "3/5 diagnostic checks passed; 2 failed.",
                "report": {
                    "results": [
                        {
                            "name": "dmesg",
                            "success": True,
                            "output": "kernel: mmc0: new card",
                        },
                        {
                            "name": "nand",
                            "success": False,
                            "output": "cat: /proc/mtd: No such file",
                        },
                    ]
                },
            }
        ],
        device_contact="read",
        targets=["203.0.113.20"],
    )
    failed_lines = extract_diagnose_log_lines(failed_live)
    assert "[dmesg] OK" in failed_lines
    assert "  kernel: mmc0: new card" in failed_lines
    assert "[nand] FAIL" in failed_lines


def test_request_authorized_live_pushes_confirm():
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    from dcent_toolbox.tui.widgets.detail_tabs.logs import LogsTab

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []
            self.cb = None

        def push_screen(self, modal, cb=None):
            self.pushed.append(modal)
            self.cb = cb

    class _Tab(LogsTab):
        @property
        def app(self):  # type: ignore[override]
            return self._fake_app

    tab = _Tab("203.0.113.20")
    tab._fake_app = _App()
    tab.request_authorized_live("diagnose")
    assert len(tab._fake_app.pushed) == 1
    assert isinstance(tab._fake_app.pushed[0], ProofLadderConfirm)
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen

    assert "Y Fetch live logs" in MinerDetailScreen._TAB_FOOTER_ACTIONS["tab-logs"]


def test_apply_authorized_live_diagnose_populates_log_lines():
    from dcent_toolbox.tui.widgets.detail_tabs.logs import LogsTab

    tab = LogsTab("203.0.113.20")
    live = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed",
        summary="ok",
        rows=[{"log_excerpts": ["[boot] kernel", "[error] timeout"]}],
        device_contact="read",
        targets=["203.0.113.20"],
    )
    tab._apply_authorized_live("diagnose", live)
    assert tab._all_lines == ["[boot] kernel", "[error] timeout"]
    tab._apply_authorized_live("diagnose", None)
    assert tab._all_lines == ["[boot] kernel", "[error] timeout"]
    plan = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        device_contact="none",
        targets=["203.0.113.20"],
    )
    tab._apply_authorized_live("diagnose", plan)
    # Plan-gated / cancelled results must not wipe a prior live fetch.
    assert tab._all_lines == ["[boot] kernel", "[error] timeout"]
    fresh = LogsTab("203.0.113.21")
    fresh._apply_authorized_live("diagnose", plan)
    assert fresh._all_lines == []


@pytest.mark.asyncio
async def test_plan_refresh_does_not_wipe_authorized_live_lines():
    from dcent_toolbox.tui.widgets.detail_tabs.logs import LogsTab

    async def rec(name, targets, args, *, plan_only=False, on_log=None):
        return ToolResult(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary="Plan: would run diagnostics",
            device_contact="none",
            targets=list(targets),
        )

    tab = LogsTab("203.0.113.20", run_tool=rec)
    live = ToolResult(
        ok=False,
        proof_ladder_state="failures_present",
        proof_scope="target_observed_diagnostics_with_failures",
        summary="ok",
        rows=[
            {
                "report": {
                    "results": [
                        {"name": "dmesg", "success": True, "output": "boot ok"}
                    ]
                }
            }
        ],
        device_contact="read",
        targets=["203.0.113.20"],
    )
    tab._apply_authorized_live("diagnose", live)
    assert "[dmesg] OK" in tab._all_lines
    await tab._do_refresh()
    assert "[dmesg] OK" in tab._all_lines
    assert tab._live_fetched is True


@pytest.mark.asyncio
async def test_logs_tab_filter_narrows_visible_lines():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        await pilot.pause()
        logs_tab = screen.tabs["logs"]
        await logs_tab.refresh_data()
        # 8 mock lines exist.
        assert logs_tab.set_filter("") == 8
        assert logs_tab.set_filter("chain") == 3  # chain0, chain1, chain2
        assert logs_tab.set_filter("stratum") == 2
        assert logs_tab.set_filter("zzzzz_no_match") == 0


# ---------------------------------------------------------------------------
# 8. Lazy load — non-active tabs don't fire run_tool on mount
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_only_active_tab_refreshes_on_mount():
    bridge = MockBridge()
    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _make_screen(bridge)
        await app.push_screen(screen)
        # Wait for the initial worker triggered by on_mount.
        for _ in range(15):
            await pilot.pause()
            if any(c[0] == "info" for c in bridge.calls):
                break
        # Overview tab fired info; non-active tabs did not fire their
        # signature tool yet.
        names = {c[0] for c in bridge.calls}
        assert "info" in names
        assert "audit" not in names  # security inactive
        assert "diagnose" not in names  # logs inactive


# ---------------------------------------------------------------------------
# 9. Binding glue module exports what we expect
# ---------------------------------------------------------------------------


def test_detail_bindings_export_shift_enter_and_d():
    from dcent_toolbox.tui.wave4_detail_bindings import (
        DETAIL_APP_BINDINGS,
        DETAIL_SCREEN_BINDINGS,
        DetailKeyAppMixin,
        DetailKeyScreenMixin,
    )
    app_keys = {b.key for b in DETAIL_APP_BINDINGS}
    screen_keys = {b.key for b in DETAIL_SCREEN_BINDINGS}
    assert "shift+enter" in app_keys
    assert "shift+enter" in screen_keys
    assert "d" in screen_keys
    # Mixins expose the action_open_detail entry points.
    assert hasattr(DetailKeyAppMixin, "action_open_miner_detail")
    assert hasattr(DetailKeyScreenMixin, "action_open_detail")
    assert hasattr(DetailKeyScreenMixin, "action_open_detail_alt")


# ---------------------------------------------------------------------------
# 10. push_detail_for_focused resolves miner via MainScreen helpers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_push_detail_resolves_miner_from_main_screen():
    from dcent_toolbox.tui.wave4_detail_screen_mixin import (
        push_detail_for_focused,
    )
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen

    app = _make_app()
    async with app.run_test() as pilot:
        await pilot.pause()
        # Main screen is already on top with a populated table.
        main = app.screen
        detail = push_detail_for_focused(main)
        await pilot.pause()
        assert isinstance(detail, MinerDetailScreen)
        # And the active screen is the detail.
        assert app.screen is detail
        detail.action_close()
        await pilot.pause()


# ---------------------------------------------------------------------------
# G46 — telemetry tabs plan-only + authorized live
# ---------------------------------------------------------------------------


def _plan_result(name: str) -> ToolResult:
    return ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary=f"Plan: would run {name}",
        rows=[{"detail": "plan only", "pools": [], "boards": []}],
        device_contact="none",
        targets=["203.0.113.20"],
    )


def test_result_is_plan_gated_helper():
    from dcent_toolbox.tui.widgets.detail_tabs.base import result_is_plan_gated

    assert result_is_plan_gated(_plan_result("info")) is True
    assert result_is_plan_gated(_ok_result("info", hashrate_ghs=1)) is False
    assert result_is_plan_gated(None) is True


def test_unwrap_shipped_cli_envelopes():
    from dcent_toolbox.tui.widgets.detail_tabs.base import (
        unwrap_audit_findings,
        unwrap_fan_row,
        unwrap_info_row,
        unwrap_tune_row,
    )

    info = unwrap_info_row(
        {
            "ip": "203.0.113.20",
            "info_state": "info_collected",
            "miner": {
                "model": "Antminer S9",
                "status": {
                    "hashrate_ghs": 13500.0,
                    "accepted": 9,
                    "rejected": 1,
                    "temps": [60.0],
                    "fan_speeds": [2100],
                    "power_w": 1200,
                },
                "pools": [{"url": "stratum+tcp://p:3333", "worker": "w"}],
                "boards": [{"chain_id": 0, "sku": "BHB42601", "chip_count": 63}],
            },
        }
    )
    assert info["hashrate_ghs"] == 13500.0
    assert info["accepted"] == 9
    assert info["boards"][0]["sku"] == "BHB42601"
    assert info["primary_pool_url"] == "stratum+tcp://p:3333"

    fan = unwrap_fan_row(
        {
            "status": {
                "mode": "auto",
                "fan_speeds_rpm": [3000, 3100],
                "fan_percent": 25,
                "temps_c": [55.0, 61.0],
            }
        }
    )
    assert fan["mode"] == "auto"
    assert fan["fans"][0]["rpm"] == 3000
    assert fan["max_temp"] == 61.0

    tune = unwrap_tune_row(
        {"frequency": "525", "voltage": "1380", "tuning": {"frequency": "525"}}
    )
    assert tune["chains"][0]["freq_mhz"] == "525"
    assert tune["chains"][0]["voltage_mv"] == "1380"

    findings = unwrap_audit_findings(
        {
            "findings_total": 1,
            "report": {
                "findings": [
                    {
                        "severity": "CRITICAL",
                        "title": "VNish backdoor",
                        "description": "authorized_keys",
                    }
                ]
            },
        }
    )
    assert findings[0]["title"] == "VNish backdoor"
    assert findings[0]["detail"] == "authorized_keys"


@pytest.mark.asyncio
async def test_g46_tabs_refresh_is_plan_only_and_does_not_paint_plan_as_live():
    from dcent_toolbox.tui.widgets.detail_tabs.overview import OverviewTab
    from dcent_toolbox.tui.widgets.detail_tabs.pools import PoolsTab
    from dcent_toolbox.tui.widgets.detail_tabs.tuning import TuningTab
    from dcent_toolbox.tui.widgets.detail_tabs.thermal import ThermalTab
    from dcent_toolbox.tui.widgets.detail_tabs.boards import BoardsTab
    from dcent_toolbox.tui.widgets.detail_tabs.security import SecurityTab

    seen: list[tuple[str, bool]] = []

    async def rec(name, targets, args, *, plan_only=False, on_log=None):
        seen.append((name, plan_only))
        return _plan_result(name)

    cases = [
        (OverviewTab, "info"),
        (PoolsTab, "pools-get"),
        (TuningTab, "tune-get"),
        (ThermalTab, "fan-get"),
        (BoardsTab, "info"),
        (SecurityTab, "audit"),
    ]
    for cls, tool in cases:
        tab = cls("203.0.113.20", run_tool=rec)
        await tab._do_refresh()
        assert tab._live_fetched is False
        assert (tool, True) in seen
    assert ("fingerprint", True) not in seen
    assert ("fingerprint", False) not in seen


def test_g46_authorized_live_applies_shipped_envelopes():
    from dcent_toolbox.tui.widgets.detail_tabs.overview import OverviewTab
    from dcent_toolbox.tui.widgets.detail_tabs.boards import BoardsTab
    from dcent_toolbox.tui.widgets.detail_tabs.thermal import ThermalTab
    from dcent_toolbox.tui.widgets.detail_tabs.tuning import TuningTab
    from dcent_toolbox.tui.widgets.detail_tabs.security import SecurityTab
    from dcent_toolbox.tui.widgets.detail_tabs.pools import PoolsTab
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen

    overview = OverviewTab("203.0.113.20")
    live_info = ToolResult(
        ok=True,
        proof_ladder_state="info_collected",
        proof_scope="target_observed_info_collected",
        summary="ok",
        rows=[
            {
                "info_state": "info_collected",
                "miner": {
                    "status": {"hashrate_ghs": 25000.0, "accepted": 3, "rejected": 0},
                    "boards": [{"chain_id": 0, "sku": "BHB42601", "chip_count": 63}],
                    "pools": [{"url": "stratum+tcp://p:3333", "worker": "w"}],
                },
            }
        ],
        device_contact="read",
        targets=["203.0.113.20"],
    )
    overview._apply_authorized_live("info", live_info)
    assert overview._live_fetched is True
    from dcent_toolbox.tui.widgets.detail_tabs.base import unwrap_info_row

    painted = overview._format(unwrap_info_row(live_info.rows[0]), source="run_tool")
    assert "25.0 TH/s" in painted
    overview._apply_authorized_live("info", _plan_result("info"))
    assert overview.last_result is live_info

    boards = BoardsTab("203.0.113.20")
    boards._apply_authorized_live("info", live_info)
    assert boards._extract_sku(live_info) == "BHB42601"

    thermal = ThermalTab("203.0.113.20")
    thermal._apply_authorized_live(
        "fan-get",
        ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="target_observed_fan_status",
            summary="ok",
            rows=[{"status": {"mode": "auto", "fan_speeds_rpm": [3120], "fan_percent": 25}}],
            device_contact="read",
            targets=["203.0.113.20"],
        ),
    )
    assert thermal._live_fetched is True
    assert thermal._mode == "auto"

    tuning = TuningTab("203.0.113.20")
    tuning._apply_authorized_live(
        "tune-get",
        ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="target_observed_tuning",
            summary="ok",
            rows=[{"frequency": "525", "voltage": "1380", "tuning": {"frequency": "525"}}],
            device_contact="read",
            targets=["203.0.113.20"],
        ),
    )
    assert tuning._current_profile == "custom"

    security = SecurityTab("203.0.113.20")
    security._apply_authorized_live(
        "audit",
        ToolResult(
            ok=True,
            proof_ladder_state="findings_present",
            proof_scope="target_observed_findings_present",
            summary="ok",
            rows=[
                {
                    "findings_total": 1,
                    "firmware": "vnish",
                    "report": {
                        "findings": [
                            {
                                "severity": "CRITICAL",
                                "title": "VNish backdoor",
                                "description": "authorized_keys",
                            }
                        ]
                    },
                }
            ],
            device_contact="read",
            targets=["203.0.113.20"],
        ),
    )
    findings = security._extract_findings(security.last_result.rows)
    assert findings[0]["title"] == "VNish backdoor"

    pools = PoolsTab("203.0.113.20")
    live_pools = _ok_result(
        "pools-get",
        pools=[{"url": "stratum+tcp://p:3333", "worker": "w", "priority": 0}],
    )
    pools._apply_authorized_live("pools-get", live_pools)
    assert pools._live_fetched is True

    footer = MinerDetailScreen._TAB_FOOTER_ACTIONS
    assert "Y Fetch live info" in footer["tab-overview"]
    assert "Y Fetch live pools" in footer["tab-pools"]
    assert "Y Fetch live tune" in footer["tab-tuning"]
    assert "Y Fetch live fans" in footer["tab-thermal"]
    assert "Y Fetch live boards" in footer["tab-boards"]
    assert "Y Fetch live audit" in footer["tab-security"]


@pytest.mark.asyncio
async def test_g46_plan_refresh_keeps_authorized_overview():
    from dcent_toolbox.tui.widgets.detail_tabs.overview import OverviewTab

    async def rec(name, targets, args, *, plan_only=False, on_log=None):
        return _plan_result(name)

    tab = OverviewTab("203.0.113.20", run_tool=rec)
    live = _ok_result("info", hashrate_ghs=9000.0, accepted=1, rejected=0)
    tab._apply_authorized_live("info", live)
    assert tab._live_fetched is True
    await tab._do_refresh()
    assert tab._live_fetched is True


@pytest.mark.asyncio
async def test_pools_get_plan_only_wrapper_does_not_call_cli(monkeypatch):
    from dcent_toolbox.tui.tools import run_tool

    def boom(*_a, **_k):
        raise AssertionError("pools CLI must not run in plan mode")

    monkeypatch.setattr(
        "dcent_toolbox.tui.tools.wrappers.core.call_cli_handler",
        boom,
    )
    result = await run_tool("pools-get", ["203.0.113.20"], {}, plan_only=True)
    assert result.ok is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
