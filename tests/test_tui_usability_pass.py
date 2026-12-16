"""Headless tests for the 2026-06-02 TUI usability pass (TUI-1..8).

Run under Textual's ``App.run_test()`` harness (no real terminal, no
live miners). Covers:

* TUI-1 — empty-target actions open the pick-a-target picker, never a
  silent no-op (install + NAND), and the picker routes to scan/add/listen.
* TUI-2 — the fleet map / matrix are reachable from inside the TUI (G /
  F5 keys + the F2 Fleet Ops "VIEW" navigation entries).
* TUI-3 — exactly one footer is visible (the raw Textual Footer hidden).
* TUI-4 — F3 / F5 are real actions, not dead no-ops, and are advertised.
* TUI-5 — the task launcher routes goals; the command palette renders
  category section headers; the device menu has a COMMON TASKS shortlist.
* TUI-6 — the scan default auto-detects the local /24.
* TUI-7 — quick-find moves the DEVICES cursor to the first match.
"""

from __future__ import annotations

import pytest


# ---------------------------------------------------------------------------
# Small data-source stubs (the established MockDataSource path)
# ---------------------------------------------------------------------------


class _FakeMiner:
    def __init__(self, name, os_label="DCENT_OS", firmware="dcentos"):
        self.name = name
        self.model = name
        self.os_label = os_label
        self.firmware = firmware
        self.slot = 0
        self.hashrate_ths = 100.0
        self.temp_c = 60
        self.utilization = 90
        self.mining = True

    def utilization_bar(self, width):  # used by the DEVICES row renderer
        return "#" * width


class _DeviceFleetDataSource:
    """Two-miner source with no rescan/add_target seam (mock-like)."""

    def __init__(self, names=("203.0.113.10 · S19j Pro", "203.0.113.11 · S21")):
        self._devices = [_FakeMiner(n) for n in names]

    def devices(self):
        return list(self._devices)

    def log_lines(self):
        return []

    def tick_stats(self):
        return None

    def tick_log(self):
        return None

    def next_log_delay_ms(self):
        return 60_000


class _EmptyFleetDataSource:
    def devices(self):
        return []

    def log_lines(self):
        return []

    def tick_stats(self):
        return None

    def tick_log(self):
        return None

    def next_log_delay_ms(self):
        return 60_000


def _make_app(data_source):
    from dcent_toolbox.tui.app import DcentToolboxTUI

    return DcentToolboxTUI(
        data_source=data_source,
        enable_audio=False,
        enable_fx=False,
        show_splash=False,
    )


# ---------------------------------------------------------------------------
# TUI-6 — local /24 autodetect (pure, no Textual)
# ---------------------------------------------------------------------------


def test_local_default_cidr_returns_a_24():
    from dcent_toolbox.utils.network import local_default_cidr

    cidr = local_default_cidr()
    assert cidr.endswith("/24")
    # Either the detected subnet or the documented fallback.
    assert cidr.count(".") == 3


def test_local_default_cidr_falls_back_when_no_interface(monkeypatch):
    import dcent_toolbox.utils.network as net

    monkeypatch.setattr(net, "local_ipv4", lambda: None)
    assert net.local_default_cidr(fallback="192.168.1.0/24") == "192.168.1.0/24"


def test_cidr_for_ip_zeroes_the_host_octet():
    from dcent_toolbox.utils.network import cidr_for_ip

    assert cidr_for_ip("10.61.168.42") == "10.61.168.0/24"


def test_tui_scan_default_is_autodetected_not_hardcoded():
    # The CLI default must NOT be the static 192.168.1.0/24 unless that's
    # genuinely the local subnet — it resolves from the live interface.
    from dcent_toolbox.cli.commands import tui as tui_cmd
    from dcent_toolbox.utils.network import local_default_cidr

    assert tui_cmd._default_scan_cidr() == local_default_cidr(
        fallback=tui_cmd.DEFAULT_CIDR
    )


# ---------------------------------------------------------------------------
# TUI-1 — no silent no-ops: empty-target actions open the picker
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_install_with_no_target_opens_target_picker():
    from dcent_toolbox.tui.widgets.target_picker import TargetPickerModal

    app = _make_app(_EmptyFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        assert screen._resolved_targets() == []
        screen.action_install_wizard()
        await pilot.pause()
        # A pick-a-target modal — NOT a dead keypress.
        assert isinstance(app.screen, TargetPickerModal)


@pytest.mark.asyncio
async def test_nand_with_no_target_opens_target_picker():
    from dcent_toolbox.tui.widgets.target_picker import TargetPickerModal

    app = _make_app(_EmptyFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        app.screen.action_nand_backup_wizard()
        await pilot.pause()
        assert isinstance(app.screen, TargetPickerModal)


@pytest.mark.asyncio
async def test_require_target_is_true_when_a_row_exists():
    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        # A cursor row resolves a target → no picker needed.
        assert screen._require_target("Install DCENT_OS") is True


def test_target_picker_choices_contract():
    from dcent_toolbox.tui.widgets.target_picker import PICKER_CHOICES

    ids = [c[0] for c in PICKER_CHOICES]
    assert ids == ["scan", "add", "listen"]


@pytest.mark.asyncio
async def test_target_picker_add_choice_routes_to_add_miner(monkeypatch):
    app = _make_app(_EmptyFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        called = {"add": False, "listen": False}
        monkeypatch.setattr(
            screen, "action_add_miner",
            lambda: called.__setitem__("add", True),
        )
        monkeypatch.setattr(
            screen, "action_listen_ip_report",
            lambda: called.__setitem__("listen", True),
        )
        screen._on_target_picker_choice("add")
        assert called["add"] is True
        screen._on_target_picker_choice("listen")
        assert called["listen"] is True
        # Esc / None is a clean no-op.
        screen._on_target_picker_choice(None)


# ---------------------------------------------------------------------------
# TUI-2 — fleet map / matrix reachable from inside the TUI
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_g_key_opens_fleet_map():
    # The fleet dashboards consume the full data.Miner shape, so use the
    # real MockDataSource (the fully-shaped demo source) here.
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.screens.fleet_map import FleetMapScreen

    app = DcentToolboxTUI(seed=7, enable_audio=False, enable_fx=False,
                          show_splash=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.screen.action_fleet_map()
        await pilot.pause()
        assert isinstance(app.screen, FleetMapScreen)


@pytest.mark.asyncio
async def test_f5_key_opens_fleet_matrix():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.screens.fleet_matrix import FleetMatrixScreen

    app = DcentToolboxTUI(seed=7, enable_audio=False, enable_fx=False,
                          show_splash=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.screen.action_fleet_matrix()
        await pilot.pause()
        assert isinstance(app.screen, FleetMatrixScreen)


def test_fleet_ops_menu_has_nav_entries_for_map_and_matrix():
    from dcent_toolbox.tui.widgets.fleet_ops import (
        FLEET_NAV_MAP,
        FLEET_NAV_MATRIX,
        FleetOpsMenu,
    )

    menu = FleetOpsMenu(all_targets=["203.0.113.10"])
    # Build the option list and confirm the nav ids are present.
    ol = menu._build_option_list()
    ids = {opt.id for opt in ol._options}
    assert f"nav::{FLEET_NAV_MAP}" in ids
    assert f"nav::{FLEET_NAV_MATRIX}" in ids


def test_fleet_op_pick_routes_nav_sentinel_to_screen_action():
    from dcent_toolbox.tui.wave4_fleet_screen_mixin import _on_fleet_op_pick
    from dcent_toolbox.tui.widgets.fleet_ops import (
        FLEET_NAV_MAP,
        FLEET_NAV_MATRIX,
    )

    class _Stub:
        def __init__(self):
            self.opened = []

        def action_fleet_map(self):
            self.opened.append("map")

        def action_fleet_matrix(self):
            self.opened.append("matrix")

    s = _Stub()
    _on_fleet_op_pick(s, FLEET_NAV_MAP)
    _on_fleet_op_pick(s, FLEET_NAV_MATRIX)
    assert s.opened == ["map", "matrix"]
    # None (Esc) is a clean no-op.
    _on_fleet_op_pick(s, None)
    assert s.opened == ["map", "matrix"]


# ---------------------------------------------------------------------------
# TUI-3 — exactly one footer is visible
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_single_footer_raw_footer_hidden():
    from textual.widgets import Footer

    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        # The keygen F-key bar is visible …
        bar = app.screen.query_one("#fkey-bar")
        assert str(bar.styles.display) != "none"
        # … and the raw Textual Footer is collapsed (TUI-3 single footer).
        footer = app.screen.query_one(Footer)
        assert str(footer.styles.display) == "none"


@pytest.mark.asyncio
async def test_fkey_bar_only_advertises_live_keys():
    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        text = str(app.screen.query_one("#fkey-bar").render())
        # New discovery affordances advertised …
        assert "F3 Menu" in text
        assert "/ Find" in text
        assert "G Map" in text
        # … and the dead Wallet/Mine labels are gone.
        assert "Wallet" not in text
        assert "Mine" not in text


# ---------------------------------------------------------------------------
# TUI-4 — F3 / F5 are real actions (and bound)
# ---------------------------------------------------------------------------


def test_f3_f5_g_bound_to_real_actions_on_main_screen():
    from dcent_toolbox.tui.screens.main import MainScreen

    pairs = {}
    for b in MainScreen.BINDINGS:
        key = getattr(b, "key", None)
        action = getattr(b, "action", None)
        if key:
            pairs[key] = action
    assert pairs.get("f3") == "task_launcher"
    assert pairs.get("f5") == "fleet_matrix"
    assert pairs.get("g") == "fleet_map"
    assert pairs.get("slash") == "quick_find"


def test_main_screen_has_real_action_bodies():
    import inspect
    from dcent_toolbox.tui.screens.main import MainScreen

    for name in (
        "action_task_launcher",
        "action_fleet_map",
        "action_fleet_matrix",
        "action_quick_find",
    ):
        assert name in MainScreen.__dict__
        assert inspect.isfunction(MainScreen.__dict__[name])


# ---------------------------------------------------------------------------
# TUI-5 — launcher routes; palette category headers; device-menu COMMON
# ---------------------------------------------------------------------------


def test_launcher_goals_contract():
    from dcent_toolbox.tui.widgets.launcher import LAUNCHER_GOALS

    ids = [g[0] for g in LAUNCHER_GOALS]
    assert ids == ["install", "diagnose", "tune", "secure", "fleet", "recover"]


@pytest.mark.asyncio
async def test_f3_opens_task_launcher():
    from dcent_toolbox.tui.widgets.launcher import TaskLauncherModal

    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        app.screen.action_task_launcher()
        await pilot.pause()
        assert isinstance(app.screen, TaskLauncherModal)


@pytest.mark.asyncio
async def test_launcher_goal_routes_to_flows(monkeypatch):
    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        seen = []
        monkeypatch.setattr(
            screen, "action_install_wizard", lambda: seen.append("install")
        )
        monkeypatch.setattr(
            screen, "action_fleet_ops", lambda: seen.append("fleet")
        )
        monkeypatch.setattr(
            screen, "open_recovery_persona", lambda: seen.append("recover")
        )
        monkeypatch.setattr(
            screen, "_open_goal_palette", lambda cat: seen.append(cat)
        )
        for goal in ("install", "diagnose", "tune", "secure", "fleet", "recover"):
            screen._on_launcher_goal(goal)
        assert seen == [
            "install", "diagnostics", "tuning", "security", "fleet", "recover",
        ]
        # None is a no-op.
        screen._on_launcher_goal(None)


@pytest.mark.asyncio
async def test_command_palette_shows_category_headers_unfiltered():
    from dcent_toolbox.tui.widgets.palette import CommandPalette

    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()

        def _after(_pick):
            return None

        app.push_screen(CommandPalette(), _after)
        await pilot.pause()
        ol = app.screen.query_one("#palette-list")
        header_ids = [
            opt.id for opt in ol._options
            if opt.id and opt.id.startswith(CommandPalette._HEADER_ID_PREFIX)
        ]
        # Multiple category headers, each unique (no DuplicateID).
        assert len(header_ids) >= 3
        assert len(header_ids) == len(set(header_ids))


@pytest.mark.asyncio
async def test_command_palette_initial_query_prefilters():
    from dcent_toolbox.tui.widgets.palette import CommandPalette

    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        app.push_screen(CommandPalette(initial_query="security"), lambda _p: None)
        await pilot.pause()
        palette = app.screen
        # Every filtered spec is in (or adjacent to) the security category
        # — the category-exact match tier groups them first.
        assert palette.filtered_specs
        assert any(
            s.category == "security" for s in palette.filtered_specs
        )


def test_device_menu_has_common_tasks_shortlist():
    from dcent_toolbox.tui.widgets.device_menu import DeviceActionMenu

    menu = DeviceActionMenu(targets=["203.0.113.10"])
    ol = menu._build_option_list()
    ids = {opt.id for opt in ol._options}
    # The COMMON TASKS header + at least one common:: row.
    assert "__header__common" in ids
    assert any(i.startswith("common::") for i in ids)


def test_device_menu_common_row_resolves_to_same_spec():
    from dcent_toolbox.tui.widgets.device_menu import DeviceActionMenu

    menu = DeviceActionMenu(targets=["203.0.113.10"])
    menu._build_option_list()
    common_ids = [
        i for i in menu._option_to_spec if i.startswith("common::")
    ]
    assert common_ids
    for cid in common_ids:
        spec = menu._option_to_spec[cid]
        # The same spec is also reachable from its risk-ramp row.
        assert f"tool::{spec.name}" in menu._option_to_spec


# ---------------------------------------------------------------------------
# TUI-7 — quick-find moves the DEVICES cursor to the first match
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_quick_find_jumps_cursor_to_match():
    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        # Jump to the second miner (203.0.113.11 / S21).
        idx = screen._jump_to_match("S21")
        assert idx == 1
        assert screen._devices_table.cursor_row == 1


@pytest.mark.asyncio
async def test_quick_find_no_match_returns_none():
    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.screen._jump_to_match("no-such-miner") is None


@pytest.mark.asyncio
async def test_quick_find_opens_prompt_when_devices_present():
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    app = _make_app(_DeviceFleetDataSource())
    async with app.run_test() as pilot:
        await pilot.pause()
        app.screen.action_quick_find()
        await pilot.pause()
        assert isinstance(app.screen, ArgPromptModal)
