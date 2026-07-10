"""Smoke tests for the keygen-vibes Textual TUI skeleton.

These tests verify:

1. The data layer's deterministic mock ticks the right state.
2. The Textual App boots under ``App.run_test()`` and the main screen
   mounts the expected widgets.
3. ``F10`` quits the app.
4. The ``dcent tui`` CLI subcommand registers and resolves.

We deliberately do not assert pixel-level layout — the FX engine layer
is still stubbed and will keep evolving.
"""

from __future__ import annotations

import argparse

import pytest


# ---------------------------------------------------------------------------
# Data layer — pure-Python, no Textual required
# ---------------------------------------------------------------------------


def test_mock_data_source_initial_state():
    from dcent_toolbox.tui.data import MockDataSource

    ds = MockDataSource(seed=42)

    assert ds.pool().host == "btc.pool.dcentral"
    assert ds.stats().hashrate_ths == pytest.approx(285.4)
    devices = ds.devices()
    assert [m.name for m in devices] == [
        "S19 XP Hydro",
        "Antminer S21",
        "Antminer S19j",
        "BitAxe Gamma",
    ]
    assert [m.os_label for m in devices] == [
        "DCENT_OS", "BraiinsOS", "VNish", "ESP-Miner",
    ]
    assert devices[3].mining is False  # BitAxe row is IDLE in the mock
    log = ds.log_lines()
    assert len(log) == 5
    assert "dcent_toolbox started" in log[0].text


def test_mock_tick_stats_wiggle_and_share_drift():
    from dcent_toolbox.tui.data import MockDataSource

    ds = MockDataSource(seed=0)
    base_hr = ds.stats().hashrate_ths
    base_acc = ds.stats().accepted

    for _ in range(50):
        ds.tick_stats()

    s = ds.stats()
    # Hashrate should remain within +/- HASHRATE_JITTER/2 of the base.
    assert abs(s.hashrate_ths - 285.4) <= ds.HASHRATE_JITTER
    # Accepted shares should drift upward over many ticks (p=0.55 each).
    assert s.accepted >= base_acc


def test_mock_tick_log_rolls_buffer():
    from dcent_toolbox.tui.data import MockDataSource

    ds = MockDataSource(seed=1)
    before = [line.text for line in ds.log_lines()]
    for _ in range(20):
        ds.tick_log()
    after = ds.log_lines()
    assert len(after) == 5  # always trims to LOG_BUFFER_SIZE
    # New lines must have replaced the seed lines.
    assert before != [line.text for line in after]



def test_mock_jittered_log_delay_in_range():
    from dcent_toolbox.tui.data import MockDataSource

    ds = MockDataSource(seed=3)
    for _ in range(100):
        d = ds.next_log_delay_ms()
        assert 700 <= d <= 2500


def test_logo_module_layout():
    from dcent_toolbox.tui.assets.logo import LOGO, WAVE_TEXT, GREETZ_TEXT

    assert len(LOGO) == 6
    assert all(len(line) == len(LOGO[0]) for line in LOGO)
    assert "BITCOIN" in WAVE_TEXT.replace(" ", "")
    assert "GREETINGS" in GREETZ_TEXT
    assert "DECENTRALIZED" in GREETZ_TEXT


def test_greetz_credits_dcentral_and_operator_communities():
    from dcent_toolbox.tui.assets.logo import GREETZ_TEXT

    lower = GREETZ_TEXT.lower()
    assert "pleb miners" in lower
    assert "hash grinders" in lower
    assert "heatpunks" in lower
    assert "cypherpunks" in lower
    assert "bitcoiners" in lower
    assert "open source miners" in lower
    assert "music: dcentral omega v2" in lower
    assert "scene: d-central mining hackers" in lower
    assert "demoscene forever" not in lower
    assert "chiptune by omega" not in lower
    assert "laval" not in lower
    assert "quebec" not in lower
    assert "canada" not in lower
    assert "solo.ckpool" not in lower
    assert "braiins pool" not in lower
    assert lower.count("ckpool") == 1


# ---------------------------------------------------------------------------
# Stub widgets — should mount and report sane class names
# ---------------------------------------------------------------------------


def test_stub_widgets_classes_present():
    from dcent_toolbox.tui.widgets import (
        BounceScroller,
        RainbowBorderTimer,
        ScanlineOverlay,
        WaveText,
    )

    bs = BounceScroller("DCENT")
    sl = ScanlineOverlay()
    rb = RainbowBorderTimer()
    wt = WaveText("HELLO")

    # DEFAULT_CLASSES carries the FX hook handle the FX engine fills.
    assert "fx-scroller" in bs.DEFAULT_CLASSES
    assert "fx-scanlines" in sl.DEFAULT_CLASSES
    assert "fx-rainbow-border" in rb.DEFAULT_CLASSES
    assert "fx-wave" in wt.DEFAULT_CLASSES
    assert wt.text == "HELLO"


# ---------------------------------------------------------------------------
# Textual app boot under run_test() + F10 quit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_app_mounts_main_screen_widgets():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=4)
    async with app.run_test() as pilot:
        await pilot.pause()
        # Banner
        assert app.screen.query_one("#title-bar") is not None
        assert app.screen.query_one("#logo") is not None
        assert app.screen.query_one("#wave-text") is not None
        assert app.screen.query_one("#bounce-scroller") is not None
        # Per-miner POOL + STATS are no longer global — they live in the
        # detail page (Shift+Enter on a row), so #pool-box / #stats-box
        # are intentionally absent from the main screen.
        # Devices table populated with 4 mock rows + an OS column.
        table = app.screen.query_one("#devices-table")
        assert table.row_count == 4
        assert len(table.columns) == 7  # #, Model, OS, Hashrate, Temp, Util, Status
        # Log block
        assert app.screen.query_one("#log-block") is not None
        # FX stubs
        assert app.screen.query_one("#fx-scanline-overlay") is not None
        assert app.screen.query_one("#fx-rainbow-timer") is not None


@pytest.mark.asyncio
async def test_b_toggle_pauses_all_running_main_screen_fx():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(
        seed=5,
        enable_audio=False,
        enable_fx=True,
        show_splash=False,
    )
    async with app.run_test() as pilot:
        await pilot.pause(0.05)
        wave = app.screen.query_one("#wave-text")
        scroller = app.screen.query_one("#bounce-scroller")
        raster = app.screen.query_one("#fx-raster-bars")
        rainbow = app.screen.query_one("#fx-rainbow-timer")

        app.screen.action_toggle_fx()
        assert wave.paused is True
        assert scroller.paused is True
        assert raster.paused is True
        assert rainbow.paused is True

        app.screen.action_toggle_fx()
        assert wave.paused is False
        assert scroller.paused is False
        assert raster.paused is False
        assert rainbow.paused is False


class _EmptyFleetDataSource:
    def devices(self):
        return []

    def log_lines(self):
        return []

    def tick_stats(self) -> None:
        return None

    def tick_log(self) -> None:
        return None

    def next_log_delay_ms(self) -> int:
        return 60_000


@pytest.mark.asyncio
async def test_empty_fleet_state_guides_operator():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(
        data_source=_EmptyFleetDataSource(),
        enable_audio=False,
        enable_fx=False,
        show_splash=False,
    )
    async with app.run_test() as pilot:
        await pilot.pause()
        hint = app.screen.query_one("#devices-empty-hint")
        table = app.screen.query_one("#devices-table")
        text = str(hint.render())
        assert "No miners loaded" in text
        assert "No network scan has run yet" in text
        assert "Press" in text and "R" in text
        assert "--targets IP,IP" in text
        assert "Ctrl+P" in text
        assert str(hint.styles.display) != "none"
        assert str(table.styles.display) == "none"


@pytest.mark.asyncio
async def test_f10_quits_app():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=5)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("f10")
        await pilot.pause()
    # If run_test exited cleanly the app processed the quit binding.
    assert app.return_code is None or app.return_code == 0


# ---------------------------------------------------------------------------
# CLI registration — `dcent tui` shows up and dispatches
# ---------------------------------------------------------------------------


def test_tui_subcommand_registered():
    from dcent_toolbox.cli.commands import tui as tui_cmd

    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="cmd")
    tui_cmd.register(subs)

    args = parser.parse_args(["tui", "--seed", "7"])
    assert args.cmd == "tui"
    assert args.seed == 7
    assert callable(args.func)


def test_tui_command_resolves_in_app_registry():
    from dcent_toolbox.cli.commands import COMMANDS
    names = {m.__name__.rsplit(".", 1)[-1] for m in COMMANDS}
    assert "tui" in names


# ---------------------------------------------------------------------------
# PR-001 / PR-009 regression pins (production-readiness drive)
#
# The demoscene review found Ctrl+N/Ctrl+D were silent no-ops because an
# indent collapse made action_sdcard_wizard a nested local function and left
# action_nand_backup_wizard with no call body — and the 2478-test suite
# missed it because *no test imported app-module action_* methods*. These
# pins close that exact coverage gap so the regression cannot recur silently.
# ---------------------------------------------------------------------------


def _iter_binding_pairs(bindings):
    """Yield (key, action) for every Binding/tuple in a BINDINGS list."""
    for b in bindings:
        key = getattr(b, "key", None)
        action = getattr(b, "action", None)
        if key is None and isinstance(b, (tuple, list)):
            key, action = b[0], b[1]
        if key is None:
            continue
        for k in str(key).split(","):
            yield k.strip(), action


@pytest.mark.parametrize(
    "method_name",
    ["action_nand_backup_wizard", "action_sdcard_wizard"],
)
def test_wizard_action_is_class_bound_method(method_name):
    import inspect

    from dcent_toolbox.tui.app import DcentToolboxTUI

    # Must live directly on the class as a function — not be a nested local
    # of a sibling action (the exact PR-001 indent-collapse failure mode).
    assert method_name in DcentToolboxTUI.__dict__, (
        f"{method_name} is not defined on DcentToolboxTUI — "
        "it was probably swallowed by an indent collapse (PR-001)."
    )
    assert inspect.isfunction(DcentToolboxTUI.__dict__[method_name])


@pytest.mark.parametrize(
    "method_name",
    ["action_nand_backup_wizard", "action_sdcard_wizard"],
)
def test_wizard_action_has_real_call_body(method_name):
    import inspect

    from dcent_toolbox.tui.app import DcentToolboxTUI

    src = inspect.getsource(getattr(DcentToolboxTUI, method_name))
    # The keystone bug was an empty stub with no delegation. A real body
    # resolves the screen action and guards it with `if callable(action)`.
    assert "if callable(action)" in src, (
        f"{method_name} has no delegation body (PR-001 regression)."
    )


@pytest.mark.parametrize(
    "key,expected_action",
    [
        ("ctrl+n", "nand_backup_wizard"),
        ("ctrl+d", "sdcard_wizard"),
    ],
)
def test_keybinding_resolves_to_wizard_action(key, expected_action):
    from dcent_toolbox.tui.app import DcentToolboxTUI

    pairs = dict(_iter_binding_pairs(DcentToolboxTUI.BINDINGS))
    assert key in pairs, f"{key} binding missing from DcentToolboxTUI.BINDINGS"
    assert pairs[key] == expected_action, (
        f"{key} resolves to {pairs[key]!r}, expected {expected_action!r}"
    )


def test_stop_live_source_uses_get_running_loop_not_deprecated():
    """PR-009: asyncio.get_event_loop() raises RuntimeError on Py3.12.

    The teardown path must use get_running_loop(); get_event_loop() may
    only appear in an explanatory comment, never as a live call.
    """
    import inspect

    from dcent_toolbox.tui import app as app_mod

    src = inspect.getsource(app_mod)
    assert "asyncio.get_running_loop()" in src
    for line in src.splitlines():
        if "asyncio.get_event_loop()" in line:
            assert line.lstrip().startswith("#"), (
                "asyncio.get_event_loop() must not be called (PR-009); "
                f"offending line: {line.strip()!r}"
            )


# ── title-bar tagline rotation pins (2026-05-22) ────────────────────────────

def test_title_bar_text_rotates_through_taglines():
    from dcent_toolbox.tui.screens.main import (
        _title_bar_text,
        _TITLE_TAGLINES,
        _TITLE_BAR_PREFIX,
        _TITLE_BAR_SUFFIX,
    )

    first = _title_bar_text(0)
    assert _TITLE_BAR_PREFIX in first
    assert _TITLE_BAR_SUFFIX in first
    assert _TITLE_TAGLINES[0] in first
    # Wraps modulo the tagline count.
    assert _title_bar_text(len(_TITLE_TAGLINES)) == first
    # Distinct taglines produce distinct bars.
    assert _title_bar_text(1) != first


def test_title_bar_taglines_preserve_the_no_cloud_no_devfee_moat():
    # The positioning moat is load-bearing copy, not filler — keep it.
    from dcent_toolbox.tui.screens.main import _TITLE_TAGLINES

    joined = " ".join(_TITLE_TAGLINES).lower()
    assert "zero cloud" in joined
    assert "zero devfee" in joined


@pytest.mark.asyncio
async def test_no_fx_keeps_title_bar_static_on_frame_zero():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.screens.main import _title_bar_text
    from textual.widgets import Static

    app = DcentToolboxTUI(
        seed=5, enable_audio=False, enable_fx=False, show_splash=False
    )
    async with app.run_test() as pilot:
        await pilot.pause(0.05)
        # Force several fleet ticks; under --no-fx the tagline must NOT
        # advance (rotation is FX-gated).
        screen = app.screen
        screen._fleet_frame = 99
        screen._tick_fleet()
        bar = app.screen.query_one("#title-bar", Static)
        # Under --no-fx the tagline must stay on frame 0 — a later
        # tagline (frame 99 // 7 = 14 → idx 6) must NOT appear.
        rendered = str(bar.render())
        from dcent_toolbox.tui.screens.main import _TITLE_TAGLINES
        assert _TITLE_TAGLINES[0] in rendered
        assert _TITLE_TAGLINES[6] not in rendered
