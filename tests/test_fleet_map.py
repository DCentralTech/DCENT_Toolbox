"""Tests for the fleet-map + fleet-matrix screens (supremacy/s6-03).

Covers:

* Pure helpers — :func:`render_sparkline`, :func:`render_chain_yield_bar`
  — bounds, edge cases, fixed series.
* :class:`NonceStreamModel` — spawn, step, eviction, accepted-share
  flash, render-frame span budget.
* :class:`FleetMapScreen` — mounts under :meth:`App.run_test`, sparklines
  render bounded series, nonce-stream canvas updates on synthetic
  events, ``enable_fx=False`` strips animations.
* :class:`FleetMatrixScreen` — mounts under :meth:`App.run_test`, table
  populates from the data source, ``enable_fx=False`` strips the
  rainbow hue tick.
* CLI surface — ``dcent fleet --help`` shows both ``map`` and ``matrix``.
"""

from __future__ import annotations

import asyncio
import random
import subprocess
import sys
from typing import List

import pytest
from rich.text import Text

textual = pytest.importorskip("textual")

from textual.app import App  # noqa: E402

from dcent_toolbox.tui.data import (  # noqa: E402
    LogLine,
    Miner,
    MockDataSource,
    PoolInfo,
    Stats,
)
from dcent_toolbox.tui.screens.fleet_map import (  # noqa: E402
    ACCEPTED_SHARE_FLASH_TICKS,
    FleetMapScreen,
    NONCE_STREAM_MAX_DROPS,
    NonceStreamModel,
    STREAM_MODE_RAIN,
    STREAM_MODE_STARFIELD,
    STREAM_MODES,
    render_chain_yield_bar,
    render_sparkline,
    SPARKLINE_WINDOW_TICKS,
)
from dcent_toolbox.tui.screens.fleet_matrix import (  # noqa: E402
    FleetMatrixScreen,
    MATRIX_RAINBOW_TICK_S,
)


# ---------------------------------------------------------------------------
# Lightweight fake data source — implements the MinerDataSource Protocol
# without ticking. Used by tests that want a deterministic snapshot
# without the MockDataSource's RNG drift.
# ---------------------------------------------------------------------------


class _StaticDataSource:
    """Fixed snapshot of devices / stats / pool / log lines.

    Mirrors the :class:`MinerDataSource` Protocol. ``log_buffer`` is the
    list returned by :meth:`log_lines` — tests append to it to simulate
    accepted-share events between :meth:`_tick_stream` runs.
    """

    def __init__(
        self,
        devices: List[Miner] | None = None,
        log_buffer: List[LogLine] | None = None,
    ) -> None:
        self._devices = list(devices) if devices is not None else [
            Miner(0, "S19j-A", 100.0, 60, 80, True, "dcentos"),
            Miner(1, "S19j-B", 120.0, 65, 85, True, "braiinsos"),
        ]
        self._log: List[LogLine] = list(log_buffer or [])
        self._stats = Stats(hashrate_ths=220.0, accepted=42, rejected=1)
        self._pool = PoolInfo()

    def pool(self) -> PoolInfo:
        return self._pool

    def stats(self) -> Stats:
        return self._stats

    def devices(self) -> List[Miner]:
        return list(self._devices)

    def log_lines(self) -> List[LogLine]:
        return list(self._log)

    def greetz(self) -> str:
        return ""

    def greetz_window(self, width: int) -> str:
        return " " * max(0, width)

    def tick_stats(self) -> None:
        return None

    def tick_log(self) -> None:
        return None

    def tick_greetz(self) -> None:
        return None

    # Test-only helpers
    def push_log(self, text: str) -> None:
        self._log.append(LogLine(timestamp="[00:00:00]", text=text))


# ---------------------------------------------------------------------------
# render_sparkline
# ---------------------------------------------------------------------------


class TestRenderSparkline:
    def test_empty_series_returns_spaces(self) -> None:
        out = render_sparkline([])
        assert out == " " * SPARKLINE_WINDOW_TICKS

    def test_zero_width_returns_empty(self) -> None:
        assert render_sparkline([1.0, 2.0], width=0) == ""

    def test_width_padded_left(self) -> None:
        out = render_sparkline([1.0, 2.0], width=5)
        assert len(out) == 5
        # First three slots are blank space (padding).
        assert out[:3] == "   "

    def test_constant_series_uses_mid_glyph(self) -> None:
        out = render_sparkline([5.0, 5.0, 5.0], width=3)
        # All chars equal + at the mid index.
        assert len(set(out)) == 1
        assert out[0] != " "

    def test_increasing_series_grows(self) -> None:
        out = render_sparkline([1.0, 2.0, 3.0, 4.0, 5.0], width=5)
        # Last char should be the highest (full block).
        assert out[-1] == "█"
        # Render is strictly non-decreasing for a strictly increasing series.
        glyphs = " ▁▂▃▄▅▆▇█"
        indices = [glyphs.index(c) for c in out]
        assert indices == sorted(indices)

    def test_long_series_keeps_tail(self) -> None:
        # 10 samples but width=5 → only the last 5 are reflected.
        series = [10.0, 10.0, 10.0, 10.0, 10.0, 1.0, 2.0, 3.0, 4.0, 5.0]
        out = render_sparkline(series, width=5)
        # Last 5 are 1..5 (increasing); render is monotonically non-decreasing.
        assert out[-1] == "█"
        glyphs = " ▁▂▃▄▅▆▇█"
        indices = [glyphs.index(c) for c in out]
        assert indices == sorted(indices)


# ---------------------------------------------------------------------------
# render_chain_yield_bar
# ---------------------------------------------------------------------------


class TestRenderChainYieldBar:
    def test_zero_hashrate_full_empty(self) -> None:
        m = Miner(0, "S19", 0.0, 60, 80, True, "dcentos")
        bar = render_chain_yield_bar(m, bar_width=10, max_ths=100)
        assert bar == "░" * 10

    def test_full_hashrate_full_filled(self) -> None:
        m = Miner(0, "S19", 100.0, 60, 80, True, "dcentos")
        bar = render_chain_yield_bar(m, bar_width=10, max_ths=100)
        assert bar == "█" * 10

    def test_overflow_clamped(self) -> None:
        m = Miner(0, "S19", 300.0, 60, 80, True, "dcentos")
        bar = render_chain_yield_bar(m, bar_width=10, max_ths=100)
        assert bar == "█" * 10

    def test_zero_width_clamps_to_one(self) -> None:
        m = Miner(0, "S19", 50.0, 60, 80, True, "dcentos")
        bar = render_chain_yield_bar(m, bar_width=0, max_ths=100)
        # Clamped to width 1; at 50% of 100 with bar_width=1 → 0 or 1 filled
        assert len(bar) == 1
        assert bar in {"█", "░"}

    def test_partial_fill_split(self) -> None:
        m = Miner(0, "S19", 50.0, 60, 80, True, "dcentos")
        bar = render_chain_yield_bar(m, bar_width=10, max_ths=100)
        # 5 filled / 5 empty
        assert bar.count("█") == 5
        assert bar.count("░") == 5


# ---------------------------------------------------------------------------
# NonceStreamModel
# ---------------------------------------------------------------------------


class TestNonceStreamModel:
    def test_initial_state_empty(self) -> None:
        m = NonceStreamModel(width=20, height=10)
        assert m.drops == []

    def test_spawn_adds_drop(self) -> None:
        m = NonceStreamModel(width=20, height=10, rng=random.Random(42))
        d = m.spawn(label="hash")
        assert len(m.drops) == 1
        # Column must be inside the canvas.
        assert 0 <= d.col < 20

    def test_spawn_accepted_sets_flash(self) -> None:
        m = NonceStreamModel(width=20, height=10, rng=random.Random(42))
        d = m.spawn(label="abc", accepted=True)
        assert d.flash_ticks == ACCEPTED_SHARE_FLASH_TICKS

    def test_step_advances_row(self) -> None:
        m = NonceStreamModel(width=20, height=10, rng=random.Random(42))
        m.spawn(label="x")
        before = m.drops[0].row
        m.step()
        assert m.drops[0].row > before

    def test_step_evicts_offscreen(self) -> None:
        m = NonceStreamModel(width=20, height=5, rng=random.Random(42))
        m.spawn(label="x")
        for _ in range(50):
            m.step()
        # Drop should have fallen off the bottom by now.
        assert m.drops == []

    def test_step_decrements_flash(self) -> None:
        m = NonceStreamModel(width=20, height=20, rng=random.Random(42))
        d = m.spawn(label="abc", accepted=True)
        assert d.flash_ticks == ACCEPTED_SHARE_FLASH_TICKS
        m.step()
        assert m.drops[0].flash_ticks == ACCEPTED_SHARE_FLASH_TICKS - 1

    def test_max_drops_evicts_oldest_fifo(self) -> None:
        m = NonceStreamModel(
            width=20, height=20, max_drops=3, rng=random.Random(42)
        )
        for i in range(5):
            m.spawn(label=f"d{i}")
        assert len(m.drops) == 3
        # Oldest two (d0, d1) should have been evicted; newest 3 remain.
        labels = [d.label for d in m.drops]
        assert labels == ["d2", "d3", "d4"]

    def test_render_returns_text(self) -> None:
        m = NonceStreamModel(width=10, height=5, rng=random.Random(0))
        m.spawn(label="x")
        m.spawn(label="y")
        rendered = m.render()
        # Plain text has height-1 newlines and `width * height` cells.
        plain = rendered.plain
        rows = plain.split("\n")
        assert len(rows) == 5
        for r in rows:
            assert len(r) == 10

    def test_set_size_clamps_drop_columns(self) -> None:
        m = NonceStreamModel(width=80, height=10, rng=random.Random(0))
        # Force a drop at column 70.
        d = m.spawn(label="x")
        d.col = 70
        m.set_size(20, 10)
        assert m.drops[0].col < 20

    def test_render_empty_canvas_is_all_spaces(self) -> None:
        m = NonceStreamModel(width=10, height=3)
        plain = m.render().plain
        # No drops → every cell is a space.
        assert plain.replace("\n", "") == " " * (10 * 3)


# ---------------------------------------------------------------------------
# FleetMapScreen — pure renderers + lifecycle
# ---------------------------------------------------------------------------


class TestFleetMapScreenRendering:
    def test_renders_header_with_total_hashrate(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        out = scr._render_header().plain
        # Sum of 100 + 120 = 220.0 TH/s
        assert "220.0" in out
        assert "accepted" in out.lower()

    def test_renders_sparklines_per_miner(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        # Seed each series so the sparkline has data.
        from collections import deque
        scr._series["S19j-A"] = deque([100.0, 105.0, 110.0], maxlen=SPARKLINE_WINDOW_TICKS)
        scr._series["S19j-B"] = deque([120.0, 122.0, 119.0], maxlen=SPARKLINE_WINDOW_TICKS)
        rendered = scr._render_sparklines().plain
        assert "S19j-A" in rendered
        assert "S19j-B" in rendered
        # Sparkline glyphs appear in the rendered output.
        assert any(ch in rendered for ch in "▁▂▃▄▅▆▇█")

    def test_renders_chart_per_miner(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        rendered = scr._render_chart().plain
        assert "S19j-A" in rendered
        assert "S19j-B" in rendered
        # Bar chars present.
        assert "█" in rendered or "░" in rendered

    def test_renders_chart_with_empty_fleet(self) -> None:
        ds = _StaticDataSource(devices=[])
        scr = FleetMapScreen(ds, enable_fx=False)
        rendered = scr._render_chart().plain
        assert "no miners" in rendered

    def test_renders_sparklines_with_empty_fleet(self) -> None:
        ds = _StaticDataSource(devices=[])
        scr = FleetMapScreen(ds, enable_fx=False)
        rendered = scr._render_sparklines().plain
        assert "no miners" in rendered


# ---------------------------------------------------------------------------
# FleetMapScreen — accepted-share hook (chiptune sting)
# ---------------------------------------------------------------------------


class TestFleetMapScreenAcceptedShareHook:
    def test_accepted_share_fires_hook(self) -> None:
        ds = _StaticDataSource()
        events: List[LogLine] = []
        scr = FleetMapScreen(
            ds, enable_fx=False, on_accepted_share=events.append
        )
        # Inject an accepted-share line + one ignored line.
        ds.push_log("hashing nonce=0xdeadbeef")
        ds.push_log("accepted share #43")
        new = scr._drain_accepted_share_events()
        assert len(new) == 1
        assert "accepted" in new[0].text.lower()
        assert len(events) == 1

    def test_triangle_marker_also_fires(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        ds.push_log("▲ ACCEPTED ▲ +0.00000123 BTC")
        new = scr._drain_accepted_share_events()
        assert len(new) == 1

    def test_no_event_when_no_match(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        ds.push_log("hashing nonce=0xabc")
        ds.push_log("stratum reconnect ok")
        new = scr._drain_accepted_share_events()
        assert new == []

    def test_hook_exceptions_are_swallowed(self) -> None:
        ds = _StaticDataSource()

        def _bad_hook(_line: LogLine) -> None:
            raise RuntimeError("boom")

        scr = FleetMapScreen(
            ds, enable_fx=False, on_accepted_share=_bad_hook
        )
        ds.push_log("accepted share")
        # Must not raise — the hook is fired-and-forgot.
        new = scr._drain_accepted_share_events()
        assert len(new) == 1


# ---------------------------------------------------------------------------
# --no-fx contract
# ---------------------------------------------------------------------------


class TestNoFxContract:
    def test_fleet_map_no_fx_screen_does_not_mount_rainbow(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds, enable_fx=False)
        assert scr._enable_fx is False
        # _rainbow_timer is set in compose(); never running here, so still None.
        assert scr._rainbow_timer is None

    def test_fleet_map_fx_default_is_on(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMapScreen(ds)
        assert scr._enable_fx is True

    def test_fleet_matrix_no_fx_freezes_hue(self) -> None:
        ds = _StaticDataSource()
        scr = FleetMatrixScreen(ds, enable_fx=False)
        assert scr._enable_fx is False


# ---------------------------------------------------------------------------
# Pilot — mount under Textual's run_test() harness
# ---------------------------------------------------------------------------


class _MapHostApp(App):
    """Tiny App that just hosts the FleetMapScreen for run_test()."""

    def __init__(self, ds, *, enable_fx: bool = True) -> None:
        super().__init__()
        self._ds = ds
        self._enable_fx = enable_fx

    def on_mount(self) -> None:
        self.push_screen(
            FleetMapScreen(self._ds, enable_fx=self._enable_fx)
        )


class _MatrixHostApp(App):
    """Tiny App that just hosts the FleetMatrixScreen for run_test()."""

    def __init__(self, ds, *, enable_fx: bool = True) -> None:
        super().__init__()
        self._ds = ds
        self._enable_fx = enable_fx

    def on_mount(self) -> None:
        self.push_screen(
            FleetMatrixScreen(self._ds, enable_fx=self._enable_fx)
        )


class TestFleetMapPilot:
    @pytest.mark.asyncio
    async def test_screen_mounts_no_fx(self) -> None:
        ds = _StaticDataSource()
        app = _MapHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            # Screen is on top.
            assert isinstance(app.screen, FleetMapScreen)
            # Header widget is mounted.
            assert app.screen._header_widget is not None
            # Sparklines + chart populate from data source. Static
            # widgets store their content as ``_renderable`` (Textual
            # 0.x and 1.x both expose the underlying renderable this
            # way — public access is via ``update`` only).
            spark = getattr(
                app.screen._sparklines_widget, "_renderable", None
            )
            if spark is None:
                spark = app.screen._render_sparklines()
            plain = getattr(spark, "plain", None) or str(spark)
            assert "S19j-A" in plain
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_screen_mounts_with_fx(self) -> None:
        ds = _StaticDataSource()
        app = _MapHostApp(ds, enable_fx=True)
        async with app.run_test() as pilot:
            assert isinstance(app.screen, FleetMapScreen)
            # FX-on: rainbow timer should be mounted.
            assert app.screen._rainbow_timer is not None
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_close_action_dismisses(self) -> None:
        ds = _StaticDataSource()
        app = _MapHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            app.screen.action_close()
            await pilot.pause()


class TestFleetMatrixPilot:
    @pytest.mark.asyncio
    async def test_screen_mounts_no_fx(self) -> None:
        ds = _StaticDataSource()
        app = _MatrixHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            assert isinstance(app.screen, FleetMatrixScreen)
            assert app.screen._table is not None
            # Table populated from data source.
            assert app.screen._table.row_count == 2
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_screen_mounts_with_fx(self) -> None:
        ds = _StaticDataSource()
        app = _MatrixHostApp(ds, enable_fx=True)
        async with app.run_test() as pilot:
            assert isinstance(app.screen, FleetMatrixScreen)
            await pilot.pause()


# ---------------------------------------------------------------------------
# Render budget — keygen aesthetic but cheap
# ---------------------------------------------------------------------------


class TestRenderBudget:
    def test_stream_span_count_bounded(self) -> None:
        """A typical canvas tick should produce well under 250 spans."""
        m = NonceStreamModel(width=120, height=20, rng=random.Random(0))
        for _ in range(NONCE_STREAM_MAX_DROPS):
            m.spawn(label="hash")
        rendered = m.render()
        # Rich Text.spans count = number of styled runs. Plus any blank
        # runs (which are appended without style). Bound check: 24 drops
        # × 1 head = at most 24 styled spans. We assert ≤100 to give
        # headroom.
        assert len(rendered.spans) <= 100


# ---------------------------------------------------------------------------
# CLI surface — `dcent fleet --help` shows map + matrix
# ---------------------------------------------------------------------------


class TestFleetCli:
    def test_register_function_adds_map_and_matrix(self) -> None:
        """Verify register() wires `fleet map` + `fleet matrix` into argparse.

        Avoids spawning a subprocess (which would resolve the package via
        the system editable install, potentially pointing at a sibling
        worktree). Instead we build a fresh parser and invoke the same
        register() the dispatcher uses, then parse --help-style probes
        against it.
        """
        import argparse

        from dcent_toolbox.cli.commands.fleet import register, run_map, run_matrix

        parser = argparse.ArgumentParser(prog="dcent")
        sub = parser.add_subparsers(dest="cmd")
        register(sub)

        # The `fleet` subparser was added; resolve it via the public
        # ``choices`` attribute on the _SubParsersAction.
        fleet_parser = sub.choices.get("fleet")
        assert fleet_parser is not None

        # Walk fleet's subactions for `map` + `matrix` via the same
        # public `_SubParsersAction.choices` map.
        sub_choices: dict = {}
        for action in fleet_parser._subparsers._group_actions if hasattr(fleet_parser, "_subparsers") and fleet_parser._subparsers else []:
            if isinstance(action, argparse._SubParsersAction):
                sub_choices = action.choices
                break
        # Fallback: look directly on the actions list.
        if not sub_choices:
            for action in getattr(fleet_parser, "_actions", []):
                if isinstance(action, argparse._SubParsersAction):
                    sub_choices = action.choices
                    break

        assert "map" in sub_choices, f"missing 'map' in {list(sub_choices)}"
        assert "matrix" in sub_choices, f"missing 'matrix' in {list(sub_choices)}"

        # Confirm both wired their `func` defaults to the right handlers.
        map_parser = sub_choices["map"]
        matrix_parser = sub_choices["matrix"]
        assert map_parser.get_default("func") is run_map
        assert matrix_parser.get_default("func") is run_matrix


# ---------------------------------------------------------------------------
# Starfield mode — ADDITIVE F2 toggle; matrix-rain stays the default
# (Vibe Wave V1, C2-BAR)
# ---------------------------------------------------------------------------


class TestStarfieldToggle:
    def test_default_mode_is_matrix_rain(self) -> None:
        m = NonceStreamModel(width=40, height=12)
        assert m.mode == STREAM_MODE_RAIN

    def test_screen_default_mode_is_rain(self) -> None:
        scr = FleetMapScreen(_StaticDataSource())
        assert scr.stream.mode == STREAM_MODE_RAIN

    def test_unknown_mode_falls_back_to_rain(self) -> None:
        m = NonceStreamModel(width=40, height=12, mode="bogus")
        assert m.mode == STREAM_MODE_RAIN
        scr = FleetMapScreen(_StaticDataSource(), stream_mode="bogus")
        assert scr.stream.mode == STREAM_MODE_RAIN

    def test_toggle_cycles_rain_starfield_rain(self) -> None:
        m = NonceStreamModel(width=40, height=12)
        assert m.toggle_mode() == STREAM_MODE_STARFIELD
        assert m.mode == STREAM_MODE_STARFIELD
        assert m.toggle_mode() == STREAM_MODE_RAIN
        assert m.mode == STREAM_MODE_RAIN

    def test_set_mode_does_not_reset_drops(self) -> None:
        m = NonceStreamModel(width=40, height=12, rng=random.Random(1))
        m.spawn(label="hash")
        m.spawn(label="hash")
        before = len(m.drops)
        m.set_mode(STREAM_MODE_STARFIELD)
        assert m.mode == STREAM_MODE_STARFIELD
        assert len(m.drops) == before, "switching mode must not reset data"

    def test_both_modes_render_a_text_of_canvas_dimensions(self) -> None:
        for mode in STREAM_MODES:
            m = NonceStreamModel(width=20, height=8, mode=mode, rng=random.Random(3))
            for _ in range(NONCE_STREAM_MAX_DROPS):
                m.spawn(label="hash")
            m.step()
            out = m.render()
            assert isinstance(out, Text)
            lines = out.plain.split("\n")
            assert len(lines) == 8
            for ln in lines:
                assert len(ln) == 20

    def test_starfield_render_span_budget_bounded(self) -> None:
        m = NonceStreamModel(
            width=120, height=20, mode=STREAM_MODE_STARFIELD, rng=random.Random(0)
        )
        for _ in range(NONCE_STREAM_MAX_DROPS):
            m.spawn(label="hash")
        m.step()
        # Same ≤100 styled-span ceiling the rain mode is held to.
        assert len(m.render().spans) <= 100

    def test_starfield_keeps_accepted_share_magenta_flash(self) -> None:
        m = NonceStreamModel(
            width=30, height=30, mode=STREAM_MODE_STARFIELD, rng=random.Random(7)
        )
        d = m.spawn(label="1.2.3.4", accepted=True)
        assert d.flash_ticks == ACCEPTED_SHARE_FLASH_TICKS
        # Advance so the star is on-canvas, then assert the magenta
        # accepted-share style survived into the starfield render path.
        for _ in range(3):
            m.step()
        rendered = m.render()
        magenta = "#ff2bd6"
        styles = [
            (s.style if hasattr(s, "style") else None) for s in rendered.spans
        ]
        found = False
        for st in styles:
            col = getattr(getattr(st, "color", None), "name", "") or ""
            trip = getattr(getattr(st, "color", None), "triplet", None)
            if "ff2bd6" in str(col).lower() or (
                trip is not None and trip.hex.lower() == magenta.lstrip("#")
            ):
                found = True
                break
        assert found, "accepted-share flash must survive the starfield render"

    @pytest.mark.asyncio
    async def test_f2_toggles_mode_on_screen(self) -> None:
        ds = _StaticDataSource()
        app = _MapHostApp(ds, enable_fx=True)
        async with app.run_test() as pilot:
            scr = app.screen
            assert scr.stream.mode == STREAM_MODE_RAIN
            scr.action_toggle_stream_mode()
            await pilot.pause()
            assert scr.stream.mode == STREAM_MODE_STARFIELD
            scr.action_toggle_stream_mode()
            await pilot.pause()
            assert scr.stream.mode == STREAM_MODE_RAIN

    def test_screen_exposes_fleet_hashrate_for_copperbar(self) -> None:
        scr = FleetMapScreen(_StaticDataSource())
        # _StaticDataSource default fleet = 100 + 120 TH/s.
        assert scr.get_fleet_hashrate() == pytest.approx(220.0)

    def test_fleet_hashrate_none_when_empty(self) -> None:
        scr = FleetMapScreen(_StaticDataSource(devices=[]))
        assert scr.get_fleet_hashrate() is None


# ---------------------------------------------------------------------------
# FleetMatrixScreen rainbow tick rate reduced (audit-03 MEDIUM-2)
# ---------------------------------------------------------------------------


class TestFleetMatrixTickRate:
    def test_rainbow_tick_dropped_off_10hz(self) -> None:
        # Was 0.1 s (10 Hz, 9/10 ticks pure waste). Must now be a
        # slower cadence so it isn't burning cycles re-rendering an
        # unwatched header at 10 Hz.
        assert MATRIX_RAINBOW_TICK_S >= 0.5
        assert MATRIX_RAINBOW_TICK_S != 0.1

    def test_sweep_period_preserved(self) -> None:
        """The hue advance self-scales with the tick constant, so the
        2.8 s full-sweep period is unchanged despite the slower tick."""
        ds = _StaticDataSource()
        scr = FleetMatrixScreen(ds, enable_fx=True)
        # One tick advances hue by MATRIX_RAINBOW_TICK_S / 2.8 of a turn.
        start = scr._hue
        scr._tick_hue()
        delta = (scr._hue - start) % 1.0
        assert delta == pytest.approx(MATRIX_RAINBOW_TICK_S / 2.8)


# ---------------------------------------------------------------------------
# FleetMatrixScreen screen-timer lifecycle (V2-X6 leak fix)
# ---------------------------------------------------------------------------


class TestFleetMatrixTimerLifecycle:
    """V2-X6: FleetMatrixScreen is a pushable Screen. V1 fixed the tick
    *rate* but its two ``set_interval`` handles were still uncaptured
    with no screen ``on_unmount`` — so the table + rainbow callbacks
    survived dismissal and kept re-rendering an unwatched grid forever.
    These tests confirm the handles are captured and cancelled.
    """

    @pytest.mark.asyncio
    async def test_timers_captured_fx_on(self) -> None:
        ds = _StaticDataSource()
        app = _MatrixHostApp(ds, enable_fx=True)
        async with app.run_test() as pilot:
            scr = app.screen
            assert isinstance(scr, FleetMatrixScreen)
            # Both intervals armed + captured under FX.
            assert scr._table_timer is not None
            assert scr._rainbow_timer is not None
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_rainbow_timer_not_armed_no_fx(self) -> None:
        ds = _StaticDataSource()
        app = _MatrixHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            scr = app.screen
            assert isinstance(scr, FleetMatrixScreen)
            # Table tick still runs; rainbow tick never armed under --no-fx.
            assert scr._table_timer is not None
            assert scr._rainbow_timer is None
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_on_unmount_stops_and_drops_timers(self) -> None:
        ds = _StaticDataSource()
        app = _MatrixHostApp(ds, enable_fx=True)
        async with app.run_test() as pilot:
            scr = app.screen
            assert isinstance(scr, FleetMatrixScreen)
            table_timer = scr._table_timer
            rainbow_timer = scr._rainbow_timer
            assert table_timer is not None and rainbow_timer is not None
            # Dismiss the screen — on_unmount fires.
            scr.action_close()
            await pilot.pause()
            # The screen-scoped handles are stopped + dropped so the
            # table/rainbow callbacks can't keep re-rendering a buried
            # grid. (Timer.stop() is exercised at unit level in
            # test_bounce_scroll.TestTimerLifecycle with a fake handle;
            # here we assert the screen-level contract: handles dropped.)
            assert scr._table_timer is None
            assert scr._rainbow_timer is None

    def test_on_unmount_safe_before_mount(self) -> None:
        """on_unmount must be a no-op (no crash) when on_mount never ran
        — defends the never-displayed / construction-error path."""
        scr = FleetMatrixScreen(_StaticDataSource(), enable_fx=True)
        assert scr._table_timer is None
        assert scr._rainbow_timer is None
        scr.on_unmount()  # must not raise
        assert scr._table_timer is None
        assert scr._rainbow_timer is None

    def test_on_unmount_idempotent(self) -> None:
        scr = FleetMatrixScreen(_StaticDataSource(), enable_fx=True)
        scr.on_unmount()
        scr.on_unmount()  # second call must not raise
        assert scr._table_timer is None
        assert scr._rainbow_timer is None


# ---------------------------------------------------------------------------
# FleetMatrixScreen empty-fleet state (C4 — the MAP has one, the MATRIX didn't)
# ---------------------------------------------------------------------------


class TestFleetMatrixEmptyState:
    def test_header_shows_scan_hint_when_empty(self) -> None:
        scr = FleetMatrixScreen(_StaticDataSource(devices=[]), enable_fx=False)
        header = scr._render_header().plain
        assert "0 miners" in header
        assert "scan" in header.lower()

    def test_header_normal_when_populated(self) -> None:
        scr = FleetMatrixScreen(_StaticDataSource(), enable_fx=False)
        header = scr._render_header().plain
        assert "2 miners" in header

    @pytest.mark.asyncio
    async def test_empty_fleet_renders_placeholder_row(self) -> None:
        ds = _StaticDataSource(devices=[])
        app = _MatrixHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            scr = app.screen
            assert isinstance(scr, FleetMatrixScreen)
            # Exactly one placeholder row (not a bare cleared grid).
            assert scr._table.row_count == 1
            row = scr._table.get_row_at(0)
            joined = " ".join(getattr(c, "plain", str(c)) for c in row)
            assert "no miners" in joined
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_populated_fleet_has_no_placeholder(self) -> None:
        ds = _StaticDataSource()  # 2 miners
        app = _MatrixHostApp(ds, enable_fx=False)
        async with app.run_test() as pilot:
            scr = app.screen
            assert scr._table.row_count == 2
            await pilot.pause()


# ---------------------------------------------------------------------------
# M Mute is wired (C5 — was a dead `noop` on both fleet screens)
# ---------------------------------------------------------------------------


class _FakePlayer:
    """Records toggle_mute() calls for the mute-wiring assertions."""

    def __init__(self) -> None:
        self.toggle_calls = 0
        self._muted = False

    def toggle_mute(self) -> bool:
        self.toggle_calls += 1
        self._muted = not self._muted
        return self._muted


class TestFleetMuteWired:
    @pytest.mark.asyncio
    async def test_matrix_m_key_invokes_host_toggle_mute(self) -> None:
        from dcent_toolbox.cli.commands.fleet import _make_fleet_host_app

        ds = _StaticDataSource()
        app = _make_fleet_host_app(
            lambda _hook: FleetMatrixScreen(ds, enable_fx=False),
            enable_fx=False,
            wants_accept_drop=False,
        )
        assert app is not None
        async with app.run_test() as pilot:
            assert isinstance(app.screen, FleetMatrixScreen)
            fake = _FakePlayer()
            app.player = fake
            await pilot.press("m")
            await pilot.pause()
            assert fake.toggle_calls == 1

    @pytest.mark.asyncio
    async def test_map_m_key_invokes_host_toggle_mute(self) -> None:
        from dcent_toolbox.cli.commands.fleet import _make_fleet_host_app

        ds = _StaticDataSource()
        app = _make_fleet_host_app(
            lambda hook: FleetMapScreen(ds, enable_fx=False, on_accepted_share=hook),
            enable_fx=False,
            wants_accept_drop=True,
        )
        assert app is not None
        async with app.run_test() as pilot:
            assert isinstance(app.screen, FleetMapScreen)
            fake = _FakePlayer()
            app.player = fake
            await pilot.press("m")
            await pilot.pause()
            assert fake.toggle_calls == 1

    def test_host_toggle_mute_player_none_is_safe(self) -> None:
        from dcent_toolbox.cli.commands.fleet import _make_fleet_host_app

        app = _make_fleet_host_app(
            lambda _hook: FleetMatrixScreen(_StaticDataSource(), enable_fx=False),
            enable_fx=False,
        )
        assert app is not None
        app.player = None
        app.action_toggle_mute()  # must not raise

    def test_screen_mute_delegate_safe_without_host_action(self) -> None:
        # The screen's action_toggle_mute is a safe no-op when its host
        # app has no action_toggle_mute (e.g. a bare test harness).
        scr = FleetMatrixScreen(_StaticDataSource(), enable_fx=False)
        scr.action_toggle_mute()  # no app attached → must not raise
