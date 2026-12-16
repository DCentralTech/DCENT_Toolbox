"""Tests for the Amiga copperbar backdrop widget (Vibe Wave V1, C2-BAR).

Covers:

* The frozen cross-module ``RasterBars`` public-API contract (so the
  coordinator can confirm C1-DROP's mount import matches).
* :func:`compute_bands` pure geometry/colour math (Textual-free).
* Frame render is span-budget-bounded (≤ band_count*band_height styled
  rows regardless of terminal width — the doom-fire-deleted contract).
* Hashrate → drift-speed scaling, and that a raising/never-raising
  ``get_hashrate`` source is tolerated.
* One-shot timer cleanup: the ``set_interval`` handle is captured and
  stopped on unmount (no ghost-timer leak), under ``App.run_test``.
* ``fx=False`` posture: no timer started, single static paint.
"""

from __future__ import annotations

import inspect

import pytest
from rich.text import Text

textual = pytest.importorskip("textual")
from textual.app import App, ComposeResult  # noqa: E402

from dcent_toolbox.tui.fx import RasterBars  # noqa: E402
from dcent_toolbox.tui.fx.raster_bars import (  # noqa: E402
    DEFAULT_BAND_COUNT,
    DEFAULT_BAND_HEIGHT,
    HASHRATE_FULL_SPEED_THS,
    MAX_SPEED_MULTIPLIER,
    compute_bands,
)


def _run(coro) -> None:
    import asyncio

    asyncio.run(coro)


# ---------------------------------------------------------------------------
# Cross-module API contract — the drop handler codes its mount to exactly this.
# ---------------------------------------------------------------------------


class TestPublicApiContract:
    def test_module_and_class_path(self) -> None:
        from dcent_toolbox.tui.fx import raster_bars

        assert raster_bars.RasterBars is RasterBars
        # Re-exported from the fx package for the `from ..fx import
        # RasterBars` mount form.
        import dcent_toolbox.tui.fx as fx_pkg

        assert "RasterBars" in fx_pkg.__all__

    def test_is_a_textual_widget(self) -> None:
        from textual.widget import Widget

        assert issubclass(RasterBars, Widget)

    def test_constructor_signature_is_frozen(self) -> None:
        sig = inspect.signature(RasterBars.__init__)
        params = list(sig.parameters)
        # First positional after self MUST be get_hashrate.
        assert params[1] == "get_hashrate"
        gh = sig.parameters["get_hashrate"]
        assert gh.default is None
        # `id` must be keyword-only with a None default (the contract).
        idp = sig.parameters["id"]
        assert idp.kind is inspect.Parameter.KEYWORD_ONLY
        assert idp.default is None

    def test_constructs_with_only_get_hashrate(self) -> None:
        # The minimal documented call form.
        w = RasterBars(lambda: 123.4)
        assert w is not None

    def test_constructs_with_no_args(self) -> None:
        w = RasterBars()
        assert w is not None

    def test_get_hashrate_none_is_accepted(self) -> None:
        w = RasterBars(None, id="fx-copperbar")
        assert w.id == "fx-copperbar"

    def test_default_css_targets_bg_layer(self) -> None:
        # The widget self-declares the bg layer so no tcss change is
        # needed for the mount (C3-PAL owns tcss).
        assert "layer: bg" in RasterBars.DEFAULT_CSS


# ---------------------------------------------------------------------------
# compute_bands — pure geometry / colour
# ---------------------------------------------------------------------------


class TestComputeBands:
    def test_zero_canvas_returns_empty(self) -> None:
        assert compute_bands(0, 10) == []
        assert compute_bands(10, 0) == []

    def test_band_count_default(self) -> None:
        bands = compute_bands(80, 200, drift_phase=0.0)
        # 200-row canvas easily fits all DEFAULT_BAND_COUNT bands.
        assert len(bands) == DEFAULT_BAND_COUNT

    def test_bands_clipped_to_canvas(self) -> None:
        bands = compute_bands(80, 24)
        for cs, ce, _color in bands:
            assert 0 <= cs < ce <= 24

    def test_bands_do_not_overlap(self) -> None:
        bands = sorted(compute_bands(80, 200), key=lambda b: b[0])
        for (a_s, a_e, _ac), (b_s, b_e, _bc) in zip(bands, bands[1:]):
            assert a_e <= b_s, "copper bands must not overlap"

    def test_band_thickness_is_band_height(self) -> None:
        # Pick a drift phase where the whole stack is on-canvas.
        bands = compute_bands(
            80, 400, band_count=4, band_height=DEFAULT_BAND_HEIGHT, drift_phase=0.25
        )
        # Interior bands (not the clipped first/last) span band_height.
        for cs, ce, _c in bands[1:-1]:
            assert ce - cs == DEFAULT_BAND_HEIGHT

    def test_drift_phase_moves_the_stack(self) -> None:
        b0 = compute_bands(80, 60, drift_phase=0.0)
        b1 = compute_bands(80, 60, drift_phase=0.25)
        # The stack top should differ between two phases (it's bouncing).
        assert b0 and b1
        assert b0[0][0] != b1[0][0] or b0[-1][1] != b1[-1][1]

    def test_hue_phase_changes_colours(self) -> None:
        b0 = compute_bands(80, 200, hue_phase=0.0)
        b1 = compute_bands(80, 200, hue_phase=0.5)
        # Same geometry, different colours.
        assert [(s, e) for s, e, _ in b0] == [(s, e) for s, e, _ in b1]
        assert [c.triplet for _, _, c in b0] != [c.triplet for _, _, c in b1]


# ---------------------------------------------------------------------------
# Render budget — the doom-fire-deleted contract
# ---------------------------------------------------------------------------


class TestRenderBudget:
    def test_render_is_a_text(self) -> None:
        w = RasterBars()
        out = w.render_canvas(80, 24)
        assert isinstance(out, Text)

    def test_span_count_bounded_independent_of_width(self) -> None:
        """One bundled span per row → span count tracks rows, not width.

        A 400-col terminal must not produce more spans than an 80-col
        one — that is the entire reason the copperbar replaces the
        doom-fire (which scaled with width).
        """
        narrow = RasterBars().render_canvas(80, 30)
        wide = RasterBars().render_canvas(400, 30)
        # ≤ rows + newline runs; comfortably under the 250-span SSH
        # ceiling and equal regardless of width.
        assert len(narrow.spans) <= 80
        assert len(wide.spans) <= 80
        assert len(wide.spans) == len(narrow.spans)

    def test_render_dimensions(self) -> None:
        out = RasterBars().render_canvas(40, 10)
        lines = out.plain.split("\n")
        assert len(lines) == 10
        for ln in lines:
            assert len(ln) == 40


# ---------------------------------------------------------------------------
# Hashrate → drift speed
# ---------------------------------------------------------------------------


class TestHashrateScaling:
    def test_none_source_baseline_speed(self) -> None:
        w = RasterBars(None)
        assert w._speed_multiplier() == pytest.approx(1.0)

    def test_zero_hashrate_baseline_speed(self) -> None:
        w = RasterBars(lambda: 0.0)
        assert w._speed_multiplier() == pytest.approx(1.0)

    def test_full_hashrate_max_speed(self) -> None:
        w = RasterBars(lambda: HASHRATE_FULL_SPEED_THS)
        assert w._speed_multiplier() == pytest.approx(MAX_SPEED_MULTIPLIER)

    def test_overshoot_hashrate_clamped(self) -> None:
        w = RasterBars(lambda: HASHRATE_FULL_SPEED_THS * 100)
        assert w._speed_multiplier() == pytest.approx(MAX_SPEED_MULTIPLIER)

    def test_partial_hashrate_between(self) -> None:
        w = RasterBars(lambda: HASHRATE_FULL_SPEED_THS / 2.0)
        m = w._speed_multiplier()
        assert 1.0 < m < MAX_SPEED_MULTIPLIER

    def test_raising_source_is_swallowed(self) -> None:
        def _boom():
            raise RuntimeError("data source down")

        w = RasterBars(_boom)
        # Must NOT propagate — degrade to baseline speed.
        assert w._speed_multiplier() == pytest.approx(1.0)

    def test_garbage_source_is_swallowed(self) -> None:
        w = RasterBars(lambda: "not a number")
        assert w._speed_multiplier() == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# Timer lifecycle — no ghost-timer leak
# ---------------------------------------------------------------------------


class _RasterApp(App):
    def __init__(self, *, fx: bool = True) -> None:
        super().__init__()
        self._fx = fx

    def compose(self) -> ComposeResult:
        yield RasterBars(lambda: 42.0, fx=self._fx, id="fx-copperbar")


class TestTimerLifecycle:
    def test_parks_after_first_frame_by_default(self) -> None:
        """Wave-9 perf demotion: with PAUSE_AFTER_FIRST_FRAME=True (the
        default), the FX widget paints one frame on mount and then parks —
        no running timer until the operator toggles FX on (B)."""
        async def _body() -> None:
            app = _RasterApp(fx=True)
            async with app.run_test() as pilot:
                await pilot.pause(0.05)
                w = app.query_one(RasterBars)
                assert w.paused is True
                assert w._timer is None, "should park after first frame"

        _run(_body())

    def test_fx_widget_starts_then_cleans_up_timer(self) -> None:
        # This test exercises the running-timer LIFECYCLE, so it opts out
        # of the park-after-first-frame perf default.
        async def _body() -> None:
            prev = RasterBars.PAUSE_AFTER_FIRST_FRAME
            RasterBars.PAUSE_AFTER_FIRST_FRAME = False
            try:
                app = _RasterApp(fx=True)
                async with app.run_test() as pilot:
                    await pilot.pause(0.05)
                    w = app.query_one(RasterBars)
                    assert w._timer is not None, "FX widget should own a timer"
                # After the app context exits the widget is unmounted; the
                # captured handle must have been cleared by on_unmount.
                assert w._timer is None, "ghost timer leaked on unmount"
            finally:
                RasterBars.PAUSE_AFTER_FIRST_FRAME = prev

        _run(_body())

    def test_no_fx_widget_never_starts_a_timer(self) -> None:
        async def _body() -> None:
            app = _RasterApp(fx=False)
            async with app.run_test() as pilot:
                await pilot.pause(0.05)
                w = app.query_one(RasterBars)
                # fx=False posture: single static paint, NO timer.
                assert w._timer is None

        _run(_body())

    def test_pause_resume_parks_and_restarts_timer(self) -> None:
        async def _body() -> None:
            prev = RasterBars.PAUSE_AFTER_FIRST_FRAME
            RasterBars.PAUSE_AFTER_FIRST_FRAME = False
            try:
                app = _RasterApp(fx=True)
                async with app.run_test() as pilot:
                    await pilot.pause(0.05)
                    w = app.query_one(RasterBars)
                    assert w._timer is not None
                    w.pause()
                    assert w.paused is True
                    assert w._timer is None
                    w.resume()
                    await pilot.pause(0.02)
                    assert w.paused is False
                    assert w._timer is not None
            finally:
                RasterBars.PAUSE_AFTER_FIRST_FRAME = prev

        _run(_body())

    def test_no_fx_resume_stays_parked(self) -> None:
        w = RasterBars(None, fx=False)
        w.resume()
        assert w.paused is True
        assert w._timer is None

    def test_explicit_unmount_idempotent(self) -> None:
        # on_unmount with no timer (fx=False path) must be a safe no-op.
        w = RasterBars(None, fx=False)
        w.on_unmount()
        w.on_unmount()
        assert w._timer is None
