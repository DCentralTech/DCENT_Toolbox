"""Smoke tests for the TUI FX widgets.

These do not pixel-compare; they assert that:

* Each widget mounts and renders at least once under ``App.run_test()``
  without raising.
* :func:`render_rainbow` colours border chars and leaves other chars
  unstyled.
* :func:`apply_scanlines` dims odd lines.
* :func:`build_wave_text` emits a deterministic style for a given phase.
* :class:`BounceScroller` — delegated to ``tests/test_bounce_scroll.py``.
"""

from __future__ import annotations

import pytest
from rich.color import Color
from rich.style import Style
from rich.text import Text

# Skip the whole module if textual isn't installed (optional extra).
textual = pytest.importorskip("textual")
from textual.app import App, ComposeResult  # noqa: E402

from dcent_toolbox.tui.fx import (  # noqa: E402
    BORDER_CHARS,
    BounceScroller,
    RainbowHueTicker,
    WaveText,
    apply_scanlines,
    build_wave_text,
    render_rainbow,
)


# ----------------------------------------------------------------------
# render_rainbow
# ----------------------------------------------------------------------
class TestRenderRainbow:
    def test_border_chars_get_styled(self) -> None:
        text = render_rainbow("╔═╗", hue_offset=0.0)
        assert text.plain == "╔═╗"
        # All three border chars should be styled.
        spans = list(text.spans)
        assert len(spans) == 3
        for span in spans:
            assert span.style.color is not None

    def test_non_border_chars_pass_through(self) -> None:
        text = render_rainbow(" hello world ", hue_offset=0.42)
        assert text.plain == " hello world "
        # Plain ASCII letters/spaces shouldn't get a colour.
        assert not text.spans

    def test_known_hue_offset_produces_expected_first_colour(self) -> None:
        # hue_offset=0.0, i=0 → hue=0 → hsl(0, 100%, 62%) → roughly red.
        text = render_rainbow("╔", hue_offset=0.0)
        span = text.spans[0]
        triplet = span.style.color.get_truecolor(foreground=True)
        # At hue 0, hsl(0,100%,62%) is a red-leaning colour:
        # R should be high, G and B should be modest and roughly equal.
        assert triplet.red > triplet.green
        assert triplet.red > triplet.blue

    def test_hue_offset_advances_colour(self) -> None:
        a = render_rainbow("╔", hue_offset=0.0).spans[0].style.color
        b = render_rainbow("╔", hue_offset=0.33).spans[0].style.color
        assert a.get_truecolor() != b.get_truecolor()

    def test_per_char_index_continues_across_string(self) -> None:
        # Two consecutive border chars should have different hues.
        text = render_rainbow("╔╗", hue_offset=0.0)
        c1 = text.spans[0].style.color.get_truecolor()
        c2 = text.spans[1].style.color.get_truecolor()
        assert c1 != c2

    def test_border_chars_constant_matches_spec(self) -> None:
        # Exact match against the reference colorize() BORDER constant.
        assert BORDER_CHARS == "╔╗╚╝═║┌┐└┘─│╠╣╦╩╬├┤┬┴┼"
        # 22 chars: ╔ ╗ ╚ ╝ ═ ║ ┌ ┐ └ ┘ ─ │ ╠ ╣ ╦ ╩ ╬ ├ ┤ ┬ ┴ ┼
        assert len(BORDER_CHARS) == 22


# ----------------------------------------------------------------------
# RainbowHueTicker
# ----------------------------------------------------------------------
class TestRainbowHueTicker:
    def test_starts_at_zero(self) -> None:
        ticker = RainbowHueTicker()
        assert ticker.value == 0.0

    def test_step_advances(self) -> None:
        ticker = RainbowHueTicker(advance_per_tick=0.1)
        ticker.step(3)
        # 3 × 0.1 = 0.3
        assert ticker.value == pytest.approx(0.3, abs=1e-9)

    def test_value_wraps_at_one(self) -> None:
        ticker = RainbowHueTicker(advance_per_tick=0.4)
        ticker.step(3)  # 1.2 → 0.2
        assert ticker.value == pytest.approx(0.2, abs=1e-9)

    def test_reset(self) -> None:
        ticker = RainbowHueTicker(advance_per_tick=0.1)
        ticker.step(5)
        ticker.reset(0.5)
        assert ticker.value == 0.5
        ticker.reset(1.7)
        assert ticker.value == pytest.approx(0.7, abs=1e-9)


# ----------------------------------------------------------------------
# apply_scanlines
# ----------------------------------------------------------------------
class TestApplyScanlines:
    def test_single_line_passes_through_unchanged(self) -> None:
        src = Text("hello", style=Style(color=Color.from_rgb(200, 200, 200)))
        out = apply_scanlines(src)
        assert out.plain == "hello"

    def test_three_lines_dims_middle_line(self) -> None:
        src = Text("aaa\nbbb\nccc")
        src.stylize(Style(color=Color.from_rgb(200, 200, 200)), 0, 3)  # line 0
        src.stylize(Style(color=Color.from_rgb(200, 200, 200)), 4, 7)  # line 1
        src.stylize(Style(color=Color.from_rgb(200, 200, 200)), 8, 11)  # line 2
        out = apply_scanlines(src)
        assert out.plain == "aaa\nbbb\nccc"

        # Find the span over the middle line ("bbb").
        # Middle line in ``out`` starts at index 4.
        middle_styles = [
            span for span in out.spans if span.start >= 4 and span.end <= 7
        ]
        assert middle_styles, "expected styled spans on the dimmed line"
        for span in middle_styles:
            triplet = span.style.color.get_truecolor(foreground=True)
            # 200 // 2 = 100
            assert triplet.red == 100
            assert triplet.green == 100
            assert triplet.blue == 100

    def test_preserves_plain_text(self) -> None:
        src = Text("line0\nline1\nline2\nline3")
        out = apply_scanlines(src)
        assert out.plain == "line0\nline1\nline2\nline3"


# ----------------------------------------------------------------------
# build_wave_text / WaveText
# ----------------------------------------------------------------------
class TestWaveText:
    def test_letters_get_styled(self) -> None:
        text = build_wave_text("BITCOIN", global_phase_s=0.0)
        assert text.plain == "BITCOIN"
        # All 7 letters should be coloured.
        assert len(text.spans) == 7

    def test_non_letters_pass_through(self) -> None:
        text = build_wave_text("A 1 B", global_phase_s=0.0)
        assert text.plain == "A 1 B"
        # "A" and "B" are styled; spaces and digit are not.
        styled_positions = {span.start for span in text.spans}
        assert 0 in styled_positions
        assert 4 in styled_positions
        assert 1 not in styled_positions  # space
        assert 2 not in styled_positions  # digit
        assert 3 not in styled_positions  # space

    def test_middot_styled(self) -> None:
        # The "·" interpunct is in the wave-char regex per reference.
        text = build_wave_text("·", global_phase_s=0.0)
        assert text.plain == "·"
        assert len(text.spans) == 1

    def test_phase_changes_colour(self) -> None:
        a = build_wave_text("A", global_phase_s=0.0).spans[0].style.color
        b = build_wave_text("A", global_phase_s=0.7).spans[0].style.color
        assert a.get_truecolor() != b.get_truecolor()

    def test_zero_phase_first_char_is_cyan(self) -> None:
        # At phase 0 with offset 0 → env=sin(0)=0 → pure cyan.
        text = build_wave_text("A", global_phase_s=0.0)
        triplet = text.spans[0].style.color.get_truecolor()
        assert (triplet.red, triplet.green, triplet.blue) == (0x21, 0xB5, 0xFE)


# ----------------------------------------------------------------------
# BounceScroller stub import smoke test
# ----------------------------------------------------------------------
class TestBounceScrollerImport:
    def test_bounce_scroller_importable_from_fx(self) -> None:
        # Ensures the re-export in fx/__init__.py is correctly wired.
        assert BounceScroller is not None

    def test_instantiate_without_app(self) -> None:
        # Constructor must NOT call set_interval or other lifecycle
        # methods — this test confirms that.
        s = BounceScroller("TEST TEXT", height=5)
        assert s._height == 5
        assert not s.paused


# ----------------------------------------------------------------------
# Textual smoke tests
# ----------------------------------------------------------------------

class _BounceScrollerApp(App):
    def compose(self) -> ComposeResult:
        yield BounceScroller("DCENT_TOOLBOX", height=5)


class _WaveTextApp(App):
    def compose(self) -> ComposeResult:
        yield WaveText("B I T C O I N")


def _run(coro):
    """Drive an async coroutine without pytest-asyncio.

    The project's dev extras request ``pytest-asyncio`` but the harness
    only has ``anyio`` installed. ``asyncio.run`` works for these
    one-shot Textual ``run_test`` smoke tests; if pytest-asyncio lands
    later, the test bodies can be converted to ``async def`` trivially.
    """
    import asyncio

    asyncio.run(coro)


def test_bounce_scroller_widget_mounts() -> None:
    async def _body() -> None:
        app = _BounceScrollerApp()
        async with app.run_test() as pilot:
            # One tick should be enough to confirm refresh + render don't crash.
            await pilot.pause(0.15)
            widget = app.query_one(BounceScroller)
            # Render should produce a Rich Text instance with some content.
            rendered = widget.render()
            assert rendered is not None

    _run(_body())


def test_wave_text_widget_mounts() -> None:
    async def _body() -> None:
        app = _WaveTextApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            widget = app.query_one(WaveText)
            rendered = widget.render()
            # Textual ≥0.60 returns a ``Content`` object from
            # ``Static.render``; older versions return ``rich.text.Text``.
            # We don't care which — just that the plain payload made it
            # through with our banner string intact.
            plain = getattr(rendered, "plain", None)
            if plain is None:
                plain = str(rendered)
            assert "BITCOIN" in plain.replace(" ", "")

    _run(_body())


# ----------------------------------------------------------------------
# WaveText timer lifecycle — no leak + a paused WaveText doesn't burn
# the ~14 Hz timer (Vibe Wave V1, C2-BAR timer-leak sweep).
# ----------------------------------------------------------------------


class _PausedWaveApp(App):
    def compose(self) -> ComposeResult:
        yield WaveText("B I T C O I N", paused=True)


class _RunningWaveApp(App):
    def compose(self) -> ComposeResult:
        yield WaveText("B I T C O I N")


def test_wave_text_running_owns_timer_and_cleans_up() -> None:
    async def _body() -> None:
        app = _RunningWaveApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            w = app.query_one(WaveText)
            assert w._timer is not None, "running WaveText should own a timer"
        assert w._timer is None, "WaveText leaked its shimmer timer on unmount"

    _run(_body())


def test_paused_wave_text_does_not_schedule_a_timer() -> None:
    """A WaveText constructed paused must NOT burn the 14 Hz interval."""

    async def _body() -> None:
        app = _PausedWaveApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.1)
            w = app.query_one(WaveText)
            assert w.paused is True
            assert w._timer is None, "paused WaveText must not schedule a timer"

    _run(_body())


def test_wave_text_pause_resume_parks_and_restarts_timer() -> None:
    async def _body() -> None:
        app = _RunningWaveApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.05)
            w = app.query_one(WaveText)
            assert w._timer is not None
            w.pause()
            assert w._timer is None, "pause() must park the timer"
            w.resume()
            await pilot.pause(0.02)
            assert w._timer is not None, "resume() must restart the timer"

    _run(_body())


# ----------------------------------------------------------------------
# Perf-contract regression pins (2026-05-22)
# ----------------------------------------------------------------------
# The gentle-vibe geometry and the timer-stop-on-pause/unmount behavior
# are LOAD-BEARING perf invariants (Wave 6/7 + the V2-X6 timer-leak
# sweep). Pin them so they can't silently regress.

def test_bounce_scroller_default_geometry_is_locked_gentle():
    # Raising amplitude/wavelength is the "shred bug"; don't.
    s = BounceScroller("DCENT_TOOLBOX")
    assert s._height == 3
    assert s._amplitude == 1
    assert s._wavelength == 0.08
    assert s._scroll_chars_per_tick == 0.5


def test_bounce_scroller_pause_stops_its_timer():
    async def _body() -> None:
        app = _BounceScrollerApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.15)
            widget = app.query_one(BounceScroller)
            assert widget._timer is not None  # running after mount
            widget.pause()
            assert widget.paused is True
            assert widget._timer is None  # timer released, no leak

    _run(_body())


def test_bounce_scroller_unmount_stops_its_timer():
    async def _body() -> None:
        app = _BounceScrollerApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.15)
            widget = app.query_one(BounceScroller)
            assert widget._timer is not None
        # After the context exits the app unmounts the widget.
        assert widget._timer is None

    _run(_body())
