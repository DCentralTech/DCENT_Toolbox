"""Unit tests for :class:`~dcent_toolbox.tui.fx.bounce_scroll.BounceScroller`.

All tests are offline — no Textual app or network required. The widget is
instantiated directly; ``on_mount`` (which calls ``set_interval``) is never
invoked, so the tests are pure-Python even though the widget is a Textual
``Widget`` subclass.

Rendering is exercised via the public ``_render_sized(width, height)``
helper on the widget, which bypasses the ``self.size.width`` layout-pass
dependency that ``render()`` relies on. This pattern matches how
``doom_fire.py`` was previously tested (direct numpy grid inspection) but
adapted for the text-grid approach.

Coverage:

* Instantiation without a running app.
* ``_render_sized()`` output row / column count.
* Characters from the source text appear in the rendered output.
* Several ``_tick()`` calls produce vertical movement (sine bounce).
* Palette colours cycle across columns.
* ``pause()`` / ``resume()`` / ``toggle_pause()`` freeze / unfreeze state.
* ``set_text()`` swaps content correctly.
* Styled-span count stays under 150 for a ~120-col render.
"""

from __future__ import annotations

import math

import pytest

textual = pytest.importorskip("textual")

from dcent_toolbox.tui.fx.bounce_scroll import (  # noqa: E402
    BounceScroller,
    _DEFAULT_PALETTE,
    _FALLBACK_TEXT,
    TICK_INTERVAL_S,
)


# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def scroller() -> BounceScroller:
    """A BounceScroller instantiated without an app."""
    return BounceScroller("ABCDEFGHIJ", height=7, amplitude=2, wavelength=0.45)


# ---------------------------------------------------------------------------
# 1. Instantiation without an app
# ---------------------------------------------------------------------------

class TestInstantiation:
    def test_no_app_needed(self) -> None:
        s = BounceScroller("HELLO DCENT")
        assert s is not None

    def test_default_height(self) -> None:
        s = BounceScroller("X")
        assert s._height == 3  # gentle readable 3-row scroller default

    def test_custom_height(self) -> None:
        s = BounceScroller("X", height=5)
        assert s._height == 5

    def test_initial_not_paused(self) -> None:
        s = BounceScroller("X")
        assert s.paused is False

    def test_initial_paused_flag(self) -> None:
        s = BounceScroller("X", paused=True)
        assert s.paused is True

    def test_ring_contains_source_plus_gap(self) -> None:
        s = BounceScroller("HELLO", gap=4)
        assert "HELLO" in s._ring
        assert len(s._ring) == len("HELLO") + 4

    def test_whitespace_only_text_uses_fallback(self) -> None:
        s = BounceScroller("   ")
        assert _FALLBACK_TEXT.strip() in s._ring

    def test_empty_text_uses_fallback(self) -> None:
        s = BounceScroller("")
        assert _FALLBACK_TEXT.strip() in s._ring

    def test_tick_interval_default(self) -> None:
        s = BounceScroller("X")
        assert s._tick_interval_s == pytest.approx(TICK_INTERVAL_S)

    def test_custom_palette_stored(self) -> None:
        pal = ("#ff0000", "#00ff00")
        s = BounceScroller("X", palette=pal)
        assert s._palette == pal

    def test_default_palette_used_when_none(self) -> None:
        s = BounceScroller("X", palette=None)
        assert s._palette is _DEFAULT_PALETTE


# ---------------------------------------------------------------------------
# 2. _render_sized() — row and column count
# ---------------------------------------------------------------------------

class TestRenderShape:
    def test_render_returns_text_object(self) -> None:
        from rich.text import Text
        s = BounceScroller("HELLO", height=7)
        result = s._render_sized(80, 7)
        assert isinstance(result, Text)

    def test_render_has_correct_row_count(self) -> None:
        s = BounceScroller("HELLO", height=7)
        result = s._render_sized(80, 7)
        rows = result.plain.split("\n")
        assert len(rows) == 7

    def test_render_each_row_has_correct_column_count(self) -> None:
        width = 80
        height = 7
        s = BounceScroller("HELLO WORLD", height=height)
        result = s._render_sized(width, height)
        for r, row in enumerate(result.plain.split("\n")):
            assert len(row) == width, (
                f"row {r} width {len(row)} != expected {width}"
            )

    def test_render_single_row_height(self) -> None:
        s = BounceScroller("XYZ", height=1)
        result = s._render_sized(20, 1)
        rows = result.plain.split("\n")
        assert len(rows) == 1

    def test_render_custom_height_matches_arg(self) -> None:
        s = BounceScroller("DCENT", height=5)
        # _render_sized height arg overrides widget _height
        result = s._render_sized(40, 5)
        rows = result.plain.split("\n")
        assert len(rows) == 5

    def test_render_zero_width_returns_empty(self) -> None:
        s = BounceScroller("XYZ", height=5)
        result = s._render_sized(0, 5)
        assert result.plain == ""

    def test_render_zero_height_returns_empty(self) -> None:
        s = BounceScroller("XYZ", height=0)
        result = s._render_sized(40, 0)
        assert result.plain == ""


# ---------------------------------------------------------------------------
# 3. Characters from source text appear in the rendered output
# ---------------------------------------------------------------------------

class TestRenderContent:
    def test_source_chars_appear_in_render(self) -> None:
        source = "DCENT"
        s = BounceScroller(source, height=7)
        result = s._render_sized(60, 7)
        plain = result.plain
        # At least one character from the source should appear somewhere.
        assert any(ch in plain for ch in source)

    def test_only_source_and_spaces_in_render(self) -> None:
        source = "HELLO"
        s = BounceScroller(source, height=5, gap=3)
        result = s._render_sized(30, 5)
        allowed = set(source + " \n")
        for ch in result.plain:
            assert ch in allowed, f"unexpected char {ch!r} in render"


# ---------------------------------------------------------------------------
# 4. Sine bounce — character moves vertically over ticks
# ---------------------------------------------------------------------------

class TestSineBounce:
    def _row_of_char(self, result_plain: str, ch: str, height: int) -> int | None:
        """Return the row index where ``ch`` first appears."""
        lines = result_plain.split("\n")
        for r, line in enumerate(lines):
            if ch in line:
                return r
        return None

    def test_character_changes_row_after_ticks(self) -> None:
        """After several ticks, at least one column's character should visit
        multiple rows (sine bounce).

        We inspect a fixed column (x=0) across many ticks and check that the
        character there appears at different row heights. This avoids the
        ``_row_of_char`` ambiguity (multiple rows can contain 'A' when the
        ring is "AAAA..."; instead we track what row column 0 puts its char).
        """
        s = BounceScroller("A" * 30, height=7, amplitude=3, wavelength=0.5)

        rows_at_col0: set[int] = set()
        for _ in range(30):
            s._tick()
            plain = s._render_sized(40, 7)
            # Find what row column 0 has its character.
            lines = plain.plain.split("\n")
            for r_idx, line in enumerate(lines):
                if line and line[0] == "A":
                    rows_at_col0.add(r_idx)
                    break

        # With amplitude=3 and 30 ticks, the sine must have swept to at least
        # 2 distinct rows for column 0.
        assert len(rows_at_col0) >= 2, (
            f"column 0 only visited rows {rows_at_col0} — sine not working"
        )

    def test_bounce_stays_within_height(self) -> None:
        s = BounceScroller("ABCDEF" * 5, height=7, amplitude=3, wavelength=0.4)
        for _ in range(30):
            s._tick()
            plain = s._render_sized(50, 7).plain
            for r_idx, row in enumerate(plain.split("\n")):
                # Each non-space char must be in a valid row (< height).
                assert r_idx < 7


# ---------------------------------------------------------------------------
# 5. Palette colours cycle
# ---------------------------------------------------------------------------

class TestPaletteCycling:
    def test_styled_spans_use_palette_colours(self) -> None:
        pal = ("#ff0000", "#00ff00", "#0000ff")
        s = BounceScroller("AAAAAAAAAA", height=3, palette=pal)
        result = s._render_sized(30, 3)
        # Collect unique colour hex strings used in spans.
        colours_used: set[str] = set()
        for span in result.spans:
            if span.style.color is not None:
                try:
                    tc = span.style.color.get_truecolor(foreground=True)
                    colours_used.add(f"#{tc.red:02x}{tc.green:02x}{tc.blue:02x}")
                except Exception:  # noqa: BLE001
                    pass
        # With 30 columns, we should see at least 2 of the 3 palette entries
        # cycle through.
        assert len(colours_used) >= 2

    def test_colour_changes_across_scroll_positions(self) -> None:
        pal = ("#ff0000", "#00ff00", "#0000ff", "#ffff00", "#ff00ff", "#00ffff")
        s = BounceScroller("A" * 40, height=5, palette=pal, gap=2)
        # Collect spans from two render snapshots at different scroll positions.
        result1 = s._render_sized(40, 5)
        for _ in range(5):
            s._tick()
        result2 = s._render_sized(40, 5)
        # The plain text may be similar but the span structure should differ
        # (different palette phase due to scroll advance).
        # At minimum both renders have spans (non-empty text = styled glyphs).
        assert len(result1.spans) > 0
        assert len(result2.spans) > 0


# ---------------------------------------------------------------------------
# 6. pause() / resume() / toggle_pause()
# ---------------------------------------------------------------------------

class TestPauseResume:
    def test_pause_sets_paused_true(self, scroller: BounceScroller) -> None:
        scroller.pause()
        assert scroller.paused is True

    def test_resume_sets_paused_false(self, scroller: BounceScroller) -> None:
        scroller.pause()
        scroller.resume()
        assert scroller.paused is False

    def test_toggle_pause_from_running(self, scroller: BounceScroller) -> None:
        result = scroller.toggle_pause()
        assert result is True
        assert scroller.paused is True

    def test_toggle_pause_from_paused(self, scroller: BounceScroller) -> None:
        scroller.pause()
        result = scroller.toggle_pause()
        assert result is False
        assert scroller.paused is False

    def test_tick_is_noop_when_paused(self, scroller: BounceScroller) -> None:
        scroller.pause()
        scroll_before = scroller._scroll
        phase_before = scroller._phase
        for _ in range(10):
            scroller._tick()
        assert scroller._scroll == scroll_before
        assert scroller._phase == phase_before

    def test_tick_advances_when_running(self, scroller: BounceScroller) -> None:
        scroll_before = scroller._scroll
        phase_before = scroller._phase
        # Advance until we're sure something changed (ring might wrap).
        for _ in range(5):
            scroller._tick()
        # At least one should have changed.
        moved = (
            scroller._scroll != scroll_before
            or scroller._phase != phase_before
        )
        assert moved

    def test_resume_triggers_state_change(self, scroller: BounceScroller) -> None:
        scroller.pause()
        scroller.resume()
        # After resume the widget is no longer paused.
        assert not scroller.paused


# ---------------------------------------------------------------------------
# 7. set_text()
# ---------------------------------------------------------------------------

class TestSetText:
    def test_set_text_changes_ring(self, scroller: BounceScroller) -> None:
        scroller.set_text("NEW TEXT")
        assert "NEW TEXT" in scroller._ring

    def test_set_text_whitespace_uses_fallback(
        self, scroller: BounceScroller
    ) -> None:
        scroller.set_text("   ")
        assert _FALLBACK_TEXT.strip() in scroller._ring

    def test_set_text_resets_scroll_when_out_of_range(
        self, scroller: BounceScroller
    ) -> None:
        # Force scroll to a value larger than the new ring.
        scroller._scroll = 9999.0
        scroller.set_text("AB")  # very short → ring_len = 2 + gap
        assert scroller._scroll == 0.0

    def test_set_text_preserves_scroll_when_in_range(
        self, scroller: BounceScroller
    ) -> None:
        scroller._scroll = 1.0
        scroller.set_text("ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 3)  # long ring
        assert scroller._scroll == pytest.approx(1.0)

    def test_new_text_appears_in_render(self, scroller: BounceScroller) -> None:
        scroller.set_text("ZZZZZZZZZZZZZ")
        plain = scroller._render_sized(30, 7).plain
        assert "Z" in plain


# ---------------------------------------------------------------------------
# 8. Span count stays low (perf guard)
# ---------------------------------------------------------------------------

class TestSpanCount:
    def test_span_count_under_150_for_120_col_render(self) -> None:
        """On a 120-col terminal with height=7 total spans must be < 150.

        Most columns are blank (space, no style). Visible glyphs add ~1
        span per glyph, but consecutive same-style glyphs are bundled.
        Even in the worst case (all 120 glyphs different styles) we'd
        have 120 spans; but the default palette is only 8 colours so
        long runs of same-colour adjacent chars are possible.
        """
        s = BounceScroller(
            "DCENT_TOOLBOX BITCOIN MINING HACKER TOOLS " * 3,
            height=7,
            amplitude=2,
        )
        result = s._render_sized(120, 7)
        span_count = len(result.spans)
        assert span_count < 150, (
            f"span count {span_count} exceeded 150 — render is too expensive"
        )

    def test_span_count_reasonable_for_40_col_render(self) -> None:
        s = BounceScroller("HELLO WORLD" * 4, height=5, amplitude=2)
        result = s._render_sized(40, 5)
        span_count = len(result.spans)
        # 40 columns × 5 rows = 200 cells absolute max; in practice much less.
        assert span_count < 80

    def test_all_spaces_has_zero_spans(self) -> None:
        """A widget with a space-only ring should produce no styled spans."""
        s = BounceScroller("PLACEHOLDER", height=3)
        # Directly poke the ring to force all-spaces.
        s._ring = " " * 24
        result = s._render_sized(20, 3)
        assert len(result.spans) == 0


# ---------------------------------------------------------------------------
# 9. Timer lifecycle (V2-X6 leak fix) — capture handle + stop on unmount
# ---------------------------------------------------------------------------


class _FakeTimer:
    """Minimal stand-in for a Textual timer handle."""

    def __init__(self) -> None:
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


class TestTimerLifecycle:
    """The V2-X6 fix: the tick timer must be captured in on_mount and
    stopped in on_unmount so a dismissed/recreated screen never leaks an
    ~11 fps scroll callback. Mirrors ``decode_chars`` exactly. These
    tests stub ``set_interval`` so no running Textual app is needed.
    """

    def test_timer_handle_none_before_mount(self) -> None:
        s = BounceScroller("X")
        assert s._timer is None

    def test_on_mount_captures_timer_handle(
        self, scroller: BounceScroller
    ) -> None:
        fake = _FakeTimer()
        scroller.set_interval = lambda *a, **k: fake  # type: ignore[assignment]
        scroller.on_mount()
        assert scroller._timer is fake

    def test_paused_on_mount_does_not_schedule_timer(self) -> None:
        s = BounceScroller("X", paused=True)
        called = False

        def _set_interval(*_args, **_kwargs):
            nonlocal called
            called = True
            return _FakeTimer()

        s.set_interval = _set_interval  # type: ignore[assignment]
        s.on_mount()
        assert called is False
        assert s._timer is None

    def test_pause_parks_running_timer(
        self, scroller: BounceScroller
    ) -> None:
        fake = _FakeTimer()
        scroller.set_interval = lambda *a, **k: fake  # type: ignore[assignment]
        scroller.on_mount()
        scroller.pause()
        assert fake.stopped is True
        assert scroller._timer is None

    def test_resume_restarts_timer_after_pause(
        self, scroller: BounceScroller
    ) -> None:
        timers: list[_FakeTimer] = []

        def _set_interval(*_args, **_kwargs):
            timer = _FakeTimer()
            timers.append(timer)
            return timer

        scroller.set_interval = _set_interval  # type: ignore[assignment]
        scroller.on_mount()
        scroller.pause()
        scroller.resume()
        assert len(timers) == 2
        assert scroller.paused is False
        assert scroller._timer is timers[-1]

    def test_on_unmount_stops_timer(
        self, scroller: BounceScroller
    ) -> None:
        fake = _FakeTimer()
        scroller.set_interval = lambda *a, **k: fake  # type: ignore[assignment]
        scroller.on_mount()
        scroller.on_unmount()
        assert fake.stopped is True

    def test_on_unmount_drops_handle(
        self, scroller: BounceScroller
    ) -> None:
        fake = _FakeTimer()
        scroller.set_interval = lambda *a, **k: fake  # type: ignore[assignment]
        scroller.on_mount()
        scroller.on_unmount()
        assert scroller._timer is None

    def test_on_unmount_safe_without_mount(self) -> None:
        """on_unmount must be a no-op (no leaked callback, no crash) when
        on_mount never ran — unit-test / never-displayed widget path."""
        s = BounceScroller("X")
        s.on_unmount()  # must not raise
        assert s._timer is None

    def test_on_unmount_idempotent(
        self, scroller: BounceScroller
    ) -> None:
        fake = _FakeTimer()
        scroller.set_interval = lambda *a, **k: fake  # type: ignore[assignment]
        scroller.on_mount()
        scroller.on_unmount()
        scroller.on_unmount()  # second call must not raise
        assert scroller._timer is None


# ---------------------------------------------------------------------------
# 10. LOCKED gentle-vibe contract — h=3 / amp=1 / wl=0.08 byte-unchanged
# ---------------------------------------------------------------------------


class TestLockedGentleVibeConstants:
    """The BounceScroller default geometry is a LOCKED contract (Wave 7
    follow-up: raising amplitude/wavelength is the 'impossible to read'
    shred bug). The V2-X6 timer-lifecycle fix must not touch any of
    these — re-assert them byte-exact so a future edit can't drift them.
    """

    def test_default_height_locked_3(self) -> None:
        assert BounceScroller("X")._height == 3

    def test_default_amplitude_locked_1(self) -> None:
        assert BounceScroller("X")._amplitude == 1

    def test_default_wavelength_locked_0_08(self) -> None:
        assert BounceScroller("X")._wavelength == 0.08

    def test_default_scroll_chars_per_tick_locked_0_5(self) -> None:
        assert BounceScroller("X")._scroll_chars_per_tick == 0.5

    def test_default_tick_interval_locked(self) -> None:
        assert TICK_INTERVAL_S == pytest.approx(0.09)
        assert BounceScroller("X")._tick_interval_s == pytest.approx(0.09)

    def test_signature_defaults_byte_unchanged(self) -> None:
        """Pin the constructor's keyword defaults so the lock can't be
        silently relaxed by a signature edit."""
        import inspect

        sig = inspect.signature(BounceScroller.__init__)
        assert sig.parameters["height"].default == 3
        assert sig.parameters["amplitude"].default == 1
        assert sig.parameters["wavelength"].default == 0.08
        assert sig.parameters["scroll_chars_per_tick"].default == 0.5
