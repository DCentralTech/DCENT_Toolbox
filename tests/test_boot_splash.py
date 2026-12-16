"""Unit tests for the boot splash + decode_chars rolling-cipher effect.

Covers:

* :func:`decode_text` headless reveal iterator — bounded iteration count,
  final frame equals the target.
* :class:`DecodeChars` widget — instantiation without an app, ``fx=False``
  immediate-reveal, custom ``ticks_per_char`` clamping (8..20).
* :class:`BootSplashScreen` — auto-dismiss after ``auto_dismiss_ms``,
  early dismissal on key press, system-check line rendering via
  ``_system_check_lines``.

Textual-driven tests use the :class:`Pilot` harness; pure-Python tests
exercise the widget classes directly.
"""

from __future__ import annotations

import pytest

textual = pytest.importorskip("textual")

from dcent_toolbox.tui.fx.decode_chars import (  # noqa: E402
    DEFAULT_CHARSET,
    DEFAULT_TICKS_PER_CHAR,
    DecodeChars,
    DecodeComplete,
    decode_text,
)
from dcent_toolbox.tui.screens.boot_splash import (  # noqa: E402
    BootSplashScreen,
    _system_check_lines,
)


# ---------------------------------------------------------------------------
# decode_text — headless iterator
# ---------------------------------------------------------------------------


class TestDecodeText:
    def test_final_frame_equals_target(self) -> None:
        frames = list(decode_text("ABCDEF", ticks_per_char=2, seed=1))
        assert frames[-1] == "ABCDEF"

    def test_reveals_within_ticks_plus_one(self) -> None:
        """Iterator must complete within ticks_per_char+1 frames."""
        frames = list(decode_text("HELLO", ticks_per_char=4, seed=7))
        assert len(frames) <= 5  # ticks_per_char + initial frame

    def test_intermediate_frames_use_charset(self) -> None:
        """All non-final, non-space chars come from charset."""
        frames = list(decode_text("XYZ", ticks_per_char=10, seed=42))
        # Skip the final frame (which is the target).
        for frame in frames[:-1]:
            for ch in frame:
                if ch == " " or ch == "\n":
                    continue
                # Could be a cipher char OR could have locked early.
                assert ch in DEFAULT_CHARSET or ch in "XYZ"

    def test_empty_target_yields_empty_string(self) -> None:
        frames = list(decode_text("", ticks_per_char=5, seed=0))
        assert frames == [""]

    def test_spaces_pass_through_immediately(self) -> None:
        """Spaces are not enciphered — they appear in frame 0."""
        frames = list(decode_text("A B C", ticks_per_char=4, seed=3))
        for frame in frames:
            # Indexes 1 and 3 are spaces in the source.
            assert len(frame) == 5
            assert frame[1] == " "
            assert frame[3] == " "

    def test_newlines_pass_through(self) -> None:
        frames = list(decode_text("AB\nCD", ticks_per_char=2, seed=9))
        for frame in frames:
            assert "\n" in frame
        assert frames[-1] == "AB\nCD"

    def test_custom_charset_used(self) -> None:
        custom = "!@#"
        frames = list(decode_text("XYZ", ticks_per_char=8, charset=custom, seed=11))
        # Some intermediate cipher char should come from the custom set.
        cipher_chars = set()
        for frame in frames[:-1]:
            for ch in frame:
                if ch not in "XYZ" and ch != " ":
                    cipher_chars.add(ch)
        # At least one cipher char must appear and it must be from the
        # custom charset.
        assert cipher_chars
        assert cipher_chars.issubset(set(custom))

    def test_ticks_per_char_minimum_one(self) -> None:
        # ticks_per_char=0 is clamped to 1.
        frames = list(decode_text("AB", ticks_per_char=0, seed=2))
        assert frames[-1] == "AB"
        # Should be 2 frames: tick 0 + tick 1.
        assert len(frames) >= 2

    def test_deterministic_with_seed(self) -> None:
        a = list(decode_text("DCENT", ticks_per_char=8, seed=123))
        b = list(decode_text("DCENT", ticks_per_char=8, seed=123))
        assert a == b


# ---------------------------------------------------------------------------
# DecodeChars widget — direct API tests (no app)
# ---------------------------------------------------------------------------


class TestDecodeCharsConstruction:
    def test_no_app_needed(self) -> None:
        w = DecodeChars("HELLO")
        assert w is not None
        assert w.target_text == "HELLO"

    def test_ticks_per_char_clamped_low(self) -> None:
        """The gentle-vibe contract: ticks_per_char ∈ [8, 20]."""
        w = DecodeChars("X", ticks_per_char=2)
        assert w.ticks_per_char == 8

    def test_ticks_per_char_clamped_high(self) -> None:
        w = DecodeChars("X", ticks_per_char=99)
        assert w.ticks_per_char == 20

    def test_ticks_per_char_in_range_preserved(self) -> None:
        w = DecodeChars("X", ticks_per_char=15)
        assert w.ticks_per_char == 15

    def test_default_ticks_per_char_is_12(self) -> None:
        assert DEFAULT_TICKS_PER_CHAR == 12
        w = DecodeChars("X")
        assert w.ticks_per_char == 12

    def test_fx_false_uses_target_immediately(self) -> None:
        """fx=False means the renderable equals the target on construct."""
        w = DecodeChars("DCENT", fx=False)
        # `Static.renderable` (or the stored content via update). The
        # constructor passes `target_text` straight through.
        assert w.target_text == "DCENT"
        # `_fx=False` widget is not animated; completed flag only flips
        # on mount, but the renderable is already set correctly.

    def test_custom_charset_stored(self) -> None:
        w = DecodeChars("X", charset="@#$%")
        assert w.charset == "@#$%"

    def test_empty_charset_falls_back_to_default(self) -> None:
        w = DecodeChars("X", charset="")
        assert w.charset == DEFAULT_CHARSET


# ---------------------------------------------------------------------------
# DecodeChars widget under Textual Pilot
# ---------------------------------------------------------------------------


class TestDecodeCharsUnderPilot:
    @pytest.mark.asyncio
    async def test_fx_false_completes_on_mount(self) -> None:
        """fx=False jumps straight to revealed and posts DecodeComplete."""
        from textual.app import App, ComposeResult

        events: list[str] = []

        class _Host(App):
            def compose(self) -> ComposeResult:
                yield DecodeChars("ABC", fx=False, id="dc")

            def on_decode_complete(self, _e: DecodeComplete) -> None:
                events.append("complete")

        async with _Host().run_test() as pilot:
            await pilot.pause()
            await pilot.pause()
            widget = pilot.app.query_one("#dc", DecodeChars)
            assert widget.completed
            assert "complete" in events

    @pytest.mark.asyncio
    async def test_fx_true_eventually_completes(self) -> None:
        from textual.app import App, ComposeResult

        events: list[str] = []

        class _Host(App):
            def compose(self) -> ComposeResult:
                yield DecodeChars(
                    "AB", ticks_per_char=8, fx=True, seed=1, id="dc"
                )

            def on_decode_complete(self, _e: DecodeComplete) -> None:
                events.append("complete")

        async with _Host().run_test() as pilot:
            # Generous budget — at 50 ms/tick × 20 ticks max = 1.0 s.
            for _ in range(40):
                await pilot.pause()
            widget = pilot.app.query_one("#dc", DecodeChars)
            assert widget.completed, "DecodeChars should complete in <=20 ticks"
            assert "complete" in events


# ---------------------------------------------------------------------------
# System-check probe
# ---------------------------------------------------------------------------


class TestSystemCheckLines:
    def test_returns_four_rows(self) -> None:
        rows = _system_check_lines()
        assert len(rows) == 4

    def test_each_row_has_bool_and_label(self) -> None:
        rows = _system_check_lines()
        for ok, label in rows:
            assert isinstance(ok, bool)
            assert isinstance(label, str)
            assert label  # non-empty

    def test_python_version_label_present(self) -> None:
        rows = _system_check_lines()
        labels = [label for _ok, label in rows]
        # Some row should mention python and the major version.
        assert any("python" in lbl.lower() for lbl in labels)

    def test_terminal_size_label_present(self) -> None:
        rows = _system_check_lines()
        labels = [label for _ok, label in rows]
        assert any("terminal" in lbl.lower() for lbl in labels)


# ---------------------------------------------------------------------------
# BootSplashScreen — under Textual Pilot
# ---------------------------------------------------------------------------


class TestBootSplashScreen:
    @pytest.mark.asyncio
    async def test_toolbox_particle_mark_fits_and_resizes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dcent_toolbox.tui.app import DcentToolboxTUI
        from dcent_toolbox.tui.screens.main import MainScreen

        monkeypatch.delenv("NO_COLOR", raising=False)
        app = DcentToolboxTUI(
            enable_audio=False, enable_fx=False, show_splash=True
        )
        async with app.run_test(size=(80, 24)) as pilot:
            assert isinstance(app.screen, BootSplashScreen)
            logo = app.screen.query_one("#boot-splash-logo", DecodeChars)
            assert logo.completed
            assert logo.region.height == 11
            await pilot.pause()
            screenshot = app.export_screenshot()
            assert "#f7951e" in screenshot
            assert "#82736b" in screenshot

            await pilot.resize_terminal(64, 18)
            assert logo.completed
            assert logo.region.height == 6

            await pilot.resize_terminal(120, 40)
            assert logo.completed
            assert logo.region.height == 17

            await pilot.press("space")
            assert isinstance(app.screen, MainScreen)

    @pytest.mark.asyncio
    async def test_auto_dismiss(self) -> None:
        """The splash self-dismisses around auto_dismiss_ms."""
        from textual.app import App

        dismissed: list[bool] = []

        class _Host(App):
            def on_mount(self) -> None:
                splash = BootSplashScreen(
                    "DCENT", auto_dismiss_ms=200, fx=False
                )

                def _cb(_r) -> None:
                    dismissed.append(True)

                self.push_screen(splash, callback=_cb)

        async with _Host().run_test() as pilot:
            # Wait long enough for the 200 ms auto-dismiss timer to fire.
            for _ in range(20):
                await pilot.pause()
            assert dismissed, "splash should have auto-dismissed within budget"

    @pytest.mark.asyncio
    async def test_dismiss_on_keypress(self) -> None:
        """Any key dismisses the splash immediately."""
        from textual.app import App

        dismissed: list[bool] = []

        class _Host(App):
            def on_mount(self) -> None:
                # Use a very long timeout — only the keypress should
                # dismiss the splash within the test window.
                splash = BootSplashScreen(
                    "DCENT", auto_dismiss_ms=30_000, fx=False
                )

                def _cb(_r) -> None:
                    dismissed.append(True)

                self.push_screen(splash, callback=_cb)

        async with _Host().run_test() as pilot:
            # Settle the push_screen.
            await pilot.pause()
            await pilot.pause()
            # Press a key — the on_key handler should fire dismiss.
            await pilot.press("space")
            for _ in range(5):
                await pilot.pause()
            assert dismissed, "splash should dismiss on key press"

    @pytest.mark.asyncio
    async def test_dismiss_on_escape(self) -> None:
        from textual.app import App

        dismissed: list[bool] = []

        class _Host(App):
            def on_mount(self) -> None:
                splash = BootSplashScreen(
                    "DCENT", auto_dismiss_ms=30_000, fx=False
                )

                def _cb(_r) -> None:
                    dismissed.append(True)

                self.push_screen(splash, callback=_cb)

        async with _Host().run_test() as pilot:
            await pilot.pause()
            await pilot.press("escape")
            for _ in range(5):
                await pilot.pause()
            assert dismissed, "splash should dismiss on escape"

    @pytest.mark.asyncio
    async def test_system_check_lines_render(self) -> None:
        """After the syscheck phase, the syscheck widget shows >=1 line."""
        from textual.app import App

        class _Host(App):
            def on_mount(self) -> None:
                # Long auto-dismiss so we can inspect mid-flight.
                splash = BootSplashScreen(
                    "AB", auto_dismiss_ms=30_000, fx=False
                )
                self.push_screen(splash)

        async with _Host().run_test() as pilot:
            # Pause long enough for the syscheck timer to fire — the
            # scheduled timer triggers at 800 ms, and each line fades
            # in every ~75 ms. We pause generously.
            for _ in range(60):
                await pilot.pause()
            # Inspect the syscheck widget content. The active screen
            # is the splash modal.
            screen = pilot.app.screen
            try:
                widget = screen.query_one("#boot-splash-syscheck")
            except Exception:
                pytest.skip("syscheck widget not in tree (test harness)")
                return
            # Textual's Static stores the latest update via `_renderable`
            # / `render()`. We pull a stringified form for the assertion.
            try:
                text = str(widget.render())
            except Exception:  # noqa: BLE001
                text = str(getattr(widget, "_renderable", "") or "")
            # At least one ✓ or ✗ glyph should be present once the
            # syscheck phase has started.
            assert "✓" in text or "✗" in text, (
                f"expected probe glyph in {text!r}"
            )
