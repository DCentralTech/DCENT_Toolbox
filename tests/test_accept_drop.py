"""THE DROP — accepted-share flash + kind-aware LogLine + wired pipeline.

Vibe Wave V1 / Agent C1-DROP. Covers:

* ``data.LogLine.render()`` is kind-aware Rich ``Text``; the accepted
  line carries the non-color ``▲`` status glyph (folded V1-D a11y);
  ``render_plain()`` stays a glyph-free ``str`` for non-TUI callers;
  existing ``info`` callers see no behaviour change.
* ``fx.accept_flash.AcceptFlash`` is an event-driven **one-shot** (never
  always-on), is a complete **no-op under ``fx=False``** (``--no-fx``),
  and **never leaks a timer** (stopped at end-of-ramp + on_unmount).
* ``cli/commands/fleet.py`` ``on_accepted_share`` is no longer hard-wired
  ``None`` — the host app builds a real hook that invokes the flash +
  the chiptune sting (defensively imported per the C4-AUD contract).
* The main screen mounts the flash and fires THE DROP from the
  live-output poll on a newly-accepted line.
* The min-terminal-size guard triggers below ~72x20.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.data import (
    LogLine,
    MockDataSource,
    _kind_is_accepted,
)
from dcent_toolbox.tui.fx.accept_flash import (
    AcceptFlash,
    TICK_INTERVAL_S,
    _RAMP,
    flash_frame,
)

textual = pytest.importorskip("textual")
from rich.text import Text  # noqa: E402


# ---------------------------------------------------------------------------
# LogLine.render() — kind-aware + non-color glyph
# ---------------------------------------------------------------------------


class TestLogLineRenderKindAware:
    def test_render_returns_rich_text_not_str(self) -> None:
        ll = LogLine(timestamp="[12:00:00]", text="mining...", kind="info")
        r = ll.render()
        assert isinstance(r, Text)
        assert not isinstance(r, str)

    def test_accepted_kind_is_magenta_and_has_triangle_glyph(self) -> None:
        ll = LogLine(
            timestamp="[12:00:00]", text="accepted share #43", kind="accepted"
        )
        r = ll.render()
        # Non-color status signal — the ▲ token is no longer discarded.
        assert "▲" in r.plain
        # Bright-magenta keygen accent somewhere in the styled spans.
        styles = " ".join(str(s.style) for s in r.spans)
        assert "#ff2bd6" in styles

    def test_accepted_detected_from_text_even_when_kind_info(self) -> None:
        # The mock big_accept / pool_ack generators emit ▲ ACCEPTED ▲
        # text but leave kind="info" — the ▲ token used to be discarded.
        ll = LogLine(
            timestamp="[12:00:00]",
            text="▲ ACCEPTED ▲ +0.0000123 BTC",
            kind="info",
        )
        assert ll.is_accepted is True
        assert "▲" in ll.render().plain

    def test_accepted_glyph_is_not_doubled(self) -> None:
        # Leading ▲ in the source must not become "▲ ▲ ACCEPTED".
        ll = LogLine(
            timestamp="[t]", text="▲ ACCEPTED ▲ +x", kind="info"
        )
        assert ll.render().plain == "[t] ▲ ACCEPTED ▲ +x"

    def test_plain_accepted_text_gets_glyph_prefix(self) -> None:
        ll = LogLine(timestamp="[t]", text="accepted share #1", kind="info")
        assert ll.render().plain == "[t] ▲ accepted share #1"

    def test_error_kind_is_red(self) -> None:
        ll = LogLine(timestamp="[t]", text="scan failed", kind="error")
        r = ll.render()
        assert "▲" not in r.plain
        assert "red" in " ".join(str(s.style) for s in r.spans)

    def test_info_kind_unchanged_no_glyph(self) -> None:
        ll = LogLine(
            timestamp="[12:00:01]", text="hashing nonce=0xdead", kind="info"
        )
        r = ll.render()
        assert "▲" not in r.plain
        # Plain text content is exactly the old flat string.
        assert r.plain == "[12:00:01] hashing nonce=0xdead"

    def test_render_plain_is_str_and_glyph_free(self) -> None:
        ll = LogLine(
            timestamp="[t]", text="accepted share #9", kind="accepted"
        )
        rp = ll.render_plain()
        assert isinstance(rp, str)
        assert "▲" not in rp
        assert rp == "[t] accepted share #9"

    def test_kind_is_accepted_helper(self) -> None:
        assert _kind_is_accepted("accepted", "anything") is True
        assert _kind_is_accepted("info", "▲ ACCEPTED ▲") is True
        assert _kind_is_accepted("info", "accepted share #1") is True
        assert _kind_is_accepted("info", "hashing nonce") is False
        assert _kind_is_accepted("error", "scan failed") is False

    def test_mock_source_lines_render_without_error(self) -> None:
        # Every starter + ticked mock line must render to Text cleanly.
        ds = MockDataSource(seed=7)
        for _ in range(40):
            ds.tick_log()
        for line in ds.log_lines():
            r = line.render()
            assert isinstance(r, Text)


# ---------------------------------------------------------------------------
# AcceptFlash — one-shot, --no-fx no-op, no timer leak
# ---------------------------------------------------------------------------


class TestAcceptFlashOneShot:
    def test_idle_is_invisible_and_no_timer(self) -> None:
        fx = AcceptFlash(fx=True)
        # Constructed but never flashed → no timer, not flashing.
        assert fx.is_flashing is False
        assert fx._timer is None
        assert fx.flash_count == 0

    def test_flash_is_event_driven_one_shot(self) -> None:
        fx = AcceptFlash(fx=True)
        fx.flash()
        assert fx.is_flashing is True
        assert fx.flash_count == 1
        # Drive the ramp to completion (off-app stepper).
        for _ in range(len(_RAMP) + 1):
            fx._advance()
        # One-shot: after the ramp it idles invisible again, NOT looping.
        assert fx.is_flashing is False
        assert fx._timer is None

    def test_ramp_has_finite_length_and_bounded_duration(self) -> None:
        # ~500 ms contract: len(_RAMP) * TICK ≈ 0.5 s, and the ramp is
        # finite (never an always-on effect).
        total = len(_RAMP) * TICK_INTERVAL_S
        assert 0.3 <= total <= 0.8
        assert len(_RAMP) >= 4

    def test_reflash_restarts_not_queues(self) -> None:
        fx = AcceptFlash(fx=True)
        fx.flash()
        fx._advance()
        fx._advance()
        mid = fx._step
        assert mid is not None and mid >= 2
        fx.flash()  # a burst of accepted shares re-arms the hit
        assert fx._step == 0
        assert fx.flash_count == 2

    def test_no_fx_flash_is_complete_noop(self) -> None:
        fx = AcceptFlash(fx=False)
        fx.flash()
        # No timer, no animation, no ramp — the colour/glyph half lives
        # in LogLine.render and still works with FX stripped.
        assert fx.is_flashing is False
        assert fx.flash_count == 0
        assert fx._timer is None

    def test_off_app_flash_does_not_leak_timer_coroutine(
        self, recwarn: pytest.WarningsRecorder
    ) -> None:
        # Static.set_interval constructs a Timer coroutine *before* it
        # raises off-app; _ensure_timer must not call it off-app.
        fx = AcceptFlash(fx=True)
        fx.flash()
        assert fx._timer is None  # never scheduled off-app
        leaked = [
            w for w in recwarn.list
            if issubclass(w.category, RuntimeWarning)
            and "never awaited" in str(w.message)
        ]
        assert not leaked, f"timer coroutine leaked: {leaked}"

    def test_flash_frame_pure_render(self) -> None:
        # In-ramp → non-empty styled bar; out-of-range → invisible.
        f0 = flash_frame(0, 40)
        assert len(f0.plain) == 40
        assert f0.plain.strip("▀") == ""
        assert flash_frame(-1, 40).plain == ""
        assert flash_frame(len(_RAMP), 40).plain == ""
        assert flash_frame(0, 0).plain == ""


class TestAcceptFlashPilot:
    @pytest.mark.asyncio
    async def test_mounts_and_flashes_under_run_test(self) -> None:
        from textual.app import App

        class _Host(App):
            def on_mount(self) -> None:
                self._flash = AcceptFlash(fx=True, id="t-flash")
                self.mount(self._flash)

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            flash = app.query_one("#t-flash", AcceptFlash)
            flash.flash()
            assert flash.is_flashing is True
            assert flash._timer is not None  # scheduled when running
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_unmount_stops_timer_no_leak(self) -> None:
        from textual.app import App

        class _Host(App):
            def on_mount(self) -> None:
                self._flash = AcceptFlash(fx=True, id="t-flash")
                self.mount(self._flash)

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            flash = app.query_one("#t-flash", AcceptFlash)
            flash.flash()
            await pilot.pause()
        # After the app exits, on_unmount fired → timer cleared.
        assert flash._timer is None


# ---------------------------------------------------------------------------
# fleet.py — on_accepted_share is wired (no longer hard-None)
# ---------------------------------------------------------------------------


class TestFleetPipelineWired:
    def test_trigger_sting_helper_is_defensive_and_never_raises(self) -> None:
        from dcent_toolbox.cli.commands.fleet import (
            _trigger_accepted_share_sting,
        )

        # C4-AUD's trigger_sting may not exist yet on this branch — the
        # helper must swallow ImportError and any runtime error.
        _trigger_accepted_share_sting()  # must not raise

    def _drive_launch(self, *, wants_accept_drop: bool):
        """Run ``_launch_fleet_screen`` with ``App.run`` stubbed to just
        invoke ``on_mount`` once (no real terminal), and a screen factory
        that is a real Textual ``Screen`` recording the hook it got.

        Returns ``(captured_hook, host_app)``.
        """
        import asyncio
        import dcent_toolbox.cli.commands.fleet as fl
        from rich.console import Console
        import textual.app as _ta
        from textual.screen import Screen

        captured: dict = {}
        holder: dict = {}

        class _StubScreen(Screen):
            pass

        def _factory(hook):
            captured["hook"] = hook
            return _StubScreen()

        orig_run = _ta.App.run

        def _fake_run(self):  # noqa: ANN001
            holder["app"] = self
            # Drive the lifecycle minimally — on_mount builds the hook,
            # pushes the screen, and (best-effort) mounts the flash.
            self.on_mount()

        # Textual's `push_screen` (reached via `on_mount`) constructs an
        # `asyncio.Future()`, which needs a *current* event loop. A prior
        # test that ran a bare `asyncio.run(...)` (e.g.
        # test_install_executor_transport) calls `set_event_loop(None)` on
        # teardown, leaving NO current loop — so this non-asyncio test would
        # raise "no current event loop" purely from suite ordering. Ensure a
        # current loop exists for the drive, then restore the prior state so
        # we don't leak one ourselves.
        try:
            prev_loop = asyncio.get_event_loop()
        except RuntimeError:
            prev_loop = None
        drive_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(drive_loop)
        try:
            _ta.App.run = _fake_run  # type: ignore[assignment]
            fl._launch_fleet_screen(
                _factory,
                MockDataSource(seed=1),
                enable_fx=False,
                console=Console(),
                wants_accept_drop=wants_accept_drop,
            )
        finally:
            _ta.App.run = orig_run  # type: ignore[assignment]
            drive_loop.close()
            asyncio.set_event_loop(prev_loop)

        return captured.get("hook", "MISSING"), holder.get("app")

    def test_launch_fleet_screen_host_app_builds_real_hook(self) -> None:
        # THE DROP wiring: with wants_accept_drop=True the host app must
        # pass a real callable hook into the screen factory (NOT None —
        # the bug was "hard-wired None at both ends").
        hook, app = self._drive_launch(wants_accept_drop=True)
        assert hook is not None
        assert hook != "MISSING"
        assert callable(hook)
        # Invoking it must be exception-safe (fire-and-forget): it routes
        # to the host app's on_accepted_share → flash + sting, neither of
        # which may raise even with no audio / no flash mounted.
        hook(LogLine(timestamp="[t]", text="accepted share", kind="accepted"))
        # The host app's hook is the bound on_accepted_share method.
        assert app is not None
        assert app.on_accepted_share is not None
        # Direct call is also exception-safe.
        app.on_accepted_share(
            LogLine(timestamp="[t]", text="▲ ACCEPTED ▲", kind="info")
        )

    def test_matrix_factory_gets_none_hook(self) -> None:
        # run_matrix passes wants_accept_drop=False → hook is None
        # (FleetMatrixScreen has no on_accepted_share parameter).
        hook, _app = self._drive_launch(wants_accept_drop=False)
        assert hook is None


# ---------------------------------------------------------------------------
# main.py — mounts the flash + fires THE DROP from the log poll +
# min-terminal-size guard
# ---------------------------------------------------------------------------


class TestMainScreenDrop:
    @pytest.mark.asyncio
    async def test_main_screen_mounts_accept_flash(self) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(MainScreen(MockDataSource(seed=3)))

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            scr = app.screen
            assert scr._accept_flash is not None
            assert isinstance(scr._accept_flash, AcceptFlash)

    @pytest.mark.asyncio
    async def test_log_poll_fires_drop_on_new_accepted_line(self) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(MainScreen(MockDataSource(seed=5)))

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            scr = app.screen
            # Seed the cursor so the buffer's starter lines don't count.
            scr._last_seen_log_text = scr._data.log_lines()[-1].text
            # Inject an explicit accepted line into the mock buffer.
            scr._data._log.append(
                LogLine(
                    timestamp="[00:00:00]",
                    text="accepted share #999",
                    kind="accepted",
                )
            )
            fired = scr._drain_accepted_drop()
            assert fired == 1
            # The flash actually armed (FX on by default).
            assert scr._accept_flash.flash_count == 1
            # Cursor advanced → the same line does NOT re-fire.
            assert scr._drain_accepted_drop() == 0
            assert scr._accept_flash.flash_count == 1
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_no_fx_main_screen_flash_is_noop_but_glyph_persists(
        self,
    ) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(
                    MainScreen(MockDataSource(seed=2), enable_fx=False)
                )

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            scr = app.screen
            scr._last_seen_log_text = scr._data.log_lines()[-1].text
            line = LogLine(
                timestamp="[t]", text="▲ ACCEPTED ▲ +x", kind="info"
            )
            scr._data._log.append(line)
            fired = scr._drain_accepted_drop()
            assert fired == 1
            # --no-fx: the flash widget is a no-op (count stays 0)...
            assert scr._accept_flash.flash_count == 0
            # ...but the accepted-share colour + ▲ glyph still render
            # (FX additive, never load-bearing — a11y signal persists).
            assert "▲" in line.render().plain
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_min_size_guard_triggers_when_terminal_too_small(
        self,
    ) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(MainScreen(MockDataSource(seed=4)))

        app = _Host()
        async with app.run_test(size=(60, 18)) as pilot:
            await pilot.pause()
            scr = app.screen
            assert scr._is_terminal_too_small() is True
            scr._apply_size_guard()
            assert scr._size_guard is not None
            # Guard shows a clear, non-clipped resize message. The keygen
            # theme renders the header uppercase + `░▒▓`-wrapped
            # (`░▒▓ TERMINAL TOO SMALL ▓▒░`), so match case-insensitively.
            content = str(scr._size_guard.render())
            assert "terminal too small" in content.lower()
            assert "72x20" in content
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_min_size_guard_hidden_when_terminal_ok(self) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(MainScreen(MockDataSource(seed=6)))

        app = _Host()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            scr = app.screen
            assert scr._is_terminal_too_small() is False
            scr._apply_size_guard()
            assert str(scr._size_guard.styles.display) == "none"
            await pilot.pause()

    @pytest.mark.asyncio
    async def test_fleet_hashrate_feed_is_safe(self) -> None:
        from textual.app import App
        from dcent_toolbox.tui.screens.main import MainScreen

        class _Host(App):
            def on_mount(self) -> None:
                self.push_screen(MainScreen(MockDataSource(seed=8)))

        app = _Host()
        async with app.run_test() as pilot:
            await pilot.pause()
            scr = app.screen
            hr = scr._fleet_hashrate_ths()
            assert hr is None or isinstance(hr, float)
            await pilot.pause()
