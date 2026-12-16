# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Top-level Textual App for the DCENT_OS Toolbox keygen TUI.

Launched via ``dcent tui``. This module owns the App class, the global
CSS reference (``tui.tcss``) and the F-key bindings. The actual layout
lives in :mod:`dcent_toolbox.tui.screens.main`; FX widgets under
:mod:`dcent_toolbox.tui.fx` provide the bounce-scroller / wave-text /
rainbow effects; audio is owned by :class:`dcent_toolbox.audio.ChiptunePlayer`.

Bindings:

- ``M``   — mute / unmute the chiptune
- ``R``   — trigger an immediate rescan (live source only)
- ``P``   — pause / resume backend polling (live source only)
- ``F10`` — quit
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Optional

from textual.app import App
from textual.binding import Binding

from dcent_toolbox import __version__
from .data import MinerDataSource, MockDataSource
from .screens.main import MainScreen
from .wave4_axe_bindings import AXE_BINDINGS, action_open_axe_wizard
from .wave4_detail_bindings import DETAIL_APP_BINDINGS, DetailKeyAppMixin
from .wave4_fleet_bindings import (
    FLEET_OPS_BINDING,
    app_action_fleet_ops,
)
from .wave4_install_bindings import BINDINGS as INSTALL_BINDINGS
from .bmu_wizard_bindings import BINDINGS as BMU_BINDINGS
from .persona_bindings import (
    PERSONA_BINDINGS as _PERSONA_BINDINGS,
    app_action_open_recovery_wizard,
    app_action_open_space_heater_wizard,
    app_action_open_fleet_onboarding_wizard,
    app_action_open_revert_to_stock_wizard,
    app_action_open_re_session_wizard,
)

_LOG = logging.getLogger(__name__)


def _is_tty_pipe() -> bool:
    """Return True when stdout is NOT a tty (piped/redirected/CI).

    Used to skip the boot splash in non-interactive contexts where the
    animation would either render to nothing or leak control codes into
    logs. Pytest sessions are also detected and treated as non-tty.
    """
    if "pytest" in sys.modules:
        return True
    isatty = getattr(sys.stdout, "isatty", None)
    if not callable(isatty):
        return True
    try:
        return not isatty()
    except Exception:  # noqa: BLE001
        return True


class DcentToolboxTUI(DetailKeyAppMixin, App):
    """The DCENT_OS Toolbox TUI application."""

    TITLE = f"DCENT_TOOLBOX v{__version__}"
    SUB_TITLE = "Bitcoin Mining Hacker Toolbox"

    # CSS_PATH must be a string path relative to this file for Textual.
    CSS_PATH = str(Path(__file__).parent / "tui.tcss")

    BINDINGS = [
        Binding("f10", "quit", "Quit", show=True, priority=True),
        Binding("m", "toggle_mute", "Mute", show=True),
        Binding("b", "toggle_fx", "BG fx", show=True),
        Binding("r", "rescan", "Rescan", show=True),
        Binding("p", "toggle_pause", "Pause", show=True),
        Binding("ctrl+p", "palette", "Palette", show=True, priority=True),
        Binding("f1", "help", "Help", show=False),
        Binding("f4", "focus_devices", "Devices", show=False),
        # Esc closes the OutputPanel split view when nothing else has
        # consumed it. Modals install their own Esc bindings, so this
        # only fires on the main screen.
        Binding("escape", "close_output", "Close output", show=False),
        # F2 → Fleet Ops menu.
        FLEET_OPS_BINDING,
        # F3/F5 were dead `Wallet`/`Mine` no-ops. They now delegate to
        # the active screen: F3 = task launcher ("What do you want to
        # do?"), F5 = fleet matrix, G = fleet map. The screen owns the
        # real handlers; these app-level entries are thin proxies for
        # when a modal has focus.
        Binding("f3", "task_launcher", "Menu", show=False),
        Binding("f5", "fleet_matrix", "Fleet matrix", show=False),
        Binding("g", "fleet_map", "Fleet map", show=False),
        # I → DCENT_OS Install Wizard (delegates to screen).
        # Spliced from wave4_install_bindings so the bindings file is the
        # single source of truth (matches the AXE_BINDINGS /
        # DETAIL_APP_BINDINGS pattern).
        *INSTALL_BINDINGS,
        # Ctrl+N → NAND Backup Wizard (delegates to MainScreen).
        # Screen-scoped binding also defined on MainScreen so the
        # keystroke works whether focus is on the DEVICES table or
        # floating on the app. Read-only on the target.
        Binding("ctrl+n", "nand_backup_wizard", "NAND backup", show=False),
        # Detail page — app-level Shift+Enter fallback. The screen
        # captures it first via its own DetailKeyScreenMixin binding;
        # this fallback handles edge cases (focused modal etc.).
        *DETAIL_APP_BINDINGS,
        # DCENT_axe install — Ctrl+Shift+A only. The legacy Ctrl+I
        # binding was removed because Ctrl+I is ASCII \t and was eating
        # Tab navigation in every modal form.
        *AXE_BINDINGS,
        # Ctrl+B → BmuWizard (firmware/BMU inspection).
        *BMU_BINDINGS,
        # Ctrl+D opens the SD-card wizard. App-level so the binding still
        # resolves when no screen-level handler has focus.
        Binding("ctrl+d", "sdcard_wizard", "SD wiz", show=False),
        # 5 persona wizards.
        *_PERSONA_BINDINGS,
    ]

    def __init__(
        self,
        data_source: MinerDataSource | None = None,
        *,
        seed: int | None = None,
        enable_audio: bool = True,
        enable_fx: bool = True,
        show_splash: bool | None = None,
    ) -> None:
        super().__init__()
        self._data_source: MinerDataSource = (
            data_source or MockDataSource(seed=seed)
        )
        self._enable_audio = enable_audio
        # ``--no-fx`` → start bounce-scroller paused + skip the rainbow-border
        # repaint timer (the two heaviest standing render costs).
        self._enable_fx = enable_fx
        # Whether to show the boot splash. ``None`` = auto-detect from
        # env / tty / enable_fx. ``True`` / ``False`` are explicit
        # overrides from the CLI ``--intro`` / ``--no-intro`` flags.
        if show_splash is None:
            show_splash = self._auto_splash_decision()
        self._show_splash = show_splash
        # Audio player is constructed in on_mount so unit tests that
        # never reach that lifecycle don't drag in numpy/sounddevice.
        self.player = None  # type: Optional[object]

    @staticmethod
    def _auto_splash_decision() -> bool:
        """Decide whether to show the boot splash by default.

        Skip the splash when:
          * ``DCENT_FAST_BOOT=1``
          * stdout is not a tty (CI, piped, redirected, pytest)
        """
        if os.environ.get("DCENT_FAST_BOOT") == "1":
            return False
        if _is_tty_pipe():
            return False
        return True

    def on_mount(self) -> None:
        # Boot splash first (if enabled). The splash auto-dismisses
        # at 1.5 s; any key dismisses earlier. Once it dismisses we
        # push MainScreen.
        if self._show_splash:
            self._push_splash_then_main()
        else:
            self.push_screen(
                MainScreen(self._data_source, enable_fx=self._enable_fx)
            )
        self._start_audio()
        self._start_live_source()

    def _push_splash_then_main(self) -> None:
        """Push :class:`BootSplashScreen`; on dismiss, push MainScreen.

        Wrapped in try/except so a failure to construct the splash
        (e.g. a downstream regression) drops back to the bare MainScreen
        path rather than refusing to launch the TUI at all.
        """
        try:
            from .screens.boot_splash import BootSplashScreen

            splash = BootSplashScreen(fx=self._enable_fx)

            def _after_splash(_result) -> None:
                try:
                    self.push_screen(
                        MainScreen(
                            self._data_source, enable_fx=self._enable_fx
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    _LOG.debug(
                        "push_screen(MainScreen) after splash failed: %s",
                        exc,
                    )

            self.push_screen(splash, callback=_after_splash)
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("BootSplashScreen failed; skipping: %s", exc)
            self.push_screen(
                MainScreen(self._data_source, enable_fx=self._enable_fx)
            )

    # ------------------------------------------------------------------
    # Live data source lifecycle (no-op for MockDataSource)
    # ------------------------------------------------------------------
    def _start_live_source(self) -> None:
        starter = getattr(self._data_source, "start", None)
        if not callable(starter):
            return
        try:
            starter()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("LiveMinerDataSource.start failed: %s", exc)

    # ------------------------------------------------------------------
    # Audio lifecycle
    # ------------------------------------------------------------------
    def _start_audio(self) -> None:
        """Construct + start the ChiptunePlayer.

        Wrapped so a missing optional dependency (numpy/sounddevice not
        installed, no audio device, ``NO_AUDIO=1``, etc.) downgrades
        gracefully to silent. The player itself never raises during
        construction — see ChiptunePlayer's design — but the import is
        guarded too because numpy lives in the core deps and we still
        want the TUI to boot if it somehow isn't importable.
        """
        if not self._enable_audio:
            return
        try:
            from dcent_toolbox.audio import ChiptunePlayer
            from dcent_toolbox.audio.compose import asset_path
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("ChiptunePlayer unavailable: %s", exc)
            return
        try:
            self.player = ChiptunePlayer(asset_path=asset_path())
            self.player.start()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("ChiptunePlayer failed to start: %s", exc)
            self.player = None

    def on_unmount(self) -> None:
        self._stop_audio()
        self._stop_live_source()

    def _stop_audio(self) -> None:
        player = self.player
        self.player = None
        if player is not None:
            try:
                player.stop()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("ChiptunePlayer stop suppressed: %s", exc)

    def _stop_live_source(self) -> None:
        closer = getattr(self._data_source, "aclose", None)
        if not callable(closer):
            return
        # py3.12+: ``asyncio.get_event_loop()`` raises RuntimeError when
        # no loop is running, and on teardown the Textual loop is gone
        # anyway so a fire-and-forget task would never tick. Prefer the
        # running loop if one is up; otherwise do ONE bounded synchronous
        # flush so the httpx client / persistent SSH session close and
        # quit can't hang.
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("LiveMinerDataSource.aclose suppressed: %s", exc)
            return
        try:
            if loop is not None:
                loop.create_task(closer())
            else:
                async def _bounded_close() -> None:
                    await asyncio.wait_for(closer(), timeout=2.0)

                asyncio.run(_bounded_close())
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("LiveMinerDataSource.aclose suppressed: %s", exc)

    # ----- actions ---------------------------------------------------

    def action_quit(self) -> None:  # type: ignore[override]
        """Override quit to make sure the audio thread stops cleanly."""
        self._stop_audio()
        self.exit()

    def action_toggle_mute(self) -> None:
        """Flip the mute state on the running chiptune player."""
        player = self.player
        if player is None:
            return
        try:
            player.toggle_mute()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("ChiptunePlayer toggle_mute suppressed: %s", exc)

    def action_toggle_fx(self) -> None:
        """B: pause/resume the heavy background FX (delegates to screen)."""
        screen = self.screen
        action = getattr(screen, "action_toggle_fx", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_toggle_fx suppressed: %s", exc)

    def action_rescan(self) -> None:
        """Trigger a rescan on the live data source (no-op for mock)."""
        rescan = getattr(self._data_source, "rescan", None)
        if not callable(rescan):
            return
        try:
            rescan()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("LiveMinerDataSource.rescan suppressed: %s", exc)

    def action_toggle_pause(self) -> None:
        """Toggle poll pause on the live data source (no-op for mock)."""
        toggle = getattr(self._data_source, "toggle_pause", None)
        if not callable(toggle):
            return
        try:
            toggle()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("LiveMinerDataSource.toggle_pause suppressed: %s", exc)

    def action_noop(self) -> None:
        """Placeholder for not-yet-wired F-keys (F3/F5)."""
        pass

    # ----- wave-4 actions (delegated to the active screen) -----------

    def action_install_wizard(self) -> None:
        """I: open the DCENT_OS install wizard (delegates to MainScreen)."""
        screen = self.screen
        action = getattr(screen, "action_install_wizard", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_install_wizard suppressed: %s", exc)

    def action_nand_backup_wizard(self) -> None:
        """Ctrl+N: open the NAND Backup Wizard (delegates to MainScreen)."""
        screen = self.screen
        action = getattr(screen, "action_nand_backup_wizard", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_nand_backup_wizard suppressed: %s", exc)

    def action_sdcard_wizard(self) -> None:
        """Ctrl+D: open the SD-card wizard (delegates to MainScreen)."""
        screen = self.screen
        action = getattr(screen, "action_sdcard_wizard", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_sdcard_wizard suppressed: %s", exc)

    def action_open_axe_wizard(self) -> None:
        """Ctrl+Shift+A: open the DCENT_axe install wizard."""
        action_open_axe_wizard(self)

    def action_bmu_wizard(self) -> None:
        """Ctrl+B: open the BMU Wizard (delegates to MainScreen)."""
        screen = self.screen
        action = getattr(screen, "action_bmu_wizard", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_bmu_wizard suppressed: %s", exc)

    def action_fleet_ops(self) -> None:
        """F2: open the Fleet Ops menu (delegates to MainScreen)."""
        app_action_fleet_ops(self)

    def _delegate_to_screen(self, action_name: str) -> None:
        """Call ``action_<name>`` on the active screen if it exists."""
        screen = self.screen
        action = getattr(screen, action_name, None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("%s suppressed: %s", action_name, exc)

    def action_fleet_map(self) -> None:
        """G: open the live fleet MAP (delegates to MainScreen)."""
        self._delegate_to_screen("action_fleet_map")

    def action_fleet_matrix(self) -> None:
        """F5: open the fleet MATRIX (delegates to MainScreen)."""
        self._delegate_to_screen("action_fleet_matrix")

    def action_task_launcher(self) -> None:
        """F3: open the task launcher (delegates to MainScreen)."""
        self._delegate_to_screen("action_task_launcher")

    def action_quick_find(self) -> None:
        """`/`: quick-find on the DEVICES table (delegates to MainScreen)."""
        self._delegate_to_screen("action_quick_find")

    # ----- persona wizards -------------------------------------------

    def action_open_recovery_wizard(self) -> None:
        """Ctrl+R — open the Recovery Wizard (delegates to MainScreen)."""
        app_action_open_recovery_wizard(self)

    def action_open_space_heater_wizard(self) -> None:
        """Ctrl+H — open the Space Heater Wizard."""
        app_action_open_space_heater_wizard(self)

    def action_open_fleet_onboarding_wizard(self) -> None:
        """Ctrl+F — open the Fleet Onboarding Wizard."""
        app_action_open_fleet_onboarding_wizard(self)

    def action_open_revert_to_stock_wizard(self) -> None:
        """Ctrl+Shift+B — open the Revert-to-Stock Wizard."""
        app_action_open_revert_to_stock_wizard(self)

    def action_open_re_session_wizard(self) -> None:
        """Ctrl+E — open the RE Session Wizard."""
        app_action_open_re_session_wizard(self)

    # ----- command surface actions -----------------------------------

    def action_palette(self) -> None:
        """Ctrl+P: open the fuzzy command palette."""
        screen = self.screen
        opener = getattr(screen, "open_command_palette", None)
        if callable(opener):
            try:
                opener()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("open_command_palette suppressed: %s", exc)

    def action_help(self) -> None:
        """F1: open the help modal."""
        screen = self.screen
        action = getattr(screen, "action_help", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_help suppressed: %s", exc)

    def action_focus_devices(self) -> None:
        """F4: focus the DEVICES table on the main screen."""
        screen = self.screen
        action = getattr(screen, "action_focus_devices", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_focus_devices suppressed: %s", exc)

    def action_close_output(self) -> None:
        """Esc: close the OutputPanel split view if it's open."""
        screen = self.screen
        action = getattr(screen, "action_close_output", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_close_output suppressed: %s", exc)


def run(
    *,
    use_mock: bool = False,
    seed: int | None = None,
    scan_range: str | None = None,
    targets: tuple[str, ...] | list[str] | None = None,
    poll_interval_s: float | None = None,
    enable_net_stats: bool = True,
    auto_scan: bool = False,
    enable_fx: bool = True,
    show_splash: bool | None = None,
) -> int:
    """Entry point used by the ``dcent tui`` CLI command.

    Constructs either :class:`MockDataSource` (``use_mock=True``) or
    :class:`LiveMinerDataSource` (default) and runs the app.

    ``auto_scan`` — when False (default) the live source does not scan
    the network on launch; the operator presses ``R``. A ``--targets``
    list always populates immediately regardless.

    ``enable_fx`` — when False, start the bounce-scroller paused and
    skip the rainbow-border repaint timer (``dcent tui --no-fx``).

    ``show_splash`` — three-state. ``True`` forces the 1.5 s boot
    splash; ``False`` skips it; ``None`` (default) auto-detects
    (skip when ``DCENT_FAST_BOOT=1``, when stdout is not a tty, or
    in pytest). ``--no-fx`` also implies skip.
    """
    if use_mock:
        data_source = MockDataSource(seed=seed)
    else:
        # Local import to avoid pulling httpx at import time for tests
        # that only exercise the mock path.
        from dcent_toolbox.tui.sources.live import (
            LiveMinerDataSource,
            DEFAULT_POLL_INTERVAL_S,
        )
        data_source = LiveMinerDataSource(
            scan_range=scan_range,
            targets=tuple(targets or ()),
            poll_interval_s=(
                poll_interval_s
                if poll_interval_s is not None
                else DEFAULT_POLL_INTERVAL_S
            ),
            enable_net_stats=enable_net_stats,
            auto_scan=auto_scan,
        )
    # ``--no-fx`` always implies splash off — the splash is half-FX
    # anyway, and the operator asked for a lighter render.
    if not enable_fx and show_splash is None:
        show_splash = False
    # NO_COLOR / DCENT_TUI_PALETTE activation seam (C3-PAL resolver,
    # coordinator-wired at launch-time). Default truecolor path is
    # pixel-identical (CSS_PATH untouched); only NO_COLOR / a degraded
    # terminal swaps to the curated ansi16/mono stylesheet. Fail-soft:
    # a palette hiccup must never block the TUI from launching.
    #
    # The NO_COLOR override + ``apply_color_system_env`` mutate
    # *class-level* / process-level state. Snapshot it here and restore
    # in ``finally`` so a second in-process ``run()`` (or a test) after
    # a NO_COLOR launch does not inherit the degraded stylesheet — the
    # running app keeps its resolved CSS (captured at construction); only
    # the leaked class/env state is rolled back.
    _css_snapshot = DcentToolboxTUI.CSS
    _csspath_snapshot = DcentToolboxTUI.CSS_PATH
    _tcs_snapshot = os.environ.get("TEXTUAL_COLOR_SYSTEM")
    try:
        from dcent_toolbox.tui import palette as _palette

        _mode = _palette.apply_color_system_env()
        if _mode != "truecolor":
            _tcss_src = Path(__file__).with_name("tui.tcss").read_text(
                "utf-8"
            )
            DcentToolboxTUI.CSS = _palette.build_tcss(_tcss_src, _mode)
            DcentToolboxTUI.CSS_PATH = None
    except Exception as _exc:  # noqa: BLE001 — palette fallback never blocks launch
        _LOG.debug("palette NO_COLOR seam skipped: %s", _exc)
    app = DcentToolboxTUI(
        data_source=data_source,
        enable_fx=enable_fx,
        show_splash=show_splash,
    )
    try:
        app.run()
        return 0
    finally:
        # Roll back the class/env palette state so the NO_COLOR override
        # never bleeds into a later in-process run()/test.
        DcentToolboxTUI.CSS = _css_snapshot
        DcentToolboxTUI.CSS_PATH = _csspath_snapshot
        if _tcs_snapshot is None:
            os.environ.pop("TEXTUAL_COLOR_SYSTEM", None)
        else:
            os.environ["TEXTUAL_COLOR_SYSTEM"] = _tcs_snapshot


async def check_classic_release(release: Path) -> dict:
    """Exercise the normal SD wizard and review a Classic ZIP with no disk operations."""
    from textual.widgets import Button, Input

    from dcent_toolbox.core.amlogic_native_sd import TARGET
    from .widgets.arg_prompt import ArgPromptModal
    from .widgets.sdcard_wizard import BOARDS, STEP_PAYLOAD, SdCardWizard

    app = DcentToolboxTUI(seed=0, enable_audio=False, enable_fx=False, show_splash=False)
    async with app.run_test(size=(130, 48)) as pilot:
        await pilot.press("ctrl+d")
        wizard = app.screen
        if not isinstance(wizard, SdCardWizard):
            raise RuntimeError("The SD-card wizard did not open.")
        index = next(i for i, board in enumerate(BOARDS) if board.key == TARGET)
        shortcuts = ["down"] * index if 0 < index <= len(BOARDS) // 2 else ["up"] * (len(BOARDS) - index)
        await pilot.press(*shortcuts, "enter", "enter")
        await pilot.pause()
        if wizard.step_key != STEP_PAYLOAD or not isinstance(app.screen, ArgPromptModal):
            raise RuntimeError("The Classic release picker did not open.")
        app.screen.query_one("#arg-native_image", Input).value = str(release)
        app.screen.query_one("#arg-prompt-submit", Button).press()
        await pilot.pause()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        outcome = wizard.state.build_result
        if outcome is None:
            raise RuntimeError("The Classic release review returned no result.")
        if not outcome.ok:
            raise ValueError(outcome.error or outcome.summary)
        media = wizard.state.native_media
        return {key: media[key] for key in (
            "state", "board_target", "version", "image_sha256", "image_bytes",
            "release_authentication_verified", "source_archive", "device_contact",
            "physical_boot_witnessed",
        )}


__all__ = ["DcentToolboxTUI", "check_classic_release", "run"]
