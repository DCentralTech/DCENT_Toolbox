# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Boot splash screen — 1.5 s keygen-style intro.

Renders the LOGO via the :class:`DecodeChars` rolling-cipher reveal
(~800 ms), fades in four system-check lines (~300 ms), then a final
typewriter scene-voice presents-line with a rainbow-driven underline
(~400 ms). Any key dismisses immediately; otherwise it auto-dismisses
at the configured budget.

The flickering :class:`GroupTag` release-group sigil renders directly
under the decoded LOGO: the scene crew tag was built + tested earlier
but mounted in zero screens. ``--no-fx`` keeps it static
(no flicker timer), exactly like the rest of the splash.

Lifecycle phases (timed off ``on_mount``):

* ``0  - 800 ms``  — :class:`DecodeChars` materialises the LOGO out of
  the cipher stream. The widget posts ``DecodeComplete`` when every
  character has locked in.
* ``800 - 1100 ms`` — four system-check lines fade in one at a time
  (~75 ms apart). Each is prefixed with green ``✓`` or red ``✗`` based
  on the live probe result (Python version, terminal size, audio
  engine, transport layers).
* ``1100 - 1500 ms`` — typewriter renders the scene-voice presents-line
  ``DCENTRAL presents :: DCENT_TOOLBOX`` one character per ~25 ms; the
  underline is a thin rainbow bar driven by :class:`RainbowHueTicker`
  shared with the main screen. (Per the locked operator decision this
  replaces the old enterprise-onboarding "WELCOME TO …" string with the
  ``dcent.nfo`` presents-line idiom; the 1.5 s budget is unchanged —
  only the text differs.)

After ``auto_dismiss_ms`` (default 1500), the screen calls
``self.dismiss(None)``. The caller is expected to push the next screen
(MainScreen) in its ``on_screen_resume`` / continuation handler.
"""

from __future__ import annotations

import logging
import shutil
import sys
from typing import List, Optional

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Center, Vertical
from textual.geometry import Size
from textual.screen import ModalScreen
from textual.widgets import Static

from ..assets.splash_logo import particle_splash_logo
from ..fx.decode_chars import DecodeChars, DecodeComplete
from ..fx.rainbow_border import RainbowHueTicker, render_rainbow
from ..widgets.group_tag import GroupTag


_LOG = logging.getLogger(__name__)


# Default budget — 1.5 s total. Per the gentle-vibe contract, do NOT
# raise this. Any key dismisses immediately if the operator wants
# to skip ahead.
DEFAULT_AUTO_DISMISS_MS: int = 1500

# Phase boundaries (ms) inside the budget window.
_PHASE_DECODE_END_MS: int = 800
_PHASE_SYSCHECK_END_MS: int = 1100
_PHASE_TYPEWRITER_END_MS: int = 1500

# System-check rendering cadence (one line every ~75 ms).
_SYSCHECK_FADE_INTERVAL_S: float = 0.075

# Typewriter cadence — about 25 ms per character on the welcome line.
_TYPEWRITER_INTERVAL_S: float = 0.025

# Rainbow underline tick — re-renders the underline bar at ~10 Hz.
_RAINBOW_TICK_S: float = 0.1


# Scene-voice presents-line: the canonical release-group `presents`
# idiom mirrored from `dcent.nfo:14`
# ("D C E N T R A L  p r e s e n t s  ::  DCENT_TOOLBOX  ::  KEYGEN / 0")
# — collapsed to its un-letter-spaced form so it stays a single
# typewriter line and the 1.5 s splash budget is unchanged (only the
# text differs; the underline machinery + ~25 ms/char cadence below
# already adapt to any length).
_WELCOME_TEXT: str = "DCENTRAL presents :: DCENT_TOOLBOX"
_WELCOME_UNDERLINE: str = "═" * len(_WELCOME_TEXT)


def _logo_for_size(size: Size) -> str:
    # Leave room for padding, the group tag, four checks, the welcome,
    # the underline, and their margins when fully revealed.
    return particle_splash_logo(size.width - 6, size.height - 12)


def _system_check_lines() -> List[tuple[bool, str]]:
    """Run four cheap probes; return [(ok, label), ...].

    All four probes are local-only and safe to run synchronously. They
    are cosmetic — failures don't block the splash. The whole list is
    rebuilt every time the screen mounts so reuses pick up the current
    environment.
    """
    rows: List[tuple[bool, str]] = []

    # 1. Python version
    py = sys.version_info
    py_label = f"python {py.major}.{py.minor}.{py.micro}"
    py_ok = py >= (3, 9)
    rows.append((py_ok, py_label))

    # 2. Terminal size
    try:
        size = shutil.get_terminal_size((80, 24))
        size_label = f"terminal {size.columns}x{size.lines}"
        size_ok = size.columns >= 80 and size.lines >= 24
    except Exception:  # noqa: BLE001
        size_label = "terminal size unknown"
        size_ok = False
    rows.append((size_ok, size_label))

    # 3. Audio engine — successful only if numpy + sounddevice import
    # AND audio isn't disabled. Use the SAME truthiness rule the player
    # uses (any non-empty NO_AUDIO/DCENT_NO_AUDIO except "0"/"false"
    # mutes, plus the --no-audio process latch) so the splash's
    # "audio engine ready" line can never disagree with the player.
    audio_label = "audio engine"
    try:
        from dcent_toolbox.audio.player import (
            _env_disables_audio,
            is_process_muted,
        )
        if _env_disables_audio() or is_process_muted():
            audio_ok = False
            audio_label = "audio muted (env)"
        else:
            import numpy  # noqa: F401
            import sounddevice  # noqa: F401
            audio_ok = True
            audio_label = "audio engine ready"
    except Exception:  # noqa: BLE001
        audio_ok = False
        audio_label = "audio engine n/a"
    rows.append((audio_ok, audio_label))

    # 4. Transport layers — httpx is core; paramiko is optional.
    transport_label = "transport layers"
    try:
        import httpx  # noqa: F401
        transport_ok = True
        # Best-effort: paramiko is optional.
        try:
            import paramiko  # noqa: F401
            transport_label = "transport http+ssh"
        except Exception:  # noqa: BLE001
            transport_label = "transport http only"
    except Exception:  # noqa: BLE001
        transport_ok = False
        transport_label = "transport unavailable"
    rows.append((transport_ok, transport_label))
    return rows


class BootSplashScreen(ModalScreen[None]):
    """1.5-second keygen boot splash; any key or timer dismisses.

    Parameters
    ----------
    logo_text
        Optional override for the responsive D-Central particle mark.
        Rich markup is preserved through to the final reveal.
    auto_dismiss_ms
        Hard ceiling for the splash; the screen self-dismisses at this
        time. Defaults to 1.5 s. Do not raise — gentle-vibe contract.
    """

    BINDINGS = [
        # Any key dismisses immediately. We could enumerate every
        # plausible key but Textual gives us "any" through the
        # on_key handler — these bindings cover the common
        # navigation keys so the binding indicator hints at it too.
        Binding("escape", "dismiss(None)", "Skip", show=False),
        Binding("enter", "dismiss(None)", "Skip", show=False),
        Binding("space", "dismiss(None)", "Skip", show=False),
    ]

    DEFAULT_CSS = """
    BootSplashScreen {
        align: center middle;
        background: #04060a;
    }
    #boot-splash-root {
        width: auto;
        height: auto;
        padding: 1 3;
        background: #04060a;
    }
    #boot-splash-logo {
        color: #39ff14;
        text-style: bold;
        margin-bottom: 1;
    }
    #boot-splash-grouptag {
        width: auto;
        height: 1;
        margin-bottom: 1;
    }
    #boot-splash-syscheck {
        height: auto;
        width: auto;
        color: #e8fffb;
    }
    #boot-splash-welcome {
        height: 1;
        width: auto;
        color: #1ff0ff;
        text-style: bold;
        margin-top: 1;
    }
    #boot-splash-underline {
        height: 1;
        width: auto;
    }
    """

    def __init__(
        self,
        logo_text: str | None = None,
        *,
        auto_dismiss_ms: int = DEFAULT_AUTO_DISMISS_MS,
        decode_ticks_per_char: int = 12,
        fx: bool = True,
    ) -> None:
        super().__init__()
        self._logo_text = logo_text
        self._auto_dismiss_ms = max(0, int(auto_dismiss_ms))
        self._decode_ticks_per_char = decode_ticks_per_char
        self._fx = fx
        self._dismissed = False
        # Boot fanfare sting fires exactly once, when the logo locks.
        self._boot_sting_fired = False
        # Lifecycle: filled in compose / on_mount.
        self._logo_widget: DecodeChars | None = None
        self._syscheck_widget: Optional[Static] = None
        self._welcome_widget: Optional[Static] = None
        self._underline_widget: Optional[Static] = None
        self._syscheck_lines: List[tuple[bool, str]] = []
        self._syscheck_idx: int = 0
        self._typewriter_idx: int = 0
        # Shared rainbow ticker for the underline. Lightweight: just a
        # float counter; the actual timer is set on the underline
        # widget via set_interval below.
        self._hue_ticker = RainbowHueTicker()

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Vertical(id="boot-splash-root"):
            with Center():
                logo = self._logo_text
                if logo is None:
                    logo = _logo_for_size(self.app.size)
                self._logo_widget = DecodeChars(
                    logo,
                    ticks_per_char=self._decode_ticks_per_char,
                    fx=self._fx,
                    scanlines_on_complete=self._fx and self._logo_text is not None,
                    id="boot-splash-logo",
                )
                yield self._logo_widget
            # The DCENTRAL release-group sigil renders directly under the
            # decoded LOGO — the scene crew tag. `fx=self._fx` honors
            # `--no-fx` (static frame, no flicker timer); GroupTag owns
            # its own jittered timer + on_unmount cleanup.
            with Center():
                yield GroupTag(fx=self._fx, id="boot-splash-grouptag")
            self._syscheck_widget = Static(
                "", id="boot-splash-syscheck"
            )
            yield self._syscheck_widget
            self._welcome_widget = Static(
                "", id="boot-splash-welcome"
            )
            yield self._welcome_widget
            self._underline_widget = Static(
                "", id="boot-splash-underline"
            )
            yield self._underline_widget

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_resize(self, event: events.Resize) -> None:
        logo = self._logo_widget
        if self._logo_text is not None or logo is None:
            return
        target = _logo_for_size(event.size)
        if target == logo.target_text:
            return
        if logo.completed:
            logo.target_text = target
            logo.update(target)
        else:
            logo.set_target(target)

    def on_mount(self) -> None:
        # Capture the system-check rows up front so the cosmetic
        # animation reflects the launch-time state.
        self._syscheck_lines = _system_check_lines()
        # Schedule auto-dismiss at the budget ceiling.
        if self._auto_dismiss_ms > 0:
            self.set_timer(
                self._auto_dismiss_ms / 1000.0,
                self._on_auto_dismiss,
                name="boot-splash-autodismiss",
            )
        # Start system-check fade-in around the 800 ms mark — regardless
        # of whether DecodeChars finishes earlier (small terminals)
        # or later (very large logos). DecodeComplete handler also
        # nudges the system-check phase forward, so this is a safety
        # net not the only trigger.
        self.set_timer(
            _PHASE_DECODE_END_MS / 1000.0,
            self._start_syscheck_phase,
            name="boot-splash-syscheck-start",
        )
        # Start the typewriter at the 1100 ms mark.
        self.set_timer(
            _PHASE_SYSCHECK_END_MS / 1000.0,
            self._start_typewriter_phase,
            name="boot-splash-typewriter-start",
        )
        # Drive the underline rainbow at ~10 Hz once the welcome line
        # is being typed. We always start the ticker; the underline
        # widget renders an empty Text until the typewriter advances.
        self._hue_ticker.start(self, interval=_RAINBOW_TICK_S)
        self.set_interval(
            _RAINBOW_TICK_S,
            self._tick_underline,
            name="boot-splash-underline-tick",
        )

    def on_unmount(self) -> None:
        try:
            self._hue_ticker.stop()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # DecodeChars completion
    # ------------------------------------------------------------------
    def on_decode_complete(self, _event: DecodeComplete) -> None:
        # If the decode finished early (small logo) the syscheck phase
        # is already scheduled by the on_mount timer. Don't double-fire.
        # The DecodeComplete handler is harmless even if syscheck has
        # already started — _start_syscheck_phase is idempotent.
        #
        # The logo locking in is the canonical cracktro chip-stab
        # moment — fire the boot fanfare sting here, exactly once.
        # trigger_sting is a fire-and-forget no-op-never-raise (muted /
        # headless / no running player → silent), so this is safe even
        # when there's no audio at all.
        if not self._boot_sting_fired:
            self._boot_sting_fired = True
            try:
                from dcent_toolbox.audio.player import trigger_sting

                trigger_sting("boot_fanfare")
            except Exception:  # noqa: BLE001 — splash must never crash on audio
                _LOG.debug("boot_fanfare sting suppressed", exc_info=True)

    # ------------------------------------------------------------------
    # Phase 2 — system-check fade-in
    # ------------------------------------------------------------------
    def _start_syscheck_phase(self) -> None:
        if self._dismissed:
            return
        # Fire the first line immediately, then continue every ~75 ms.
        self._reveal_next_syscheck()
        self.set_interval(
            _SYSCHECK_FADE_INTERVAL_S,
            self._reveal_next_syscheck,
            name="boot-splash-syscheck-tick",
        )

    def _reveal_next_syscheck(self) -> None:
        if self._dismissed:
            return
        if self._syscheck_idx >= len(self._syscheck_lines):
            return
        # Append the next probe line. Rebuild the full block each time
        # so previously-revealed lines stay visible.
        rendered = Text()
        for i in range(self._syscheck_idx + 1):
            ok, label = self._syscheck_lines[i]
            mark = "✓" if ok else "✗"
            mark_style = "bright_green" if ok else "red"
            rendered.append(mark, style=f"bold {mark_style}")
            rendered.append("  ")
            rendered.append(label, style="white")
            if i < self._syscheck_idx:
                rendered.append("\n")
        # The last revealed line shouldn't end with a trailing newline
        # so the block doesn't grow taller than its row count.
        self._syscheck_idx += 1
        if self._syscheck_widget is not None:
            self._syscheck_widget.update(rendered)

    # ------------------------------------------------------------------
    # Phase 3 — typewriter
    # ------------------------------------------------------------------
    def _start_typewriter_phase(self) -> None:
        if self._dismissed:
            return
        self.set_interval(
            _TYPEWRITER_INTERVAL_S,
            self._tick_typewriter,
            name="boot-splash-typewriter-tick",
        )

    def _tick_typewriter(self) -> None:
        if self._dismissed:
            return
        if self._typewriter_idx > len(_WELCOME_TEXT):
            return
        if self._welcome_widget is None:
            return
        partial = _WELCOME_TEXT[: self._typewriter_idx]
        self._welcome_widget.update(partial)
        self._typewriter_idx += 1

    def _tick_underline(self) -> None:
        if self._dismissed:
            return
        if self._underline_widget is None:
            return
        # The underline grows in lock-step with the typewriter so the
        # rainbow bar appears under the typed prefix only.
        visible = max(0, self._typewriter_idx - 1)
        if visible == 0:
            self._underline_widget.update("")
            return
        chars = _WELCOME_UNDERLINE[:visible]
        rendered = render_rainbow(chars, self._hue_ticker.value)
        self._underline_widget.update(rendered)

    # ------------------------------------------------------------------
    # Dismissal
    # ------------------------------------------------------------------
    def _on_auto_dismiss(self) -> None:
        if self._dismissed:
            return
        self._dismiss_now()

    def _dismiss_now(self) -> None:
        if self._dismissed:
            return
        self._dismissed = True
        try:
            self.dismiss(None)
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("BootSplashScreen.dismiss suppressed: %s", exc)

    # ------------------------------------------------------------------
    # Any-key dismiss — Textual delivers all unhandled key events to
    # the focused screen first; ModalScreen has focus by default while
    # mounted, so on_key here catches every keypress.
    # ------------------------------------------------------------------
    def on_key(self, _event) -> None:
        # Any key press → dismiss. Bindings above also handle Esc /
        # Enter / Space cleanly through the binding system, but on_key
        # picks up everything else (letters, numbers, function keys).
        self._dismiss_now()


__all__ = [
    "BootSplashScreen",
    "DEFAULT_AUTO_DISMISS_MS",
]
