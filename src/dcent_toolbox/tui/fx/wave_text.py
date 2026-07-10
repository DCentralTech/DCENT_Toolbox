# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-character wave-text animation.

Mirrors the web reference's ``makeWave()`` helper and the ``.wave-char``
CSS keyframe (cyan → white → cyan, 70 ms phase per char, 1.4 s cycle).
The HTML version animates a 3 px vertical bob via ``translateY``; the
terminal can't sub-cell offset, so we fake the wave by toggling each
character between dim cyan and full-bright white at its own phase. The
eye reads the cyan→white→cyan ripple as motion.

Use this for the prominent "B I T C O I N · M I N I N G · T O O L B O X"
banner under the ASCII logo, and anywhere else you want subtitle text
to *shimmer*.
"""

from __future__ import annotations

import math
import re

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual.widgets import Static

_WAVE_CHAR_RE = re.compile(r"[A-Za-z·]")

# Cycle constants — match the CSS animation:
#   wave: 1.4s ease-in-out infinite
#   per-char phase: 70ms (from makeWave's i*70 stagger)
_CYCLE_S = 1.4
_PHASE_PER_CHAR_S = 0.070

# Tick rate. 70 ms keeps the per-char phase quantum visible without
# eating CPU. 1 tick = ~5% of the wave cycle.
TICK_INTERVAL_S = 0.07

# Palette — cyan (dim) → white (bright peak) → cyan. Built once and
# indexed by phase position.
_CYAN = (0x21, 0xB5, 0xFE)
_WHITE = (0xFF, 0xFF, 0xFF)


def _wave_color(phase: float) -> Color:
    """Return the wave colour for a phase in ``[0.0, 1.0)``.

    Phase ``0`` and ``1`` are cyan; phase ``0.5`` is the white peak.
    We interpolate linearly on each half — a simple sine envelope keeps
    the colour change feeling continuous even at 70 ms tick granularity.
    """
    # sine envelope, 0 at endpoints, 1 at midpoint
    env = math.sin(phase * math.pi)
    if env < 0:
        env = 0.0
    elif env > 1:
        env = 1.0
    cr, cg, cb = _CYAN
    wr, wg, wb = _WHITE
    r = int(cr + (wr - cr) * env)
    g = int(cg + (wg - cg) * env)
    b = int(cb + (wb - cb) * env)
    return Color.from_rgb(r, g, b)


class WaveText(Static):
    """Static-derived widget that renders shimmering wave text.

    The text is fixed at construction; per-character phases are
    pre-computed from the index, and the global phase advances on a
    timer. The render is a Rich ``Text`` (built fresh each tick) — at
    14 Hz and typical banner widths (~40 chars) this is well under 1 ms
    of CPU.

    Parameters
    ----------
    text
        The full string to animate. Non-letter / non-``·`` characters
        pass through unstyled (matching the regex filter in the
        reference ``makeWave()`` function).
    """

    DEFAULT_CSS = """
    WaveText {
        height: 1;
        width: auto;
        content-align: center middle;
    }
    """

    can_focus = False

    def __init__(
        self,
        text: str,
        *,
        paused: bool = False,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._text = text
        self._paused = paused
        self._global_phase_s: float = 0.0
        self._timer = None
        # Pre-compute char phase offsets in seconds. Mirrors the
        # reference: ``(i * 70) % 2000`` ms, but we keep it in seconds
        # and modulo the wave cycle so the indexing math is clean.
        self._char_offsets_s: tuple[float, ...] = tuple(
            (i * _PHASE_PER_CHAR_S) % _CYCLE_S for i in range(len(text))
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_mount(self) -> None:
        # Seed render so the banner isn't blank for the first tick.
        self.update(self._build_text())
        # A paused WaveText must not burn the ~14 Hz timer doing nothing
        # every tick — only schedule the interval when actually running.
        # resume() (re)starts it; pause() / on_unmount stop it. The
        # shimmer cadence/colours are unchanged.
        if not self._paused:
            self._start_timer()

    def on_unmount(self) -> None:
        self._stop_timer()

    def _start_timer(self) -> None:
        # Called from on_mount (where self.is_mounted is still False —
        # Textual flips it *after* on_mount returns) and from resume()
        # (which may run before mount). set_interval is valid during
        # on_mount but raises if the widget has no running app yet, so
        # guard the resume()-before-mount case; on_mount re-attempts the
        # initial start anyway when _paused is False.
        if self._timer is not None:
            return
        try:
            self._timer = self.set_interval(TICK_INTERVAL_S, self._tick)
        except Exception:
            self._timer = None

    def _stop_timer(self) -> None:
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None

    def _tick(self) -> None:
        if self._paused:
            return
        self._global_phase_s = (self._global_phase_s + TICK_INTERVAL_S) % _CYCLE_S
        self.update(self._build_text())

    @property
    def paused(self) -> bool:
        return self._paused

    def pause(self) -> None:
        self._paused = True
        # Park the timer entirely so a paused shimmer is truly free.
        self._stop_timer()

    def resume(self) -> None:
        if self._paused:
            self._paused = False
            self.update(self._build_text())
            self._start_timer()

    def toggle_pause(self) -> bool:
        if self._paused:
            self.resume()
        else:
            self.pause()
        return self._paused

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------
    def _build_text(self) -> Text:
        return build_wave_text(self._text, self._global_phase_s, self._char_offsets_s)


def build_wave_text(
    text: str,
    global_phase_s: float,
    char_offsets_s: tuple[float, ...] | None = None,
) -> Text:
    """Render a ``Text`` for ``text`` at a given global phase.

    Exposed at module scope for unit tests — :class:`WaveText` ties this
    into Textual's timer infrastructure, but the colouring is pure.

    Parameters
    ----------
    text
        Source string.
    global_phase_s
        Current global phase in seconds (modulo the 1.4 s cycle).
    char_offsets_s
        Optional pre-computed per-character phase offsets. Pass this in
        from a long-lived widget to avoid recomputing the tuple every
        tick.
    """
    if char_offsets_s is None:
        char_offsets_s = tuple(
            (i * _PHASE_PER_CHAR_S) % _CYCLE_S for i in range(len(text))
        )
    out = Text(no_wrap=True)
    for i, ch in enumerate(text):
        if _WAVE_CHAR_RE.match(ch):
            phase_s = (global_phase_s + char_offsets_s[i]) % _CYCLE_S
            phase_norm = phase_s / _CYCLE_S
            colour = _wave_color(phase_norm)
            # ``bold`` adds the glow-ish vibe the CSS gets from
            # ``text-shadow``. Terminals can't do shadow, bold's the
            # next-best emphasis lever.
            out.append(ch, style=Style(color=colour, bold=True))
        else:
            out.append(ch)
    return out
