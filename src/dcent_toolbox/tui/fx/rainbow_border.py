# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Rainbow-cycled border characters — keygen-flavour box drawing.

Mirrors the CSS ``.bc { color: hsl(var(--hue), 100%, 62%) }`` rule from the
web reference, where each border character gets its own staggered ``--hue``
animation that completes a full 360° rotation every 2.8 seconds. In the
HTML this is done with per-element ``animation-delay`` keyed to the
character's index. We do the equivalent in the terminal by:

* keeping a single shared *hue offset* (a float in ``[0.0, 1.0)``)
  advanced ~33 Hz by :class:`RainbowHueTicker`, and
* rendering each border character with hue ``(offset + i * 0.025) % 1.0``
  where ``i`` is the character's index inside the rendered string.

The per-character stagger (0.025 turns ≈ 9°) matches the reference's
22 ms ``--i * -22ms`` cascade closely enough that the eye reads the
same rainbow ripple.

Public API
----------

* :data:`BORDER_CHARS` — the exact 21-glyph set the CSS treats as borders.
* :func:`render_rainbow` — colour a string for a given hue offset.
* :class:`RainbowHueTicker` — the shared hue clock you stick on the app.
"""

from __future__ import annotations

import colorsys

from rich.color import Color
from rich.style import Style
from rich.text import Text

# Verbatim from the reference colorize() BORDER constant.
BORDER_CHARS: str = "╔╗╚╝═║┌┐└┘─│╠╣╦╩╬├┤┬┴┼"
_BORDER_SET: frozenset[str] = frozenset(BORDER_CHARS)

# CSS uses ``hsl(hue, 100%, 62%)``. ``colorsys.hls_to_rgb`` takes
# (hue, lightness, saturation) — note HLS, not HSL — so light=0.62,
# sat=1.0 reproduces the reference exactly.
_BORDER_LIGHTNESS = 0.62
_BORDER_SATURATION = 1.0

# Per-character hue stagger in turns. 22 ms per char × 360° / 2.8 s
# ≈ 2.83° per char ≈ 0.00786 turns. The HTML uses ``-22ms`` delay on
# a 2800 ms animation. We stretch this slightly to 0.025 turns/char
# (~9°/char) so the rainbow is visibly readable at terminal cell
# widths where each border char is much larger than its CSS counterpart.
_HUE_STAGGER_PER_CHAR = 0.025

# Hue advance per ticker step. Each tick re-paints the bordered
# container, so we run at ~10 Hz (100 ms) rather than the CSS-keyframe
# 33 Hz — a border colour drifting through a 2.8 s sweep reads fine at
# 10 fps and frees a meaningful slice of the event-loop thread for SSH
# polling and table refreshes.
# 0.100 / 2.8 ≈ 0.0357 turns per tick.
DEFAULT_TICK_INTERVAL_S = 0.1
_HUE_ADVANCE_PER_TICK = DEFAULT_TICK_INTERVAL_S / 2.8


def _hsl_to_color(hue: float) -> Color:
    """Convert ``hue`` (turns 0..1) at fixed lightness/saturation to RGB Color."""
    r, g, b = colorsys.hls_to_rgb(hue % 1.0, _BORDER_LIGHTNESS, _BORDER_SATURATION)
    return Color.from_rgb(int(r * 255), int(g * 255), int(b * 255))


def render_rainbow(text: str, hue_offset: float) -> Text:
    """Return a Rich ``Text`` where border chars are rainbow-cycled.

    Non-border characters pass through unstyled so callers can layer
    additional Rich markup on top (e.g. the green ``DCENT_TOOLBOX``
    title sits inside a rainbow frame in the reference).

    Parameters
    ----------
    text
        The plain string to colour. May contain newlines; the per-char
        index continues across line breaks (matching the reference's
        ``--i`` counter which doesn't reset).
    hue_offset
        Current hue position in turns (``0.0`` … ``1.0``). Typically
        sourced from :class:`RainbowHueTicker`.

    Notes
    -----
    Index advancement uses ``i`` for *every* character (including
    spaces and non-border chars), so the rainbow ripple flows visibly
    even through gaps in the frame — exactly how the CSS keyframe
    delay works.
    """
    out = Text()
    for i, ch in enumerate(text):
        if ch in _BORDER_SET:
            hue = (hue_offset + i * _HUE_STAGGER_PER_CHAR) % 1.0
            colour = _hsl_to_color(hue)
            out.append(ch, style=Style(color=colour, bold=True))
        else:
            out.append(ch)
    return out


class RainbowHueTicker:
    """Shared hue clock for the rainbow border effect.

    Stick one of these on your Textual ``App`` (or a long-lived widget)
    and call :meth:`start` from ``on_mount``. Any place that needs to
    render a rainbow frame reads :attr:`value` and feeds it into
    :func:`render_rainbow`.

    The ticker is intentionally a *plain object* rather than a Widget
    so multiple widgets can share one hue clock without N independent
    timers running.
    """

    def __init__(self, advance_per_tick: float = _HUE_ADVANCE_PER_TICK) -> None:
        self._value: float = 0.0
        self._advance = advance_per_tick
        self._handle = None  # textual Timer when started

    @property
    def value(self) -> float:
        """Current hue offset in turns ``[0.0, 1.0)``."""
        return self._value

    def start(self, host, interval: float = DEFAULT_TICK_INTERVAL_S) -> None:
        """Begin ticking on ``host`` (a Widget or App with ``set_interval``).

        Re-entrant: subsequent calls are no-ops if already started.
        """
        if self._handle is not None:
            return
        self._advance = interval / 2.8
        self._handle = host.set_interval(interval, self._tick)

    def stop(self) -> None:
        if self._handle is not None:
            self._handle.stop()
            self._handle = None

    def _tick(self) -> None:
        self._value = (self._value + self._advance) % 1.0

    # Test / manual hooks.
    def step(self, n: int = 1) -> None:
        """Advance ``n`` ticks without needing a running event loop."""
        for _ in range(n):
            self._tick()

    def reset(self, value: float = 0.0) -> None:
        self._value = value % 1.0
