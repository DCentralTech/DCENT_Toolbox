# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Amiga "copper bar" raster effect — the missing half of the canon.

The Amiga demoscene's single most iconic visual signature is the copper
list rewriting the background colour per scanline. Every demo ever made
(Phenomena *Enigma*, Kefrens *Desert Dream*) opened with bouncing
horizontal raster bars. The DCENT_Toolbox FX layer was 100% *text*
effects (scroller, shimmer, cipher, rainbow border) and 0% *raster* —
this widget restores the raster half.

It is the **cheaper replacement for the deleted doom-fire**, not its
return. The doom-fire was a full-screen truecolour cellular automaton
(~30-50 KB/sec ANSI, the perf burner that backed up the SSH pipe). A
copperbar is N horizontal bands, each one bundled span row — ~8-12
styled spans per frame regardless of terminal width, ~5 fps. Budget is
≤~1.5 KB/sec styled output; remote-SSH-at-100ms safe.

It sits on the empty ``bg`` CSS layer (declared + reserved in
``tui.tcss`` since the doom-fire was removed — *"kept for any future
cheap background"*). C3-PAL owns ``tui.tcss``; this module does not
touch it. The host screen mounts the widget with ``layer: bg`` so the
copper renders *behind* every panel — exactly what the canonical copper
list did.

Telemetry, not decoration: the slow vertical sine drift speed is scaled
by the fleet's total hashrate via an injected ``get_hashrate`` callable.
A busy mine = livelier copper. The background literally *is* the mine's
pulse.

Cross-agent contract (do NOT change without re-coordinating with the
main-screen mount author):

* Module: ``dcent_toolbox.tui.fx.raster_bars``
* Public class: :class:`RasterBars` (a Textual :class:`~textual.widget.Widget`)
* Constructor:
  ``RasterBars(get_hashrate: Optional[Callable[[], Optional[float]]] = None, *, id: str | None = None)``
  where ``get_hashrate()`` returns total fleet TH/s or ``None``.

``--no-fx`` posture: the caller does not mount this widget under
``--no-fx`` (same as ``RainbowBorderTimer``). If it *is* mounted anyway
the widget is defensive — :meth:`on_mount` only starts its timer when
``fx`` is true; otherwise it paints one static frame and parks.

Timer lifecycle: the ``set_interval`` handle is captured in
:meth:`on_mount` and stopped in :meth:`on_unmount` (the
:class:`~dcent_toolbox.tui.fx.decode_chars.DecodeChars` pattern) so a
detach/re-attach can never leak a ghost timer.
"""

from __future__ import annotations

import colorsys
import math
from typing import Callable, List, Optional, Tuple

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual.widgets import Static

# ---------------------------------------------------------------------------
# Tunables — centralised so tests can patch them cheaply.
# ---------------------------------------------------------------------------

# Number of copper bands. The canonical Amiga look is "a handful of fat
# bars" — keep within [8, 12]. More bands = more spans/frame; the budget
# contract is one bundled span per band per row.
DEFAULT_BAND_COUNT: int = 10

# Band thickness in terminal rows. The bars are *fat* (that's the
# copper look) — a 3-row band reads as a solid colour stripe.
DEFAULT_BAND_HEIGHT: int = 3

# Frame interval. Wave-9 demoted to ~2 fps (was 5 fps / 0.20 s) — the
# default posture is now single-frame + park, so even when explicitly
# resumed the cadence stays calm. The gentle-vibe contract
# (Wave 6/7/9): cheap, calm, never a strobe.
TICK_INTERVAL_S: float = 0.5

# Vertical sine-drift period in seconds at the *baseline* (idle) speed.
# A full bounce of the bar stack takes this long when the fleet is at
# 0 TH/s. Hashrate speeds it up (see _drift_phase).
DRIFT_PERIOD_S: float = 14.0

# Hashrate (TH/s) at which the drift reaches its fastest. Above this the
# speed is clamped so a 50-unit fleet doesn't shred the backdrop.
HASHRATE_FULL_SPEED_THS: float = 1500.0

# Multiplier range: at 0 TH/s the drift runs at 1.0×; at
# HASHRATE_FULL_SPEED_THS it runs at this many ×. Kept modest so the
# backdrop stays a *backdrop*.
MAX_SPEED_MULTIPLIER: float = 2.5

# HLS lightness / saturation of the copper bands. Bright, saturated —
# this is a backdrop *behind* dark opaque-ish panels, so it has to be
# vivid to read at all through the layering. Matches the keygen palette
# energy of the rainbow border (62% L / 100% S).
_BAND_LIGHTNESS: float = 0.55
_BAND_SATURATION: float = 1.0

# Hue spread across the band stack — how much of the colour wheel the
# bars span. 0.6 of a turn = a rich orange→magenta→cyan sweep that
# reads as classic copper without going full rainbow-vomit.
_HUE_SPREAD: float = 0.6

# The near-black screen fill (matches tui.tcss $bg). Rows that aren't
# covered by a band render as this so the widget tiles the whole bg
# layer without holes.
_BG_HEX: str = "#04060a"


def _band_color(hue: float) -> Color:
    """Return a vivid copper colour for a ``[0, 1)`` hue turn-value."""
    r, g, b = colorsys.hls_to_rgb(hue % 1.0, _BAND_LIGHTNESS, _BAND_SATURATION)
    return Color.from_rgb(int(r * 255), int(g * 255), int(b * 255))


def compute_bands(
    width: int,
    height: int,
    *,
    band_count: int = DEFAULT_BAND_COUNT,
    band_height: int = DEFAULT_BAND_HEIGHT,
    hue_phase: float = 0.0,
    drift_phase: float = 0.0,
) -> List[Tuple[int, int, Color]]:
    """Pure helper — compute the (start_row, end_row, colour) of each band.

    Exposed at module scope so the geometry/colour math is unit-testable
    without Textual. The band stack's vertical centre bounces on a slow
    global sine (``drift_phase`` in turns, ``[0, 1)``); each band's hue
    is staggered by ``band_index`` plus a slow global ``hue_phase`` so
    the colours cycle like a real copper list.

    Returns a list of ``(start_row, end_row_exclusive, Color)`` clipped
    to ``[0, height)``. Bands that fall entirely off-canvas are omitted.
    """
    if width <= 0 or height <= 0:
        return []
    band_count = max(1, int(band_count))
    band_height = max(1, int(band_height))

    stack_h = band_count * band_height
    # The stack drifts vertically: its top edge sweeps between
    # -overscan and (height - stack_h + overscan) on a sine so the bars
    # bounce in and partly off the top/bottom like the Amiga original.
    overscan = max(2, band_height)
    travel = (height - stack_h) + 2 * overscan
    # sin in [-1, 1] -> [0, 1] -> scaled across travel, offset by overscan.
    s = (math.sin(drift_phase * 2.0 * math.pi) + 1.0) * 0.5
    top = int(round(-overscan + s * travel))

    bands: List[Tuple[int, int, Color]] = []
    for b in range(band_count):
        b_start = top + b * band_height
        b_end = b_start + band_height
        # Clip to canvas.
        cs = max(0, b_start)
        ce = min(height, b_end)
        if ce <= cs:
            continue
        # Hue: spread across the stack + slow global rotation.
        frac = b / band_count
        hue = (hue_phase + frac * _HUE_SPREAD) % 1.0
        bands.append((cs, ce, _band_color(hue)))
    return bands


class RasterBars(Static):
    """Hashrate-driven Amiga copperbar backdrop widget.

    Renders :data:`DEFAULT_BAND_COUNT` fat horizontal colour bands whose
    stack slowly bounces on a vertical sine and whose hues cycle like a
    copper list. The drift speed is scaled by the injected
    ``get_hashrate`` callable so the backdrop *is* the mine's pulse.

    Parameters
    ----------
    get_hashrate
        Zero-arg callable returning the fleet's total hashrate in TH/s,
        or ``None`` when unknown / no fleet. May be ``None`` itself
        (then the drift always runs at baseline speed). Called once per
        frame; must be cheap and must never raise (the widget guards it
        anyway).
    fx
        When ``False``, the widget paints a single static first frame
        and never starts its timer — the ``--no-fx`` posture (parity
        with the scroller's ``paused=True`` / RainbowBorderTimer's
        not-mounted contract). The caller normally just doesn't mount
        this under ``--no-fx``; this flag makes a stray mount safe.
        Default ``True``.
    """

    DEFAULT_CSS = """
    RasterBars {
        layer: bg;
        width: 100%;
        height: 100%;
        background: transparent;
    }
    """

    # Wave-9 perf demotion class attributes. Exposed at class scope so
    # tests / callers can patch them cheaply without touching module
    # globals.
    #
    # ``DEFAULT_TICK_INTERVAL_S`` — frame interval used when the timer is
    # explicitly resumed by the operator (B-toggle). 0.5 s = 2 fps,
    # demoted from the prior 0.20 s (5 fps).
    #
    # ``PAUSE_AFTER_FIRST_FRAME`` — when True (default), the widget
    # paints exactly one frame on mount and then parks. The timer never
    # runs unless the operator explicitly toggles FX back on. Tests set
    # this False if they want the legacy auto-running posture.
    DEFAULT_TICK_INTERVAL_S: float = 0.5
    PAUSE_AFTER_FIRST_FRAME: bool = True

    can_focus = False

    def __init__(
        self,
        get_hashrate: Optional[Callable[[], Optional[float]]] = None,
        *,
        fx: bool = True,
        band_count: int = DEFAULT_BAND_COUNT,
        band_height: int = DEFAULT_BAND_HEIGHT,
        id: Optional[str] = None,  # noqa: A002
        classes: Optional[str] = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._get_hashrate = get_hashrate
        self._fx = bool(fx)
        self._band_count = max(1, int(band_count))
        self._band_height = max(1, int(band_height))
        # Phase accumulators (turns, [0, 1)). _drift advances at a
        # hashrate-scaled rate; _hue rotates slowly + independently.
        self._drift_phase: float = 0.0
        self._hue_phase: float = 0.0
        self._paused: bool = not self._fx
        self._timer = None

    @property
    def paused(self) -> bool:
        return self._paused

    def pause(self) -> None:
        self._paused = True
        self._stop_timer()

    def resume(self) -> None:
        if not self._fx:
            self._paused = True
            return
        if self._paused:
            self._paused = False
            self._start_timer()

    def toggle_pause(self) -> bool:
        if self._paused:
            self.resume()
        else:
            self.pause()
        return self._paused

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_mount(self) -> None:
        # Seed one frame so the bg isn't a black hole before the first
        # tick (and is the *only* paint under fx=False).
        self.update(self._render_frame())
        # Wave-9 perf: when PAUSE_AFTER_FIRST_FRAME is True (default),
        # park the widget after the single mount-time render. The
        # operator must explicitly resume() / toggle_pause() (B-toggle)
        # to start the 2-fps tick loop. Same gentle-vibe contract as
        # the deleted doom-fire's removal — backdrop, not strobe.
        if self.PAUSE_AFTER_FIRST_FRAME:
            self._paused = True
            return
        self._start_timer()

    def on_unmount(self) -> None:
        # Drift timer is widget-scoped; Textual auto-cancels on remove
        # but be explicit so a bg-layer detach/re-attach can't leak a
        # ghost timer (the DecodeChars pattern).
        self._stop_timer()

    def _start_timer(self) -> None:
        if self._timer is not None or self._paused or not self._fx:
            return
        try:
            # Read the class attribute (Wave-9 perf demotion default 0.5 s
            # / 2 fps). Module-level ``TICK_INTERVAL_S`` is kept as the
            # back-compat re-export and tracks the same value.
            self._timer = self.set_interval(
                self.DEFAULT_TICK_INTERVAL_S, self._tick
            )
        except Exception:
            self._timer = None

    def _stop_timer(self) -> None:
        if self._timer is None:
            return
        try:
            self._timer.stop()
        except Exception:
            pass
        self._timer = None

    # ------------------------------------------------------------------
    # Tick
    # ------------------------------------------------------------------
    def _sample_hashrate(self) -> Optional[float]:
        """Call the injected hashrate source, swallowing any failure."""
        if self._get_hashrate is None:
            return None
        try:
            value = self._get_hashrate()
        except Exception:
            return None
        if value is None:
            return None
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def _speed_multiplier(self) -> float:
        """Map current fleet hashrate → drift speed multiplier in
        ``[1.0, MAX_SPEED_MULTIPLIER]``.
        """
        ths = self._sample_hashrate()
        if ths is None or ths <= 0.0:
            return 1.0
        norm = min(ths, HASHRATE_FULL_SPEED_THS) / HASHRATE_FULL_SPEED_THS
        return 1.0 + norm * (MAX_SPEED_MULTIPLIER - 1.0)

    def _tick(self) -> None:
        if self._paused:
            return
        # Per-frame fraction of a full drift period, scaled by hashrate.
        base_step = self.DEFAULT_TICK_INTERVAL_S / DRIFT_PERIOD_S
        self._drift_phase = (
            self._drift_phase + base_step * self._speed_multiplier()
        ) % 1.0
        # Hue rotates at a fixed gentle rate independent of telemetry so
        # the colours always feel alive even on a dead/empty fleet.
        self._hue_phase = (self._hue_phase + base_step * 0.5) % 1.0
        self.update(self._render_frame())

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------
    def _canvas_size(self) -> Tuple[int, int]:
        """Best-effort widget size; falls back to a sane default before
        the first layout pass (so headless render still works)."""
        try:
            size = self.size
            w, h = int(size.width), int(size.height)
        except Exception:
            w, h = 0, 0
        if w <= 0:
            w = 80
        if h <= 0:
            h = 24
        return w, h

    def _render_frame(self) -> Text:
        w, h = self._canvas_size()
        return self.render_canvas(w, h)

    def render_canvas(self, width: int, height: int) -> Text:
        """Compose the current frame as a Rich :class:`Text`.

        One bundled span per row: a band row is a single styled run of
        ``width`` block glyphs; a gap row is a single ``width``-space
        run on the near-black bg. Total styled spans/frame ≈ number of
        rows touched by a band — bounded by ``band_count * band_height``
        regardless of terminal width. This is the budget contract.
        """
        if width <= 0 or height <= 0:
            return Text()
        bands = compute_bands(
            width,
            height,
            band_count=self._band_count,
            band_height=self._band_height,
            hue_phase=self._hue_phase,
            drift_phase=self._drift_phase,
        )
        # Map each row → its band colour (last write wins on overlap;
        # bands are computed top-to-bottom and don't overlap by
        # construction, so this is just a flat lookup).
        row_color: List[Optional[Color]] = [None] * height
        for cs, ce, colour in bands:
            for r in range(cs, ce):
                if 0 <= r < height:
                    row_color[r] = colour

        bg_style = Style(bgcolor=Color.parse(_BG_HEX))
        out = Text(no_wrap=True, overflow="crop")
        for r in range(height):
            colour = row_color[r]
            if colour is None:
                out.append(" " * width, style=bg_style)
            else:
                # Use the colour as *background* so the band reads as a
                # solid raster stripe (the copper list wrote the bg
                # colour register, not a glyph). One bundled span.
                out.append(" " * width, style=Style(bgcolor=colour))
            if r != height - 1:
                out.append("\n")
        return out


__all__ = [
    "RasterBars",
    "compute_bands",
    "DEFAULT_BAND_COUNT",
    "DEFAULT_BAND_HEIGHT",
    "TICK_INTERVAL_S",
    "DRIFT_PERIOD_S",
    "HASHRATE_FULL_SPEED_THS",
    "MAX_SPEED_MULTIPLIER",
]
