# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bouncing sine-wave text scroller — classic demoscene keygen aesthetic.

Each character in the source text scrolls horizontally across the widget
while bouncing vertically on a sine wave. The scroller loops seamlessly
by appending a configurable gap of spaces between repetitions of the
source text.

Performance characteristics:

* Ticks at ~11 fps (default 0.09 s interval).
* ``render()`` builds exactly ``height`` rows × ``width`` columns.
* Per-frame Rich-span count: one span per visible glyph (at most
  ``width`` glyphs) plus one unstyled run per blank run in each row.
  On a 120-col terminal with ``height=7`` the total span count is
  well under 150 — typically ~(120 glyph spans) spread across 7 rows,
  but most columns are blank so the bundled-run approach keeps it low.
* ``_make_style`` memoises ``Style(color=...)`` objects keyed by hex
  colour string (``lru_cache(maxsize=64)``) to avoid per-frame
  ``Color.parse`` calls.

Usage::

    from dcent_toolbox.tui.fx.bounce_scroll import BounceScroller
    scroller = BounceScroller("DCENT_TOOLBOX")  # height=3, gentle readable wave

Public API::

    scroller.paused          # bool property
    scroller.pause()         # freeze animation
    scroller.resume()        # unfreeze + immediate refresh
    scroller.toggle_pause()  # returns new paused state (bool)
    scroller.set_text(s)     # swap text; resets _scroll if out of range
"""

from __future__ import annotations

import functools
import math

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual.widget import Widget

# Neon keygen rainbow palette — cyan → green → yellow → magenta → lavender.
# Hex strings; parsed once and cached by _make_style.
_DEFAULT_PALETTE: tuple[str, ...] = (
    "#00ffff",  # cyan
    "#33ff99",  # spring green
    "#00ff88",  # neon green
    "#aaff00",  # yellow-green
    "#ffd000",  # gold
    "#ff44ff",  # magenta
    "#aa88ff",  # lavender
    "#44ffff",  # sky cyan
)

# Fallback text used when the caller passes an empty / whitespace-only string.
_FALLBACK_TEXT = " *** DCENT_TOOLBOX *** "

# Tick interval in seconds — ~11 fps while rendering only ``height`` rows
# instead of repainting the full screen.
TICK_INTERVAL_S: float = 0.09


@functools.lru_cache(maxsize=64)
def _make_style(hex_colour: str) -> Style:
    """Return a cached :class:`~rich.style.Style` for ``hex_colour``.

    Bounded by ``maxsize=64`` — far larger than the 8-entry default palette,
    so in normal use the cache never evicts. The cap prevents unbounded growth
    if callers ever pass many distinct colours (e.g. dynamically generated
    palettes or repeated ``set_text`` calls with unusual content).

    Parameters
    ----------
    hex_colour:
        A ``"#rrggbb"`` string recognised by :func:`rich.color.Color.parse`.
    """
    return Style(color=Color.parse(hex_colour))


class BounceScroller(Widget):
    """Horizontal scrolling text with per-character vertical sine bounce.

    Characters from the source text scroll left-to-right across the
    widget. Each character's vertical position follows::

        row = round((height - 1) / 2 + amplitude * sin(phase + x * wavelength))

    where *phase* advances every tick, producing a gentle continuous
    wave. Columns that are not occupied by a glyph are blank spaces.

    Parameters
    ----------
    text:
        The string to scroll.  Whitespace-only strings fall back to a
        default DCENT_TOOLBOX marquee.
    height:
        Number of terminal rows the widget occupies (default 3).
        The tcss ``#bounce-scroller`` rule overrides this via the
        ``height:`` property; pass it here for unit-test convenience.
    amplitude:
        Vertical half-range of the sine bounce in rows (default 1 —
        with the default ``height=3`` the centre is row 1, so letters
        move at most ±1 row: a gentle classic-keygen bounce, not a
        shredder).
    wavelength:
        Spatial frequency of the sine in radians per *screen column*
        (default 0.08 — small on purpose: the wave period is ~78 cols,
        so the line undulates as one gentle swell and any single word
        tilts by at most ~1 row, staying readable. Larger values
        shred the text across rows; that's the "impossible to read"
        bug. Don't raise it.).
    scroll_chars_per_tick:
        How many character positions to advance each tick (default
        0.5). Fractional values produce sub-character smooth scrolling.
    tick_interval_s:
        Timer cadence in seconds (default :data:`TICK_INTERVAL_S`).
    gap:
        Number of spaces appended between text repetitions (default 8).
    palette:
        Tuple of ``"#rrggbb"`` hex colour strings to cycle through.
        ``None`` uses :data:`_DEFAULT_PALETTE`.
    paused:
        Start the animation paused (default ``False``). Used by
        ``--no-fx`` / :meth:`MainScreen.action_toggle_fx`.
    """

    DEFAULT_CSS = """
    BounceScroller {
        width: 100%;
        background: transparent;
    }
    """

    can_focus = False

    def __init__(
        self,
        text: str = _FALLBACK_TEXT,
        *,
        height: int = 3,
        amplitude: int = 1,
        wavelength: float = 0.08,
        scroll_chars_per_tick: float = 0.5,
        tick_interval_s: float = TICK_INTERVAL_S,
        gap: int = 8,
        palette: tuple[str, ...] | None = None,
        paused: bool = False,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._height = height
        self._amplitude = amplitude
        self._wavelength = wavelength
        self._scroll_chars_per_tick = scroll_chars_per_tick
        self._tick_interval_s = tick_interval_s
        self._gap = gap
        self._palette: tuple[str, ...] = palette if palette is not None else _DEFAULT_PALETTE
        self._paused: bool = paused
        # Initialise ring from text; guard against empty/whitespace-only.
        self._scroll: float = 0.0
        # Phase advances by tick_interval_s * angular_velocity each tick.
        # ~2 rad/s gives a gentle ~1-second full sine cycle at default 11 fps.
        self._phase: float = 0.0
        self._angular_velocity: float = tick_interval_s * 6.0
        self._ring: str = ""
        # Tick-timer handle, captured in on_mount and stopped in
        # on_unmount so a dismissed/recreated screen never leaks a
        # scroll callback. ``None`` until on_mount runs (unit tests
        # instantiate the widget without a running app and never set it).
        self._timer = None
        self._mounted: bool = False
        self._set_ring(text)

    # ------------------------------------------------------------------
    # Ring management
    # ------------------------------------------------------------------

    def _set_ring(self, text: str) -> None:
        """Build the seamless ring string from *text*."""
        clean = text if text and text.strip() else _FALLBACK_TEXT
        self._ring = clean + (" " * self._gap)

    # ------------------------------------------------------------------
    # Pause control (used by the ``B`` FX toggle and ``--no-fx``)
    # ------------------------------------------------------------------

    @property
    def paused(self) -> bool:
        """``True`` when the animation is frozen."""
        return self._paused

    def pause(self) -> None:
        """Freeze the animation (last frame stays painted)."""
        self._paused = True
        self._stop_timer()

    def resume(self) -> None:
        """Unfreeze the animation and trigger an immediate refresh."""
        if self._paused:
            self._paused = False
            self.refresh()
            if self._mounted:
                self._start_timer()

    def toggle_pause(self) -> bool:
        """Toggle between paused and running. Returns the new paused state."""
        if self._paused:
            self.resume()
        else:
            self.pause()
        return self._paused

    # ------------------------------------------------------------------
    # Text swap
    # ------------------------------------------------------------------

    def set_text(self, new_text: str) -> None:
        """Replace the scrolling text. Resets scroll position if out of range.

        Parameters
        ----------
        new_text:
            Replacement string. Whitespace-only strings fall back to the
            default DCENT_TOOLBOX marquee.
        """
        self._set_ring(new_text)
        ring_len = len(self._ring)
        if ring_len == 0 or self._scroll >= ring_len:
            self._scroll = 0.0
        self.refresh()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        """Start the tick timer. Not called in ``__init__`` so unit tests
        can instantiate the widget without a running Textual app.

        The handle is captured so :meth:`on_unmount` can stop it — a
        dismissed/recreated screen must not leak a scroll callback.
        """
        self._mounted = True
        if not self._paused:
            self._start_timer()

    def on_unmount(self) -> None:
        """Stop + drop the tick timer (mirror ``decode_chars.on_unmount``).

        Without this the ~11 fps scroll callback survives the widget and
        keeps refreshing a buried/destroyed screen — the V2-X6 leak.
        """
        self._stop_timer()
        self._mounted = False

    def _start_timer(self) -> None:
        """Start the scroll interval if it is not already armed."""
        if self._timer is not None:
            return
        try:
            self._timer = self.set_interval(self._tick_interval_s, self._tick)
        except Exception:
            self._timer = None

    def _stop_timer(self) -> None:
        """Stop and drop the scroll interval handle, if present."""
        if self._timer is None:
            return
        try:
            self._timer.stop()
        except Exception:
            pass
        self._timer = None

    # ------------------------------------------------------------------
    # Animation tick
    # ------------------------------------------------------------------

    def _tick(self) -> None:
        """Advance scroll position and phase, then request a repaint."""
        if self._paused:
            return
        ring_len = len(self._ring)
        if ring_len > 0:
            self._scroll = (self._scroll + self._scroll_chars_per_tick) % ring_len
        self._phase = (self._phase + self._angular_velocity) % (2 * math.pi)
        self.refresh()

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------

    def _render_sized(self, width: int, height: int) -> Text:
        """Core render implementation for a given *width* × *height* area.

        Exposed as a separate method so unit tests can call it directly
        without needing to run a Textual app (``Widget.size`` requires a
        live layout pass). The public :meth:`render` simply reads
        ``self.size.width`` and delegates here.

        Parameters
        ----------
        width:
            Number of terminal columns.
        height:
            Number of terminal rows.  Overrides ``self._height`` so the
            same widget instance can be tested at different sizes.
        """
        if width <= 0 or height <= 0:
            return Text()

        ring = self._ring
        ring_len = len(ring)
        if ring_len == 0:
            return Text()

        palette = self._palette
        pal_len = len(palette)
        amplitude = self._amplitude
        wavelength = self._wavelength
        phase = self._phase
        scroll = self._scroll
        scroll_int = int(scroll)
        scroll_frac = scroll % 1.0

        # Build a height × width character grid.
        # rows[r] = list of (char, style_or_None)
        rows: list[list[tuple[str, Style | None]]] = [
            [(" ", None)] * width for _ in range(height)
        ]

        mid = (height - 1) / 2

        for x in range(width):
            idx = (scroll_int + x) % ring_len
            ch = ring[idx]

            # Vertical position: sine over (fractional_scroll + x).
            row_idx = round(mid + amplitude * math.sin(phase + (scroll_frac + x) * wavelength))
            # Clamp to valid row range.
            if row_idx < 0:
                row_idx = 0
            elif row_idx >= height:
                row_idx = height - 1

            # Space characters stay unstyled (blank cell, no span cost).
            if ch == " ":
                # Leave the default (" ", None) in place.
                continue
            # Colour from palette, cycling over (column + int scroll).
            colour_idx = (x + scroll_int) % pal_len
            style = _make_style(palette[colour_idx])
            rows[row_idx][x] = (ch, style)

        # Assemble the Rich Text. Bundle consecutive cells of the same
        # (style) into a single append to keep the span count low.
        text = Text(no_wrap=True, overflow="ellipsis")
        for r, row_cells in enumerate(rows):
            x = 0
            while x < width:
                ch, sty = row_cells[x]
                if sty is None:
                    # Blank run — bundle consecutive blank cells.
                    run_end = x + 1
                    while run_end < width and row_cells[run_end][1] is None:
                        run_end += 1
                    text.append(" " * (run_end - x))
                    x = run_end
                else:
                    # Styled glyph run — bundle only if same style object.
                    run_end = x + 1
                    while (
                        run_end < width
                        and row_cells[run_end][1] is sty
                    ):
                        run_end += 1
                    run_chars = "".join(row_cells[j][0] for j in range(x, run_end))
                    text.append(run_chars, style=sty)
                    x = run_end
            if r != height - 1:
                text.append("\n")
        return text

    def render(self) -> Text:
        """Render the bounce scroller as a Rich ``Text``.

        Produces exactly ``_height`` rows, each padded to the widget's
        current width.  Characters from the ring are placed at their
        sine-determined row; all other cells are spaces (no style).

        Returns an empty ``Text`` if the widget has no size or height is
        zero.
        """
        return self._render_sized(self.size.width, self._height)


__all__ = ["BounceScroller", "TICK_INTERVAL_S"]
