# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetMapScreen — keygen-aesthetic full-fleet dashboard.

This screen implements a keygen-aesthetic fleet dashboard with a live
nonce stream, per-miner sparklines, and chiptune integration.

Layout (single full-screen Textual screen pushed by ``dcent fleet map``):

    +-----------------------------------------------------------------+
    |  HEADER: total hashrate · total power · total accepted shares   |
    +-----------------------------------------------------------------+
    |  LEFT COLUMN              |   RIGHT COLUMN                      |
    |  ----------                |   -------------                     |
    |  per-miner sparklines     |  matrix-rain LIVE NONCE STREAM     |
    |  (hashrate over ~5 min,   |  cyan = own miners                 |
    |   1-min ticks)            |  magenta = accepted-share events   |
    +-----------------------------------------------------------------+
    |  BOTTOM: chain-yield bar chart per miner                        |
    +-----------------------------------------------------------------+
    |  F2 Stream FX · R Refresh · M Mute · Esc/F10 Quit                 |
    +-----------------------------------------------------------------+

FX reuse:

* :class:`BounceScroller` — gentle (height=3 / amp=1 / wavelength=0.08;
  do NOT raise) sine-wave wordmark scrolling across the header. When
  ``enable_fx=False`` we mount it paused.
* :class:`RainbowBorderTimer` — single screen-scoped rainbow border on
  ``#fleet-map-root``. Mirrors MainScreen's pattern exactly. No-op
  under ``--no-fx``.
* :class:`ChiptunePlayer` — chiptune stings on accepted-share events.
  The screen does NOT instantiate one (the app already owns the
  shared player); instead it calls an injectable ``on_accepted_share``
  hook which the app wires to a "bump the synth" callback. The hook
  defaults to a no-op so headless tests can run cleanly.

Performance — keygen-aesthetic but cheap:

* Each sparkline row is one Static; full-row repaint at 1 Hz.
* The nonce-stream canvas is a single Static repainted at ~6 fps
  (170 ms tick). Each tick advances every drop one row; capped at the
  canvas height; total span count well under 250 on a 120×40 terminal.
* The chain-yield bar chart is a single Static repainted at 1 Hz.
* Header counters are a single Static repainted at 1 Hz.
* ``--no-fx`` mode strips the nonce-stream animation, freezes the
  scroller + rainbow border, and renders the bar chart / sparklines /
  header as static text.

Read-only on miners — this screen never sends a command to a unit.
It is a consumer of whatever :class:`MinerDataSource` it's handed.
"""

from __future__ import annotations

import logging
import random
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Footer, Static

from ..data import LogLine, Miner, MinerDataSource, MockDataSource


_LOG = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tunables (centralised so tests can patch them cheaply)
# ---------------------------------------------------------------------------

# Sparkline series length — 5-minute window at 1-minute ticks. The
# ``--no-fx`` mode renders the same series statically so the value
# is independent of FX state.
SPARKLINE_WINDOW_TICKS: int = 5

# Header / sparkline / chart tick — 1 Hz is fine; the dashboard is for
# human-readable monitoring, not telemetry.
HEADER_TICK_S: float = 1.0
SPARKLINE_TICK_S: float = 1.0
CHART_TICK_S: float = 1.0

# Nonce-stream tick — 170 ms ≈ 6 fps.
NONCE_STREAM_TICK_S: float = 0.17

# Maximum simultaneous "drops" in the matrix-rain canvas.
NONCE_STREAM_MAX_DROPS: int = 24

# How long an accepted-share event keeps its magenta tint at the head
# of the drop (in ticks). After this, the drop reverts to cyan.
ACCEPTED_SHARE_FLASH_TICKS: int = 6

# Nonce-stream render modes. The default is the matrix-rain. The
# starfield is an additive opt-in toggle: same nonce-stream data +
# same cyan/magenta accepted-share flash, rendered as a 1990-authentic
# Amiga parallax starfield instead of matrix glyph rain. F2 cycles
# between them.
STREAM_MODE_RAIN: str = "rain"
STREAM_MODE_STARFIELD: str = "starfield"
STREAM_MODES: tuple[str, str] = (STREAM_MODE_RAIN, STREAM_MODE_STARFIELD)

# Starfield depth bands — far stars are dim dots, near stars are bright
# and bigger. Index = depth tier (0 = farthest).
_STARFIELD_GLYPHS: str = "·+*"

# Sparkline glyphs — 8-level vertical bars, classic Unicode set.
_SPARKLINE_GLYPHS: str = " ▁▂▃▄▅▆▇█"

# Palette — keep in lock-step with tui.tcss `.fx-scroller` palette so
# the screen reads as part of the same demoscene.
_OWN_MINER_HEX: str = "#1ff0ff"      # cyan
_ACCEPTED_HEX: str = "#ff2bd6"       # magenta
_REJECTED_HEX: str = "#c14545"       # muted red — matches data._REJECTED_HEX
_HEADER_HEX: str = "#39ff14"          # green
_DIM_HEX: str = "#5a6a72"             # dim

# Non-color status tokens — kept byte-identical to data._ACCEPT_GLYPH /
# data._REJECT_GLYPH so the stream's accepted/rejected signal matches
# the LIVE OUTPUT log glyphs. An accepted-share drop is a magenta ``▲``
# (not just a colour shift), a rejected share a muted-red ``✕``
# (visual-only — no flash, no sting).
_ACCEPT_GLYPH: str = "▲"
_REJECT_GLYPH: str = "✕"


# ---------------------------------------------------------------------------
# Sparkline helper — pure (testable without Textual)
# ---------------------------------------------------------------------------


def render_sparkline(series: list[float], width: int = SPARKLINE_WINDOW_TICKS) -> str:
    """Render an ASCII sparkline for ``series`` using 8-level glyphs.

    Always returns exactly ``width`` characters. ``series`` shorter than
    ``width`` is right-aligned (most recent on the right). Series longer
    than ``width`` keeps the trailing ``width`` samples. Empty series
    returns ``" " * width``.

    Bounded ranges are robust: if every sample is equal we render the
    mid-level glyph instead of producing NaNs.
    """
    if width <= 0:
        return ""
    if not series:
        return " " * width

    # Window: keep the last `width` samples; pad with None on the left.
    trimmed = list(series[-width:])
    pad = width - len(trimmed)
    cells: list[float | None] = [None] * pad + trimmed  # type: ignore[list-item]

    valid = [x for x in cells if x is not None]
    if not valid:
        return " " * width
    lo = min(valid)
    hi = max(valid)
    span = hi - lo
    out_chars: list[str] = []
    glyphs = _SPARKLINE_GLYPHS
    last_idx = len(glyphs) - 1
    mid_idx = last_idx // 2
    for v in cells:
        if v is None:
            out_chars.append(" ")
            continue
        if span <= 0:
            out_chars.append(glyphs[mid_idx])
            continue
        norm = (v - lo) / span
        idx = int(round(norm * last_idx))
        if idx < 0:
            idx = 0
        elif idx > last_idx:
            idx = last_idx
        out_chars.append(glyphs[idx])
    return "".join(out_chars)


# ---------------------------------------------------------------------------
# Chain-yield bar chart helper — pure (testable without Textual)
# ---------------------------------------------------------------------------


def render_chain_yield_bar(
    miner: Miner, *, bar_width: int = 30, max_ths: float = 300.0
) -> str:
    """Return a horizontal bar showing this miner's hashrate vs ``max_ths``.

    The "chain yield" framing per the spec is per-miner — a miner with
    three hashboards reports a single fleet-rollup hashrate, so we draw
    one bar per miner labelled with model + hashrate. ``max_ths`` is the
    chart's right edge; values >= max render a full bar.
    """
    if bar_width <= 0:
        bar_width = 1
    ths = max(0.0, float(miner.hashrate_ths))
    cap = max(1.0, float(max_ths))
    filled = int(round((min(ths, cap) / cap) * bar_width))
    if filled < 0:
        filled = 0
    elif filled > bar_width:
        filled = bar_width
    return "█" * filled + "░" * (bar_width - filled)


# ---------------------------------------------------------------------------
# Nonce-stream canvas — pure model + Textual widget
# ---------------------------------------------------------------------------


@dataclass
class _StreamDrop:
    """One "raindrop" in the matrix-rain canvas."""

    col: int
    row: float
    speed: float            # rows per tick
    glyph: str
    flash_ticks: int = 0    # >0 = magenta head (accepted-share event)
    label: str = ""         # short text shown at the head (e.g. miner IP)


class NonceStreamModel:
    """Pure model for the matrix-rain canvas.

    Tested directly without Textual: ``step()`` advances drops by one
    tick and reaps any drop that has fallen past the canvas. ``render()``
    composes a Rich :class:`Text` of the current frame.
    """

    def __init__(
        self,
        *,
        width: int = 60,
        height: int = 12,
        max_drops: int = NONCE_STREAM_MAX_DROPS,
        mode: str = STREAM_MODE_RAIN,
        rng: random.Random | None = None,
    ) -> None:
        self.width = max(1, int(width))
        self.height = max(1, int(height))
        self.max_drops = max(1, int(max_drops))
        # Render mode — defaults to the shipped matrix-rain. The
        # starfield is an additive toggle; the spawn/step/data model is
        # identical for both (a starfield star *is* a stream drop, just
        # drawn as a parallax dot instead of a falling glyph).
        self.mode = mode if mode in STREAM_MODES else STREAM_MODE_RAIN
        self._rng = rng if rng is not None else random.Random()
        self._drops: list[_StreamDrop] = []

    def set_mode(self, mode: str) -> None:
        """Switch the render mode (rain ↔ starfield). No data is reset —
        the in-flight drops just render in the new idiom next frame."""
        if mode in STREAM_MODES:
            self.mode = mode

    def toggle_mode(self) -> str:
        """Cycle to the next render mode and return the new mode."""
        idx = STREAM_MODES.index(self.mode) if self.mode in STREAM_MODES else 0
        self.mode = STREAM_MODES[(idx + 1) % len(STREAM_MODES)]
        return self.mode

    @property
    def drops(self) -> list[_StreamDrop]:
        """Read-only view of the active drops (tests + introspection)."""
        return list(self._drops)

    def set_size(self, width: int, height: int) -> None:
        """Update the canvas size; clamp every drop's column to ``width-1``."""
        self.width = max(1, int(width))
        self.height = max(1, int(height))
        for d in self._drops:
            if d.col >= self.width:
                d.col = self.width - 1

    def spawn(
        self,
        *,
        label: str = "",
        accepted: bool = False,
        glyph: str | None = None,
    ) -> _StreamDrop:
        """Spawn one new drop. Caps at ``max_drops`` (oldest evicted).

        ``glyph`` overrides the label-derived glyph — used to surface
        the canonical ``▲`` (accepted) / ``✕`` (rejected) non-color
        status tokens in the stream so the drop carries a non-color
        signal, not just a cyan→magenta tint.
        """
        col = self._rng.randrange(0, self.width)
        glyph = glyph if glyph else _glyph_for_label(label, self._rng)
        speed = 0.6 + self._rng.random() * 0.9  # 0.6..1.5 rows/tick
        flash = ACCEPTED_SHARE_FLASH_TICKS if accepted else 0
        drop = _StreamDrop(
            col=col, row=0.0, speed=speed, glyph=glyph,
            flash_ticks=flash, label=label,
        )
        if len(self._drops) >= self.max_drops:
            # Evict the oldest (FIFO).
            self._drops.pop(0)
        self._drops.append(drop)
        return drop

    def step(self) -> None:
        """Advance all drops by one tick; drop any that fell past the bottom."""
        survivors: list[_StreamDrop] = []
        for d in self._drops:
            d.row += d.speed
            if d.flash_ticks > 0:
                d.flash_ticks -= 1
            if d.row < self.height + 1:
                survivors.append(d)
        self._drops = survivors

    def render(self) -> Text:
        """Return a Rich :class:`Text` of the current frame.

        Dispatches on :attr:`mode`. Both modes draw only the head of
        each drop so the Rich span count stays well under 250 on a
        typical 120×40 layout.
        """
        if self.mode == STREAM_MODE_STARFIELD:
            cells = self._starfield_cells()
        else:
            cells = self._rain_cells()
        return self._compose(cells)

    def _rain_cells(self) -> dict[tuple[int, int], tuple[str, Style]]:
        """Matrix-rain placement — the original (default) idiom.

        Each drop is one falling glyph at ``(int(row), col)``. cyan =
        ambient/own miner, magenta head = accepted-share flash.
        """
        rendered_cells: dict[tuple[int, int], tuple[str, Style]] = {}
        own_style = Style(color=Color.parse(_OWN_MINER_HEX), bold=True)
        flash_style = Style(color=Color.parse(_ACCEPTED_HEX), bold=True)
        for d in self._drops:
            row = int(d.row)
            if row < 0 or row >= self.height:
                continue
            col = d.col
            if col < 0 or col >= self.width:
                continue
            style = flash_style if d.flash_ticks > 0 else own_style
            rendered_cells[(row, col)] = (d.glyph, style)
        return rendered_cells

    def _starfield_cells(self) -> dict[tuple[int, int], tuple[str, Style]]:
        """Parallax-starfield placement — additive 1990-authentic idiom.

        Same drop data, reinterpreted as stars flying *out* of the
        screen centre (the Spaceballs / Andromeda Z-starfield). A drop's
        ``row`` progression is its Z-travel: it starts dim near the
        centre and drifts outward toward its ``col``, getting brighter
        (depth tier 0→1→2 = ``·`` → ``+`` → ``*``). Accepted-share
        drops flare bright magenta (the same flash_ticks plumbing the
        rain mode uses — left intact).
        """
        rendered_cells: dict[tuple[int, int], tuple[str, Style]] = {}
        flash_style = Style(color=Color.parse(_ACCEPTED_HEX), bold=True)
        cx = (self.width - 1) / 2.0
        cy = (self.height - 1) / 2.0
        # Normalise travel against the canvas height so a drop reaches
        # full depth (the screen edge) over its lifetime.
        max_travel = max(1.0, float(self.height))
        for d in self._drops:
            # Depth in [0, 1]: 0 = just spawned (centre), 1 = at edge.
            depth = min(1.0, max(0.0, d.row / max_travel))
            # Star position: lerp from centre toward (cy*ish row, col).
            # The horizontal target is the drop's column; the vertical
            # target spreads symmetrically so stars fan out, not just
            # rain down.
            tx = float(d.col)
            ty = cy + (d.col - cx) * (self.height / max(1.0, self.width))
            sx = int(round(cx + (tx - cx) * depth))
            sy = int(round(cy + (ty - cy) * depth))
            if sy < 0 or sy >= self.height or sx < 0 or sx >= self.width:
                continue
            tier = min(len(_STARFIELD_GLYPHS) - 1, int(depth * len(_STARFIELD_GLYPHS)))
            glyph = _STARFIELD_GLYPHS[tier]
            if d.flash_ticks > 0:
                style = flash_style
                glyph = "*"  # accepted-share star always flares brightest
            else:
                # Brightness ramps with depth: far = dim, near = full cyan.
                lerp = 0.45 + 0.55 * depth
                base = Color.parse(_OWN_MINER_HEX).get_truecolor()
                style = Style(
                    color=Color.from_rgb(
                        int(base.red * lerp),
                        int(base.green * lerp),
                        int(base.blue * lerp),
                    ),
                    bold=depth > 0.66,
                )
            rendered_cells[(sy, sx)] = (glyph, style)
        return rendered_cells

    def _compose(
        self, rendered_cells: dict[tuple[int, int], tuple[str, Style]]
    ) -> Text:
        """Span-bundle a sparse cell map into a Rich Text frame."""
        out = Text(no_wrap=True, overflow="ellipsis")
        for r in range(self.height):
            x = 0
            while x < self.width:
                cell = rendered_cells.get((r, x))
                if cell is None:
                    run_end = x + 1
                    while run_end < self.width and (r, run_end) not in rendered_cells:
                        run_end += 1
                    out.append(" " * (run_end - x))
                    x = run_end
                else:
                    ch, sty = cell
                    out.append(ch, style=sty)
                    x += 1
            if r != self.height - 1:
                out.append("\n")
        return out


def _glyph_for_label(label: str, rng: random.Random) -> str:
    """Pick a glyph for a drop. Stable-ish per-label so tests can assert."""
    if label:
        # Use the last hex-ish character of the label for a stable glyph.
        for ch in reversed(label):
            if ch.isalnum():
                return ch.upper()
    return rng.choice("0123456789ABCDEF$#*")


# ---------------------------------------------------------------------------
# FleetMapScreen
# ---------------------------------------------------------------------------


class FleetMapScreen(Screen):
    """Full-screen keygen fleet dashboard.

    Parameters
    ----------
    data_source
        Any :class:`MinerDataSource`. If ``None``, a
        :class:`MockDataSource` is constructed (matches MainScreen).
    enable_fx
        When False, the BounceScroller + RainbowBorderTimer +
        nonce-stream animation stay paused. The bar chart, header
        counters, and sparklines still update (cheap text refresh).
    on_accepted_share
        Optional callback invoked when an accepted-share log line is
        observed. Used by the CLI to bump the chiptune player.
        Defaults to a no-op so headless tests can run.
    """

    DEFAULT_CSS = """
    FleetMapScreen {
        background: #04060a;
    }
    #fleet-map-root {
        width: 1fr;
        height: 1fr;
        padding: 0;
    }
    #fleet-map-header {
        height: 3;
        width: 1fr;
        padding: 0 1;
        background: #04060a;
    }
    #fleet-map-row {
        width: 1fr;
        height: 1fr;
    }
    #fleet-map-left,
    #fleet-map-right {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
    }
    #fleet-map-bottom {
        height: auto;
        width: 1fr;
        padding: 0 1;
    }
    #fleet-map-fkey-bar {
        dock: bottom;
        height: 1;
        background: #0a0f18;
        color: #ffb000;
    }
    #fleet-map-sparklines,
    #fleet-map-stream,
    #fleet-map-chart {
        background: transparent;
    }
    .fleet-map-title {
        text-style: bold;
        color: #ffb000;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close", show=True, priority=True),
        Binding("f10", "close", "Quit", show=False),
        Binding("r", "refresh", "Refresh", show=True),
        # F2 toggles the nonce stream between matrix-rain (default)
        # and the additive parallax starfield.
        Binding("f2", "toggle_stream_mode", "Stream FX", show=True),
        # ``m`` forwards to the fleet host app's mute action (see
        # action_toggle_mute). Was a dead ``noop``; "M Mute" is truthful now.
        Binding("m", "toggle_mute", "Mute", show=False),
    ]

    def __init__(
        self,
        data_source: MinerDataSource | None = None,
        *,
        enable_fx: bool = True,
        on_accepted_share: Callable[[LogLine], None] | None = None,
        stream_mode: str = STREAM_MODE_RAIN,
        name: str | None = None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._data: MinerDataSource = data_source or MockDataSource()
        self._enable_fx = bool(enable_fx)
        self._on_accepted_share = on_accepted_share or (lambda _line: None)
        # Sparkline series — keyed by miner name; bounded deque so we
        # never leak memory if a long-running session keeps the screen
        # open.
        self._series: dict[str, deque[float]] = {}
        # Nonce-stream model — initialised lazily in on_mount once the
        # screen has a real size. Default mode is matrix-rain;
        # F2 toggles to the additive parallax starfield.
        self.stream = NonceStreamModel(
            width=60,
            height=12,
            mode=stream_mode if stream_mode in STREAM_MODES else STREAM_MODE_RAIN,
        )
        # Index of the last log line we processed — used as a positional
        # cursor so duplicate log text never causes lines to be skipped.
        self._last_seen_log_len: int = 0
        # Lifecycle widgets — filled in compose / on_mount.
        self._header_widget: Static | None = None
        self._sparklines_widget: Static | None = None
        self._stream_widget: Static | None = None
        self._chart_widget: Static | None = None
        self._scroller_widget = None  # BounceScroller | None
        self._rainbow_timer = None     # RainbowBorderTimer | None
        # Captured screen-scoped interval handles. on_mount fires 4
        # set_interval()s; on_unmount stops them so a dismissed
        # FleetMapScreen never leaks a still-firing header/sparkline/
        # chart/stream tick. Mirrors the decode_chars / group_tag
        # captured-handle idiom. NOTE: named `_fleet_timers` (NOT
        # `_timers`) — Textual's MessagePump base already owns a
        # `self._timers` set; shadowing it with a list breaks
        # set_interval's internal `self._timers.add(timer)`.
        self._fleet_timers: list = []

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        # Local imports so unit tests can import this module without
        # paying the widget-shim cost at import time.
        from ..widgets import BounceScroller, RainbowBorderTimer

        if self._enable_fx:
            self._rainbow_timer = RainbowBorderTimer(
                id="fleet-map-rainbow",
                frame_target="fleet-map-root",
            )
            yield self._rainbow_timer

        with Container(id="fleet-map-root", classes="rainbow-border"):
            self._header_widget = Static(
                self._render_header(),
                id="fleet-map-header",
                classes="fleet-map-title",
            )
            yield self._header_widget

            # Header scroller — gentle ±1 row sine, do NOT raise.
            self._scroller_widget = BounceScroller(
                "DCENT_OS FLEET MAP · KEYGEN AESTHETIC · "
                + "▓▒░ LIVE ░▒▓",
                id="fleet-map-scroller",
                height=3,
                amplitude=1,
                wavelength=0.08,
                paused=not self._enable_fx,
            )
            yield self._scroller_widget

            with Horizontal(id="fleet-map-row"):
                with Vertical(id="fleet-map-left"):
                    yield Static(
                        "░▒▓ PER-MINER SPARKLINES ▓▒░",
                        classes="fleet-map-title",
                    )
                    self._sparklines_widget = Static(
                        self._render_sparklines(),
                        id="fleet-map-sparklines",
                    )
                    yield self._sparklines_widget
                with Vertical(id="fleet-map-right"):
                    yield Static(
                        "░▒▓ LIVE NONCE STREAM ▓▒░",
                        classes="fleet-map-title",
                    )
                    self._stream_widget = Static(
                        self._render_stream(),
                        id="fleet-map-stream",
                    )
                    yield self._stream_widget

            with Container(id="fleet-map-bottom"):
                yield Static(
                    "░▒▓ CHAIN-YIELD ▓▒░",
                    classes="fleet-map-title",
                )
                self._chart_widget = Static(
                    self._render_chart(),
                    id="fleet-map-chart",
                )
                yield self._chart_widget

        yield Static(
            "▓ F2 Stream FX · R Refresh · M Mute · Esc/F10 Quit ▓",
            id="fleet-map-fkey-bar",
        )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_mount(self) -> None:
        # Seed sparkline series with the current snapshot so we don't
        # show empty bars on mount.
        for miner in self._data.devices():
            series = self._series.setdefault(
                miner.name, deque(maxlen=SPARKLINE_WINDOW_TICKS)
            )
            series.append(miner.hashrate_ths)

        # Resize the nonce-stream model to fit the right column.
        if self._stream_widget is not None:
            size = self._stream_widget.size
            if size.width > 0 and size.height > 0:
                self.stream.set_size(size.width, size.height)

        # Schedule periodic refreshes. The header / chart / sparkline
        # tick is 1 Hz; the nonce-stream tick is ~6 fps (only when FX
        # are on). Handles are captured so on_unmount can stop them
        # (screen-scoped self-re-arming intervals leak if the screen is
        # dismissed while the app keeps running).
        self._fleet_timers = [
            self.set_interval(HEADER_TICK_S, self._tick_header),
            self.set_interval(SPARKLINE_TICK_S, self._tick_sparklines),
            self.set_interval(CHART_TICK_S, self._tick_chart),
            # Always poll the data source for new log lines so we can
            # drop a share event into the canvas + ring the chiptune
            # hook. The tick honours --no-fx by skipping the canvas
            # update (we still call on_accepted_share so audio works
            # even when visuals are off).
            self.set_interval(NONCE_STREAM_TICK_S, self._tick_stream),
        ]

    def on_unmount(self) -> None:
        """Stop every screen-scoped interval.

        Mirrors the captured-handle / stop-on-unmount idiom in
        :mod:`dcent_toolbox.tui.fx.decode_chars` and
        :mod:`dcent_toolbox.tui.widgets.group_tag`. Without this, a
        dismissed FleetMapScreen keeps firing its header/sparkline/
        chart/stream ticks (and the stream tick keeps draining the log
        + spawning drops) against a screen the operator left.
        Defensive: a failed ``.stop()`` never breaks teardown.
        """
        for t in self._fleet_timers:
            try:
                t.stop()
            except Exception:  # noqa: BLE001 — teardown is best-effort
                pass
        self._fleet_timers = []

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def action_close(self) -> None:
        """Esc / F10 — pop back to MainScreen."""
        try:
            self.dismiss(None)
        except Exception:  # noqa: BLE001
            _LOG.debug("FleetMapScreen.dismiss suppressed", exc_info=True)

    def action_refresh(self) -> None:
        """Force an immediate refresh of every panel."""
        self._tick_header()
        self._tick_sparklines()
        self._tick_chart()
        self._tick_stream()

    def action_toggle_mute(self) -> None:
        """M — toggle the chiptune mute via the fleet host app.

        The screen doesn't own audio; the host app
        (:func:`dcent_toolbox.cli.commands.fleet._make_fleet_host_app`)
        owns the :class:`ChiptunePlayer`. Textual dispatches a
        screen-bound action against the *screen* namespace (no auto-bubble
        to the App), so forward to the host's ``action_toggle_mute``. Safe
        no-op when the host has no such action or no player.
        """
        try:
            app = self.app
            fn = getattr(app, "action_toggle_mute", None)
            if callable(fn):
                fn()
        except Exception:  # noqa: BLE001 — no active app / no host action
            _LOG.debug("FleetMapScreen mute delegate suppressed", exc_info=True)

    def action_noop(self) -> None:
        """Placeholder for reserved keys (none currently bound)."""
        return None

    def action_toggle_stream_mode(self) -> None:
        """F2 — flip the nonce stream between matrix-rain and starfield.

        This only switches the render idiom on the *same* nonce data +
        the same cyan/magenta accepted-share flash. Repaints immediately
        so the toggle feels instant even between stream ticks. No-op
        visual under --no-fx (the stream isn't animating then) but the
        mode still flips so re-enabling FX shows the chosen idiom.
        """
        new_mode = self.stream.toggle_mode()
        if self._stream_widget is not None:
            self._stream_widget.update(self.stream.render())
        try:
            label = (
                "parallax starfield"
                if new_mode == STREAM_MODE_STARFIELD
                else "matrix rain"
            )
            self.app.notify(f"nonce stream: {label}", timeout=2.0)
        except Exception:  # noqa: BLE001
            _LOG.debug("FleetMapScreen stream-mode notify suppressed", exc_info=True)

    # ------------------------------------------------------------------
    # Copperbar hashrate source (the fleet-map screen exposes its own
    # fleet rollup so a future fleet-map-scoped copperbar can reuse it
    # without re-summing).
    # ------------------------------------------------------------------
    def get_fleet_hashrate(self) -> float | None:
        """Total fleet hashrate in TH/s, or ``None`` if no fleet.

        Shaped to the :class:`~dcent_toolbox.tui.fx.raster_bars.RasterBars`
        ``get_hashrate`` contract (zero-arg, returns ``float | None``,
        never raises) so it can be passed straight through.
        """
        try:
            devices = self._data.devices()
            if not devices:
                return None
            return float(sum(m.hashrate_ths for m in devices))
        except Exception:  # noqa: BLE001
            return None

    # ------------------------------------------------------------------
    # Tick handlers
    # ------------------------------------------------------------------
    def _tick_header(self) -> None:
        if self._header_widget is not None:
            self._header_widget.update(self._render_header())

    def _tick_sparklines(self) -> None:
        # Capture one sample per miner per tick. Hashrate changes inside
        # the mock source are driven elsewhere; we just sample.
        for miner in self._data.devices():
            series = self._series.setdefault(
                miner.name, deque(maxlen=SPARKLINE_WINDOW_TICKS)
            )
            series.append(miner.hashrate_ths)
        if self._sparklines_widget is not None:
            self._sparklines_widget.update(self._render_sparklines())

    def _tick_chart(self) -> None:
        if self._chart_widget is not None:
            self._chart_widget.update(self._render_chart())

    def _tick_stream(self) -> None:
        # Always observe new log lines so chiptune still works under
        # --no-fx, but skip the visual update when FX are off.
        accepted_events = self._drain_accepted_share_events()

        if self._enable_fx:
            # Make sure the model size tracks the widget so resizes
            # don't strand drops off-screen.
            if self._stream_widget is not None:
                size = self._stream_widget.size
                if size.width > 0 and size.height > 0:
                    self.stream.set_size(size.width, size.height)
            # Spawn one ambient drop per tick + one per share event.
            # Accepted → magenta-flashing ``▲`` (non-color token).
            # Rejected → muted-red ``✕``, visual-only: accepted=False
            # so NO magenta flash, and the drain never rang
            # on_accepted_share for it → no sting either.
            self.stream.spawn(label="hash")
            for ev in accepted_events:
                try:
                    is_acc = ev.is_accepted
                except Exception:  # noqa: BLE001
                    is_acc = False
                if is_acc:
                    self.stream.spawn(
                        label=ev.text[:6],
                        accepted=True,
                        glyph=_ACCEPT_GLYPH,
                    )
                else:
                    # Rejected (silent visual-only): distinct ✕ glyph,
                    # NOT flagged accepted (no magenta flash).
                    self.stream.spawn(
                        label=ev.text[:6],
                        accepted=False,
                        glyph=_REJECT_GLYPH,
                    )
            self.stream.step()
            if self._stream_widget is not None:
                self._stream_widget.update(self.stream.render())

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _drain_accepted_share_events(self) -> list[LogLine]:
        """Return any new accepted-share log lines since the last tick.

        Uses ``_last_seen_log_len`` as a positional cursor so duplicate
        log text never causes events to be skipped. Calls
        ``on_accepted_share`` for each accepted event (chiptune hook).
        Classification routes through the canonical ``LogLine.is_accepted``
        (``data._kind_is_accepted``) — the **same single classifier** the
        main screen (``main.py::_drain_accepted_drop``) uses.

        Rejected lines (``LogLine.is_rejected``) are surfaced too but
        are **SILENT visual-only**: they spawn a distinct ``✕`` stream
        drop and are NEVER passed to ``on_accepted_share`` (no sting,
        no copper-flash — operator decision, load-bearing).
        """
        lines = self._data.log_lines()
        if not lines:
            self._last_seen_log_len = 0
            return []
        # The deque's maxlen means len(lines) can decrease on rollover;
        # reset the cursor so we don't index past the end.
        if len(lines) < self._last_seen_log_len:
            self._last_seen_log_len = 0
        new_lines = lines[self._last_seen_log_len:]
        self._last_seen_log_len = len(lines)

        events: list[LogLine] = []
        for line in new_lines:
            try:
                accepted = line.is_accepted
            except Exception:  # noqa: BLE001
                accepted = False
            try:
                rejected = (not accepted) and line.is_rejected
            except Exception:  # noqa: BLE001
                rejected = False
            if accepted:
                events.append(line)
                try:
                    self._on_accepted_share(line)
                except Exception:  # noqa: BLE001
                    _LOG.debug(
                        "FleetMapScreen on_accepted_share suppressed",
                        exc_info=True,
                    )
            elif rejected:
                # SILENT visual-only — surface the drop for the canvas
                # ✕ glyph but DO NOT call on_accepted_share (no sting,
                # no flash). _tick_stream re-checks line.is_accepted to
                # pick the flash colour, so a rejected line spawns a
                # plain (cyan, non-flashed) drop, not a magenta one.
                events.append(line)
        return events

    # ------------------------------------------------------------------
    # Renderers — pure (testable)
    # ------------------------------------------------------------------
    def _render_header(self) -> Text:
        stats = self._data.stats()
        devices = self._data.devices()
        total_hr = sum(m.hashrate_ths for m in devices) if devices else stats.hashrate_ths
        # Rough fleet-wide power proxy — utilization * 30 W per slot;
        # a placeholder until the Miner dataclass carries real wattage.
        # Keep the format stable for tests.
        total_power = sum(m.utilization for m in devices) * 30  # cheap proxy
        accepted = stats.accepted

        out = Text()
        out.append("FLEET MAP", style=Style(color=Color.parse(_HEADER_HEX), bold=True))
        out.append(" · ", style=Style(color=Color.parse(_DIM_HEX)))
        out.append(f"hashrate {total_hr:6.1f} TH/s", style=Style(color=Color.parse(_OWN_MINER_HEX), bold=True))
        out.append(" · ", style=Style(color=Color.parse(_DIM_HEX)))
        out.append(f"power ~{total_power:,} W", style=Style(color=Color.parse(_HEADER_HEX)))
        out.append(" · ", style=Style(color=Color.parse(_DIM_HEX)))
        out.append(f"accepted {accepted:,}", style=Style(color=Color.parse(_ACCEPTED_HEX), bold=True))
        return out

    def _render_sparklines(self) -> Text:
        devices = self._data.devices()
        out = Text()
        if not devices:
            out.append("(no miners)", style=Style(color=Color.parse(_DIM_HEX)))
            return out
        own_style = Style(color=Color.parse(_OWN_MINER_HEX), bold=True)
        for i, miner in enumerate(devices):
            series = list(self._series.get(miner.name, []))
            spark = render_sparkline(series, width=SPARKLINE_WINDOW_TICKS)
            out.append(f"{miner.name:<18}", style=Style(color=Color.parse(_HEADER_HEX)))
            out.append(" ")
            out.append(spark, style=own_style)
            out.append(f"  {miner.hashrate_ths:6.1f} TH/s", style=Style(color=Color.parse(_DIM_HEX)))
            if i != len(devices) - 1:
                out.append("\n")
        return out

    def _render_stream(self) -> Text:
        return self.stream.render()

    def _render_chart(self) -> Text:
        devices = self._data.devices()
        out = Text()
        if not devices:
            out.append("(no miners)", style=Style(color=Color.parse(_DIM_HEX)))
            return out
        own_style = Style(color=Color.parse(_OWN_MINER_HEX), bold=True)
        # Auto-scale to the highest miner so a 1-TH BitAxe doesn't get
        # dwarfed when the rest of the fleet is at 200 TH.
        max_ths = max((m.hashrate_ths for m in devices), default=100.0)
        max_ths = max(max_ths, 10.0)
        for i, miner in enumerate(devices):
            bar = render_chain_yield_bar(miner, bar_width=30, max_ths=max_ths)
            out.append(f"{miner.name:<18}", style=Style(color=Color.parse(_HEADER_HEX)))
            out.append(" ")
            out.append(bar, style=own_style)
            out.append(f"  {miner.hashrate_ths:6.1f} TH/s", style=Style(color=Color.parse(_DIM_HEX)))
            if i != len(devices) - 1:
                out.append("\n")
        return out


__all__ = [
    "FleetMapScreen",
    "NonceStreamModel",
    "render_sparkline",
    "render_chain_yield_bar",
    "SPARKLINE_WINDOW_TICKS",
    "NONCE_STREAM_TICK_S",
    "NONCE_STREAM_MAX_DROPS",
    "ACCEPTED_SHARE_FLASH_TICKS",
    "STREAM_MODE_RAIN",
    "STREAM_MODE_STARFIELD",
    "STREAM_MODES",
]
