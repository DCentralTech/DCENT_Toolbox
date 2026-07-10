# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetMatrixScreen — chiptune-soundtracked status grid.

Sister screen to :class:`FleetMapScreen`. Where the map shows
sparklines + live nonce rain + chain-yield bars, the matrix is a flat,
dense :class:`DataTable` of every miner with model / OS / hashrate /
temp / utilization / status. Cell colour cycles via the shared
:class:`RainbowHueTicker` so the grid reads as a keygen status board.

Layout:

    +-----------------------------------------------------------------+
    |  ░▒▓ DCENT_OS FLEET MATRIX ▓▒░  · N miners · total TH/s         |
    +-----------------------------------------------------------------+
    |  # | Name        | OS         | Hash    | Temp | Util |  Status   |
    |  - | ----------- | ---------- | ------- | ---- | ---- | --------- |
    |  ... DataTable rows backed by MinerDataSource.devices() ...     |
    +-----------------------------------------------------------------+
    |  R Scan · M Mute · F10 Quit                                     |
    +-----------------------------------------------------------------+

Design notes:

* Cells colour-cycle via the rainbow hue ticker — *background* tint
  stays neutral; the cycle drives the foreground colour of the
  "Hash" column header / status pill so the grid feels alive without
  flicker.
* Footer reads "R Scan · M Mute · F10 Quit" verbatim — every advertised
  key is wired (``R`` refreshes the grid from the data source, ``M``
  bubbles to the host app's mute action). No dead controls.
* On an empty fleet the grid shows a "(no miners — press R to scan)"
  placeholder row and the header reads "0 miners · press R to scan",
  mirroring :class:`FleetMapScreen`'s "(no miners)" state.
* Honours ``--no-fx``: when disabled, the rainbow tick is not mounted,
  and the table renders with a static cyan accent.
* Backed by :class:`MinerDataSource` — reuses the same protocol the
  map screen and main screen consume.
* Read-only on miners.
"""

from __future__ import annotations

import colorsys
import logging
from typing import Optional

from rich.color import Color
from rich.style import Style
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Static

from ..data import Miner, MinerDataSource, MockDataSource


_LOG = logging.getLogger(__name__)


# Rainbow tick interval. The tick only re-renders the single header
# Static (DataTable doesn't expose per-cell style updates without a
# full rebuild — see _tick_hue), so 9 of every 10 ticks at 10 Hz were
# pure cost with zero extra visible output. 2 Hz (0.5 s) still reads
# as a live hue cycle on the header pill and cuts the wasted work 5×.
# The hue advance below self-scales with this constant so the 2.8 s
# full-sweep period is preserved unchanged.
MATRIX_RAINBOW_TICK_S: float = 0.5

# DataTable refresh — 2 s is plenty for a status grid; same cadence as
# the main fleet polling default.
MATRIX_TABLE_TICK_S: float = 2.0


def _hue_to_color(hue: float) -> Color:
    """Convert a [0..1) turn-value to an HSL(hue, 100%, 62%) RGB Color."""
    r, g, b = colorsys.hls_to_rgb(hue % 1.0, 0.62, 1.0)
    return Color.from_rgb(int(r * 255), int(g * 255), int(b * 255))


class FleetMatrixScreen(Screen):
    """Chiptune-soundtracked status grid.

    Parameters
    ----------
    data_source
        Any :class:`MinerDataSource`. Defaults to :class:`MockDataSource`.
    enable_fx
        When False, the rainbow hue ticker is not mounted; cells render
        with a static cyan accent.
    """

    DEFAULT_CSS = """
    FleetMatrixScreen {
        background: #04060a;
    }
    #fleet-matrix-root {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
    }
    #fleet-matrix-header {
        height: 3;
        width: 1fr;
        color: #39ff14;
        text-style: bold;
    }
    #fleet-matrix-table {
        height: 1fr;
        width: 1fr;
    }
    #fleet-matrix-fkey-bar {
        dock: bottom;
        height: 1;
        background: #0a0f18;
        color: #ffb000;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close", show=True, priority=True),
        Binding("f10", "close", "Quit", show=False),
        Binding("r", "refresh", "Scan", show=True),
        # ``m`` has no screen-level handler — Textual bubbles the
        # ``toggle_mute`` action up to the fleet host app, which owns the
        # ChiptunePlayer. (Was a dead ``noop``; "M Mute" is now truthful.)
        Binding("m", "toggle_mute", "Mute", show=True),
    ]

    def __init__(
        self,
        data_source: Optional[MinerDataSource] = None,
        *,
        enable_fx: bool = True,
        name: Optional[str] = None,
        id: Optional[str] = None,  # noqa: A002
        classes: Optional[str] = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._data: MinerDataSource = data_source or MockDataSource()
        self._enable_fx = bool(enable_fx)
        self._hue: float = 0.0
        # Lifecycle widgets.
        self._table: Optional[DataTable] = None
        self._header: Optional[Static] = None
        # Screen-scoped interval handles, captured in on_mount and
        # stopped in on_unmount. A pushed/dismissed Screen whose
        # set_interval handles aren't cancelled keeps re-rendering an
        # unwatched grid forever (screen-timer leak).
        self._table_timer = None
        self._rainbow_timer = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Container(id="fleet-matrix-root"):
            self._header = Static(
                self._render_header(),
                id="fleet-matrix-header",
            )
            yield self._header
            self._table = DataTable(
                id="fleet-matrix-table",
                show_cursor=True,
                cursor_type="row",
                zebra_stripes=True,
            )
            yield self._table
        yield Static(
            "▓ R Scan · M Mute · F10 Quit ▓",
            id="fleet-matrix-fkey-bar",
        )
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_mount(self) -> None:
        self._setup_table()
        self._refresh_table()
        # Capture both interval handles so on_unmount can cancel them;
        # the rainbow tick is only armed under --no-fx-off (enable_fx).
        self._table_timer = self.set_interval(
            MATRIX_TABLE_TICK_S, self._refresh_table
        )
        if self._enable_fx:
            self._rainbow_timer = self.set_interval(
                MATRIX_RAINBOW_TICK_S, self._tick_hue
            )

    def on_unmount(self) -> None:
        """Cancel whichever screen-scoped intervals were started.

        FleetMatrixScreen is a pushable Screen; without this its table
        + rainbow ``set_interval`` callbacks survive dismissal and keep
        re-rendering an unwatched grid (screen-timer leak).
        Mirrors the ``decode_chars`` / ``group_tag`` on_unmount pattern.
        """
        for attr in ("_table_timer", "_rainbow_timer"):
            timer = getattr(self, attr, None)
            if timer is not None:
                try:
                    timer.stop()
                except Exception:  # noqa: BLE001
                    pass
                setattr(self, attr, None)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def action_close(self) -> None:
        try:
            self.dismiss(None)
        except Exception:  # noqa: BLE001
            _LOG.debug("FleetMatrixScreen.dismiss suppressed", exc_info=True)

    def action_refresh(self) -> None:
        """R — force an immediate re-read of the grid from the data source.

        The background data source (live discovery / poll loop) owns the
        actual network scan; this re-pulls its current view so the
        advertised "press R to scan" is truthful even between timer ticks.
        """
        self._refresh_table()

    def action_toggle_mute(self) -> None:
        """M — toggle the chiptune mute.

        The screen doesn't own audio; the fleet host app
        (:func:`dcent_toolbox.cli.commands.fleet._make_fleet_host_app`)
        owns the :class:`ChiptunePlayer`. Textual dispatches a
        screen-bound action against the *screen* namespace (it does not
        auto-bubble to the App), so we forward to the host app's
        ``action_toggle_mute`` here. Safe no-op when the host has no such
        action (e.g. a bare test harness) or no player.
        """
        try:
            app = self.app
            fn = getattr(app, "action_toggle_mute", None)
            if callable(fn):
                fn()
        except Exception:  # noqa: BLE001 — no active app / no host action
            _LOG.debug("FleetMatrixScreen mute delegate suppressed", exc_info=True)

    def action_noop(self) -> None:
        return None

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _setup_table(self) -> None:
        if self._table is None:
            return
        # Older / newer Textual versions expose the column collection
        # under either ``column_count`` (newer) or ``columns`` (older).
        existing = (
            getattr(self._table, "column_count", None)
            if hasattr(self._table, "column_count")
            else len(getattr(self._table, "columns", {}) or {})
        )
        if existing:
            return
        self._table.add_columns(
            "#", "Name", "OS", "Hash", "Temp", "Util", "Status",
        )

    def _refresh_table(self) -> None:
        if self._table is None:
            return
        # Rebuild rows — small fleet sizes (1-50) so this is cheap.
        self._table.clear()
        accent_color = (
            _hue_to_color(self._hue) if self._enable_fx
            else Color.parse("#1ff0ff")
        )
        accent_style = Style(color=accent_color, bold=True)
        dim_style = Style(color=Color.parse("#5a6a72"))
        devices = self._data.devices()
        if not devices:
            # Empty-fleet placeholder so the matrix doesn't render a bare
            # cleared grid — mirrors FleetMapScreen's "(no miners)" state.
            self._table.add_row(
                "-",
                Text("(no miners — press R to scan)", style=dim_style),
                "", "", "", "", "",
            )
        else:
            for i, miner in enumerate(devices):
                status_text = Text(miner.status_label, style=accent_style)
                hash_text = Text(f"{miner.hashrate_ths:6.1f} TH/s", style=accent_style)
                self._table.add_row(
                    str(i + 1),
                    miner.name,
                    miner.os_label,
                    hash_text,
                    Text(f"{miner.temp_c:>3d}C", style=dim_style),
                    Text(f"{miner.utilization:>3d}%", style=dim_style),
                    status_text,
                )
        if self._header is not None:
            self._header.update(self._render_header())

    def _tick_hue(self) -> None:
        self._hue = (self._hue + MATRIX_RAINBOW_TICK_S / 2.8) % 1.0
        # Re-render just the accented cells; rebuilding the whole table
        # at 10 Hz would be wasteful on a 50-row grid. Skip when there
        # is no table to update.
        if self._table is None:
            return
        try:
            # DataTable doesn't expose per-cell style updates without a
            # rebuild, so cap the rainbow effect to the header pill —
            # cheap, single-Static update.
            if self._header is not None:
                self._header.update(self._render_header())
        except Exception:  # noqa: BLE001
            _LOG.debug("FleetMatrixScreen rainbow tick suppressed", exc_info=True)

    def _render_header(self) -> Text:
        devices = self._data.devices()
        total = sum(m.hashrate_ths for m in devices)
        accent_color = (
            _hue_to_color(self._hue) if self._enable_fx
            else Color.parse("#1ff0ff")
        )
        out = Text()
        out.append("░▒▓ DCENT_OS FLEET MATRIX ▓▒░", style=Style(color=accent_color, bold=True))
        out.append("  ·  ", style=Style(color=Color.parse("#5a6a72")))
        if devices:
            out.append(
                f"{len(devices)} miners · {total:.1f} TH/s total",
                style=Style(color=Color.parse("#e8fffb")),
            )
        else:
            out.append(
                "0 miners · press R to scan",
                style=Style(color=Color.parse("#ffb000")),
            )
        return out


__all__ = [
    "FleetMatrixScreen",
    "MATRIX_RAINBOW_TICK_S",
    "MATRIX_TABLE_TICK_S",
]
