# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Site map + physical rack/position heatmap (W10).

Loads a facility layout CSV (``ip,site,rack,row,position``), joins it with
live/cached fleet telemetry (temps + hashrate), and renders a hot/cold rack
overlay in the terminal (Rich) plus an optional self-contained HTML export.

Design contract:

* **Local-only and read-only with respect to miners.** This module owns NO
  miner I/O of its own. Telemetry is supplied via an injected callable
  (``TelemetryFn``) so the same code path is used live (CLI wires a real
  poll) and in tests (a mock dict). Nothing here scans, SSHes, or contacts
  a miner — the CLI layer decides whether to poll at all.
* **Pure layout + classification logic** so the grid math and hot/cold
  thresholds are unit-testable without a network.
* **Self-contained HTML** (inline CSS, no external assets / JS / fonts) so
  the export can be opened or emailed offline.

The CSV is the source of truth for *placement*; telemetry is best-effort.
A miner present in the CSV but absent from telemetry renders as ``offline``
(neither hot nor cold) rather than being dropped — the operator wants to see
the empty slot.
"""

from __future__ import annotations

import csv
import html
import io
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


# ---------------------------------------------------------------------------
# Telemetry seam
# ---------------------------------------------------------------------------

# A telemetry snapshot for one miner. Only ``temp_c`` and ``hashrate_ghs``
# are load-bearing for the heatmap, but the dict is passed through verbatim
# so callers can attach extra fields (model, power_w, ...) for the tooltip.
Telemetry = Dict[str, object]

# Injected telemetry provider: maps ip -> telemetry dict (or omits the ip
# entirely if the miner is unreachable). Synchronous + pure from this
# module's perspective; the CLI adapts its async poll into this shape.
TelemetryFn = Callable[[Sequence[str]], Dict[str, Telemetry]]


# ---------------------------------------------------------------------------
# Hot / cold classification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HeatThresholds:
    """Temperature classification bands (degrees Celsius).

    A cell's temperature is bucketed into one of five classes. Defaults are
    tuned for air-cooled Antminer-class hardware where intake-to-chip deltas
    push the "normal" band well above ambient:

    * ``cold``   : t < cold_c            (idle / underclocked / cool room)
    * ``cool``   : cold_c <= t < warm_c
    * ``warm``   : warm_c <= t < hot_c   (the healthy operating band)
    * ``hot``    : hot_c  <= t < crit_c  (running hot — watch it)
    * ``crit``   : t >= crit_c           (thermal danger)

    A miner with no telemetry classifies as ``offline``.
    """

    cold_c: float = 45.0
    warm_c: float = 60.0
    hot_c: float = 75.0
    crit_c: float = 85.0

    def __post_init__(self) -> None:
        bands = (self.cold_c, self.warm_c, self.hot_c, self.crit_c)
        if not all(isinstance(b, (int, float)) for b in bands):
            raise ValueError("heat thresholds must be numeric")
        # Strictly increasing — otherwise classification is ambiguous.
        for lo, hi in zip(bands, bands[1:]):
            if not lo < hi:
                raise ValueError(
                    f"heat thresholds must be strictly increasing, got {bands}"
                )

    def classify(self, temp_c: Optional[float]) -> str:
        """Return one of cold/cool/warm/hot/crit, or offline if temp is None."""
        if temp_c is None:
            return "offline"
        t = float(temp_c)
        if t < self.cold_c:
            return "cold"
        if t < self.warm_c:
            return "cool"
        if t < self.hot_c:
            return "warm"
        if t < self.crit_c:
            return "hot"
        return "crit"


# Visual vocabulary for each heat class — shared by the terminal and HTML
# renderers so the two stay in lock-step.
HEAT_CLASSES: Tuple[str, ...] = ("cold", "cool", "warm", "hot", "crit", "offline")

# (rich_style, hex_bg, hex_fg, label)
_HEAT_STYLE: Dict[str, Tuple[str, str, str, str]] = {
    "cold": ("bold white on blue", "#1e3a8a", "#e0f2ff", "COLD"),
    "cool": ("bold black on cyan", "#0891b2", "#06283d", "COOL"),
    "warm": ("bold black on green", "#16a34a", "#052e16", "WARM"),
    "hot": ("bold black on yellow", "#eab308", "#3a2f00", "HOT"),
    "crit": ("bold white on red", "#dc2626", "#fff5f5", "CRIT"),
    "offline": ("dim white on grey23", "#374151", "#9ca3af", "----"),
}


def heat_style(klass: str) -> Tuple[str, str, str, str]:
    """Return (rich_style, hex_bg, hex_fg, label) for a heat class."""
    return _HEAT_STYLE.get(klass, _HEAT_STYLE["offline"])


# ---------------------------------------------------------------------------
# Layout model
# ---------------------------------------------------------------------------

REQUIRED_COLUMNS: Tuple[str, ...] = ("ip", "site", "rack", "row", "position")


@dataclass
class SlotPlacement:
    """One row of the facility layout CSV (a physical slot)."""

    ip: str
    site: str
    rack: str
    row: int
    position: int

    # Telemetry-joined fields (filled by :func:`build_sitemap`).
    temp_c: Optional[float] = None
    hashrate_ghs: Optional[float] = None
    online: bool = False
    heat_class: str = "offline"
    extra: Telemetry = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "site": self.site,
            "rack": self.rack,
            "row": self.row,
            "position": self.position,
            "temp_c": self.temp_c,
            "hashrate_ghs": self.hashrate_ghs,
            "online": self.online,
            "heat_class": self.heat_class,
        }


class LayoutError(ValueError):
    """Raised when the facility layout CSV is malformed."""


def parse_layout_csv(text: str) -> List[SlotPlacement]:
    """Parse a facility layout CSV string into placements.

    Required columns (header row, case-insensitive, any order):
    ``ip, site, rack, row, position``. Extra columns are ignored.

    Validation (raises :class:`LayoutError`):

    * missing required column(s);
    * empty ip / site / rack;
    * non-integer / negative row or position;
    * duplicate (site, rack, row, position) physical slot;
    * duplicate ip (an IP can only live in one slot).

    Blank lines and ``#``-prefixed comment lines are skipped. An empty
    payload (no data rows) raises — an empty site map is almost always a
    user error (wrong file) and silently rendering nothing is worse.
    """
    if not text or not text.strip():
        raise LayoutError("layout CSV is empty")

    # Strip comment + blank lines before handing to csv (csv has no comment
    # support). Keep the header wherever it lands.
    lines = [
        ln for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not lines:
        raise LayoutError("layout CSV has no usable rows")

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if reader.fieldnames is None:
        raise LayoutError("layout CSV has no header row")

    # Normalize header names (case-insensitive, trimmed).
    norm = {(name or "").strip().lower(): name for name in reader.fieldnames}
    missing = [c for c in REQUIRED_COLUMNS if c not in norm]
    if missing:
        raise LayoutError(
            f"layout CSV missing required column(s): {', '.join(missing)} "
            f"(have: {', '.join(reader.fieldnames)})"
        )

    placements: List[SlotPlacement] = []
    seen_slots: Dict[Tuple[str, str, int, int], str] = {}
    seen_ips: Dict[str, int] = {}

    for lineno, raw in enumerate(reader, start=2):
        def get(col: str) -> str:
            return (raw.get(norm[col]) or "").strip()

        ip = get("ip")
        site = get("site")
        rack = get("rack")
        row_s = get("row")
        pos_s = get("position")

        if not ip:
            raise LayoutError(f"row {lineno}: empty ip")
        if not site:
            raise LayoutError(f"row {lineno}: empty site")
        if not rack:
            raise LayoutError(f"row {lineno}: empty rack")

        try:
            row_i = int(row_s)
        except ValueError:
            raise LayoutError(f"row {lineno}: row must be an integer, got {row_s!r}")
        try:
            pos_i = int(pos_s)
        except ValueError:
            raise LayoutError(
                f"row {lineno}: position must be an integer, got {pos_s!r}"
            )
        if row_i < 0:
            raise LayoutError(f"row {lineno}: row must be >= 0, got {row_i}")
        if pos_i < 0:
            raise LayoutError(f"row {lineno}: position must be >= 0, got {pos_i}")

        slot_key = (site, rack, row_i, pos_i)
        if slot_key in seen_slots:
            raise LayoutError(
                f"row {lineno}: duplicate slot {site}/{rack} row {row_i} "
                f"position {pos_i} (already taken by {seen_slots[slot_key]})"
            )
        if ip in seen_ips:
            raise LayoutError(
                f"row {lineno}: duplicate ip {ip} (already at row {seen_ips[ip]})"
            )

        seen_slots[slot_key] = ip
        seen_ips[ip] = lineno
        placements.append(
            SlotPlacement(ip=ip, site=site, rack=rack, row=row_i, position=pos_i)
        )

    if not placements:
        raise LayoutError("layout CSV has a header but no data rows")

    return placements


def parse_layout_file(path: str) -> List[SlotPlacement]:
    """Read + parse a facility layout CSV from disk (utf-8, BOM tolerant)."""
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        return parse_layout_csv(fh.read())


# ---------------------------------------------------------------------------
# Telemetry join + grid build
# ---------------------------------------------------------------------------

def _coerce_float(value: object) -> Optional[float]:
    if value is None:
        return None
    try:
        f = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return f


def _max_temp(t: Telemetry) -> Optional[float]:
    """Pull a representative temperature from a telemetry dict.

    Accepts either a scalar ``temp_c`` / ``temp`` or a list of ``temps``
    (uses the max — the hottest sensor is what matters for a heatmap).
    """
    for key in ("temp_c", "temp", "temperature"):
        if key in t:
            v = _coerce_float(t[key])
            if v is not None:
                return v
    temps = t.get("temps")
    if isinstance(temps, (list, tuple)) and temps:
        vals = [v for v in (_coerce_float(x) for x in temps) if v is not None]
        if vals:
            return max(vals)
    return None


def _hashrate(t: Telemetry) -> Optional[float]:
    for key in ("hashrate_ghs", "hashrate", "ghs"):
        if key in t:
            v = _coerce_float(t[key])
            if v is not None:
                return v
    return None


@dataclass
class RackGrid:
    """A single rack laid out as a row x position grid of slots."""

    site: str
    rack: str
    rows: int                       # max row index + 1 (0-based dense grid)
    positions: int                  # max position index + 1
    # grid[row][position] -> SlotPlacement or None (empty physical slot)
    grid: List[List[Optional[SlotPlacement]]]
    slots: List[SlotPlacement]      # only the occupied slots, in CSV order

    def cell(self, row: int, position: int) -> Optional[SlotPlacement]:
        if 0 <= row < self.rows and 0 <= position < self.positions:
            return self.grid[row][position]
        return None

    @property
    def online_count(self) -> int:
        return sum(1 for s in self.slots if s.online)

    @property
    def hottest(self) -> Optional[SlotPlacement]:
        candidates = [s for s in self.slots if s.temp_c is not None]
        if not candidates:
            return None
        return max(candidates, key=lambda s: s.temp_c or float("-inf"))

    @property
    def total_hashrate_ghs(self) -> float:
        return sum(s.hashrate_ghs or 0.0 for s in self.slots)


@dataclass
class SiteMap:
    """The full facility: placements + per-rack grids + classification."""

    placements: List[SlotPlacement]
    racks: List[RackGrid]
    thresholds: HeatThresholds

    @property
    def sites(self) -> List[str]:
        seen: List[str] = []
        for r in self.racks:
            if r.site not in seen:
                seen.append(r.site)
        return seen

    def class_counts(self) -> Dict[str, int]:
        counts = {k: 0 for k in HEAT_CLASSES}
        for s in self.placements:
            counts[s.heat_class] = counts.get(s.heat_class, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "sites": self.sites,
            "rack_count": len(self.racks),
            "miner_count": len(self.placements),
            "online_count": sum(1 for s in self.placements if s.online),
            "class_counts": self.class_counts(),
            "thresholds": {
                "cold_c": self.thresholds.cold_c,
                "warm_c": self.thresholds.warm_c,
                "hot_c": self.thresholds.hot_c,
                "crit_c": self.thresholds.crit_c,
            },
            "racks": [
                {
                    "site": r.site,
                    "rack": r.rack,
                    "rows": r.rows,
                    "positions": r.positions,
                    "online_count": r.online_count,
                    "total_hashrate_ghs": round(r.total_hashrate_ghs, 2),
                    "slots": [s.to_dict() for s in r.slots],
                }
                for r in self.racks
            ],
        }


def _build_rack_grid(site: str, rack: str, slots: List[SlotPlacement]) -> RackGrid:
    max_row = max((s.row for s in slots), default=-1)
    max_pos = max((s.position for s in slots), default=-1)
    rows = max_row + 1
    positions = max_pos + 1
    grid: List[List[Optional[SlotPlacement]]] = [
        [None for _ in range(positions)] for _ in range(rows)
    ]
    for s in slots:
        grid[s.row][s.position] = s
    return RackGrid(
        site=site, rack=rack, rows=rows, positions=positions, grid=grid, slots=slots
    )


def build_sitemap(
    placements: List[SlotPlacement],
    telemetry: Optional[Dict[str, Telemetry]] = None,
    thresholds: Optional[HeatThresholds] = None,
) -> SiteMap:
    """Join placements with telemetry and build per-rack grids.

    ``telemetry`` maps ip -> telemetry dict; missing IPs are treated as
    offline. The placements are mutated in place with the joined values
    (temp/hashrate/heat_class/online) and grouped into :class:`RackGrid`
    objects, ordered by (site, rack) with a natural-ish numeric-aware sort.
    """
    thresholds = thresholds or HeatThresholds()
    telemetry = telemetry or {}

    for s in placements:
        tel = telemetry.get(s.ip)
        if tel is None:
            s.online = False
            s.temp_c = None
            s.hashrate_ghs = None
            s.heat_class = "offline"
            s.extra = {}
            continue
        s.online = True
        s.temp_c = _max_temp(tel)
        s.hashrate_ghs = _hashrate(tel)
        s.heat_class = thresholds.classify(s.temp_c)
        s.extra = dict(tel)

    # Group by (site, rack).
    grouped: Dict[Tuple[str, str], List[SlotPlacement]] = {}
    for s in placements:
        grouped.setdefault((s.site, s.rack), []).append(s)

    racks: List[RackGrid] = [
        _build_rack_grid(site, rack, slots)
        for (site, rack), slots in sorted(grouped.items(), key=_rack_sort_key)
    ]
    return SiteMap(placements=placements, racks=racks, thresholds=thresholds)


def _natkey(value: str) -> Tuple:
    """Natural-ish sort key: split digit runs so rack2 < rack10."""
    parts: List[object] = []
    num = ""
    for ch in value:
        if ch.isdigit():
            num += ch
        else:
            if num:
                parts.append((1, int(num)))
                num = ""
            parts.append((0, ch.lower()))
    if num:
        parts.append((1, int(num)))
    return tuple(parts)


def _rack_sort_key(item: Tuple[Tuple[str, str], List[SlotPlacement]]) -> Tuple:
    (site, rack), _ = item
    return (_natkey(site), _natkey(rack))


# ---------------------------------------------------------------------------
# Convenience: build straight from CSV + an injected telemetry provider
# ---------------------------------------------------------------------------

def load_sitemap(
    csv_text: str,
    telemetry_fn: Optional[TelemetryFn] = None,
    thresholds: Optional[HeatThresholds] = None,
) -> SiteMap:
    """Parse CSV text, pull telemetry via the injected fn, and build the map.

    ``telemetry_fn`` receives the list of IPs in the layout and returns an
    ip->telemetry dict. It is the *only* seam that may touch the network —
    and in this module it never does; the CLI passes a real poll, tests
    pass a mock. If ``telemetry_fn`` is None the map renders structure-only
    (everything offline), which is a legitimate "just show me the layout"
    mode.
    """
    placements = parse_layout_csv(csv_text)
    telemetry: Dict[str, Telemetry] = {}
    if telemetry_fn is not None:
        ips = [p.ip for p in placements]
        telemetry = telemetry_fn(ips) or {}
    return build_sitemap(placements, telemetry, thresholds)


# ---------------------------------------------------------------------------
# Terminal (Rich) renderer
# ---------------------------------------------------------------------------

def _cell_text(slot: Optional[SlotPlacement]) -> Text:
    """Render one grid cell as styled Rich text."""
    if slot is None:
        return Text(" · ", style="grey15")
    style, _, _, _ = heat_style(slot.heat_class)
    if slot.temp_c is not None:
        label = f"{slot.temp_c:>3.0f}"
    else:
        label = "off"
    return Text(f" {label} ", style=style)


def render_rack_table(rack: RackGrid) -> Table:
    """Render a single rack as a Rich grid table (rows x positions)."""
    subtitle = (
        f"{rack.online_count}/{len(rack.slots)} online · "
        f"{rack.total_hashrate_ghs / 1000:.1f} TH/s"
    )
    hot = rack.hottest
    if hot is not None and hot.temp_c is not None:
        subtitle += f" · hottest {hot.temp_c:.0f}C @ r{hot.row}p{hot.position}"

    table = Table(
        title=f"[bold]{rack.site} / {rack.rack}[/bold]",
        caption=subtitle,
        show_lines=True,
        pad_edge=False,
    )
    table.add_column("row\\pos", justify="right", style="bold dim", no_wrap=True)
    for p in range(rack.positions):
        table.add_column(str(p), justify="center", no_wrap=True)

    for r in range(rack.rows):
        cells = [Text(str(r), style="bold dim")]
        for p in range(rack.positions):
            cells.append(_cell_text(rack.cell(r, p)))
        table.add_row(*cells)

    return table


def render_legend() -> Text:
    """Color legend matching the heat classes."""
    legend = Text("Legend: ", style="bold")
    for klass in HEAT_CLASSES:
        style, _, _, label = heat_style(klass)
        legend.append(f" {label} ", style=style)
        legend.append(" ")
    return legend


def render_sitemap(sitemap: SiteMap, console: Optional[Console] = None) -> None:
    """Print the full site map heatmap to the terminal."""
    if console is None:
        console = Console()

    counts = sitemap.class_counts()
    online = sum(1 for s in sitemap.placements if s.online)
    header = (
        f"[bold]Site Map[/bold] — {len(sitemap.sites)} site(s), "
        f"{len(sitemap.racks)} rack(s), {len(sitemap.placements)} miner(s), "
        f"{online} online\n"
        f"[dim]hot/cold bands (C): "
        f"cold<{sitemap.thresholds.cold_c:.0f} · "
        f"warm>={sitemap.thresholds.warm_c:.0f} · "
        f"hot>={sitemap.thresholds.hot_c:.0f} · "
        f"crit>={sitemap.thresholds.crit_c:.0f}[/dim]\n"
        f"[dim]counts: "
        + " · ".join(f"{k}={counts.get(k, 0)}" for k in HEAT_CLASSES)
        + "[/dim]"
    )
    console.print(Panel(header, border_style="cyan"))
    console.print(render_legend())
    console.print()

    for rack in sitemap.racks:
        console.print(render_rack_table(rack))
        console.print()


# ---------------------------------------------------------------------------
# Self-contained HTML export
# ---------------------------------------------------------------------------

def render_html(sitemap: SiteMap, title: str = "DCENT Site Map") -> str:
    """Render the site map to a single self-contained HTML document.

    Inline CSS only, no external assets / JS / web fonts — the file opens
    offline and survives being emailed around. Returns the HTML string;
    the caller writes it to disk.
    """
    esc = html.escape
    counts = sitemap.class_counts()
    online = sum(1 for s in sitemap.placements if s.online)

    parts: List[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head>')
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>{esc(title)}</title>")
    parts.append("<style>")
    parts.append(_HTML_CSS)
    parts.append("</style></head><body>")

    parts.append(f'<h1>{esc(title)}</h1>')
    parts.append('<div class="meta">')
    parts.append(
        f'<span>{len(sitemap.sites)} site(s)</span>'
        f'<span>{len(sitemap.racks)} rack(s)</span>'
        f'<span>{len(sitemap.placements)} miner(s)</span>'
        f'<span>{online} online</span>'
    )
    parts.append("</div>")

    # Legend.
    parts.append('<div class="legend">')
    for klass in HEAT_CLASSES:
        _, bg, fg, label = heat_style(klass)
        n = counts.get(klass, 0)
        parts.append(
            f'<span class="chip" style="background:{bg};color:{fg}">'
            f'{esc(label)} ({n})</span>'
        )
    parts.append("</div>")

    t = sitemap.thresholds
    parts.append(
        f'<p class="bands">Bands (&deg;C): cold&lt;{t.cold_c:.0f} &middot; '
        f'warm&ge;{t.warm_c:.0f} &middot; hot&ge;{t.hot_c:.0f} &middot; '
        f'crit&ge;{t.crit_c:.0f}</p>'
    )

    for rack in sitemap.racks:
        parts.append('<section class="rack">')
        hottest_txt = ""
        hot = rack.hottest
        if hot is not None and hot.temp_c is not None:
            hottest_txt = (
                f' &middot; hottest {hot.temp_c:.0f}&deg;C '
                f'@ r{hot.row}p{hot.position}'
            )
        parts.append(
            f'<h2>{esc(rack.site)} / {esc(rack.rack)}</h2>'
            f'<p class="rackmeta">{rack.online_count}/{len(rack.slots)} online '
            f'&middot; {rack.total_hashrate_ghs / 1000:.1f} TH/s{hottest_txt}</p>'
        )
        parts.append('<table class="grid">')
        # Header row of positions.
        parts.append("<tr><th>row\\pos</th>")
        for p in range(rack.positions):
            parts.append(f"<th>{p}</th>")
        parts.append("</tr>")
        for r in range(rack.rows):
            parts.append(f'<tr><th class="rowhdr">{r}</th>')
            for p in range(rack.positions):
                slot = rack.cell(r, p)
                parts.append(_html_cell(slot))
            parts.append("</tr>")
        parts.append("</table>")
        parts.append("</section>")

    parts.append("</body></html>")
    return "".join(parts)


def _html_cell(slot: Optional[SlotPlacement]) -> str:
    esc = html.escape
    if slot is None:
        return '<td class="empty">&middot;</td>'
    _, bg, fg, _ = heat_style(slot.heat_class)
    if slot.temp_c is not None:
        big = f"{slot.temp_c:.0f}&deg;C"
    else:
        big = "offline"
    hr = ""
    if slot.hashrate_ghs is not None:
        hr = f"{slot.hashrate_ghs / 1000:.1f} TH/s"
    tooltip = f"{slot.ip} — {slot.heat_class}"
    return (
        f'<td class="cell" title="{esc(tooltip)}" '
        f'style="background:{bg};color:{fg}">'
        f'<div class="ip">{esc(slot.ip)}</div>'
        f'<div class="temp">{big}</div>'
        f'<div class="hr">{esc(hr)}</div>'
        f"</td>"
    )


def export_html(sitemap: SiteMap, path: str, title: str = "DCENT Site Map") -> str:
    """Render + write the HTML site map to ``path``. Returns the path."""
    doc = render_html(sitemap, title=title)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return path


_HTML_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px;
  background: #04060a; color: #e8fffb;
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
}
h1 { margin: 0 0 8px; font-size: 22px; letter-spacing: 1px; }
h2 { margin: 24px 0 4px; font-size: 16px; color: #1ff0ff; }
.meta { display: flex; gap: 16px; color: #5a6a72; font-size: 13px; margin-bottom: 12px; }
.meta span::before { content: "\\2022 "; color: #39ff14; }
.legend { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.chip {
  padding: 4px 10px; border-radius: 4px; font-size: 12px;
  font-weight: 700; letter-spacing: 1px;
}
.bands { color: #5a6a72; font-size: 12px; margin: 4px 0 8px; }
.rackmeta { color: #5a6a72; font-size: 12px; margin: 0 0 8px; }
.rack { margin-bottom: 28px; }
table.grid { border-collapse: separate; border-spacing: 4px; }
table.grid th {
  color: #5a6a72; font-size: 11px; font-weight: 600;
  text-align: center; padding: 2px 6px;
}
th.rowhdr { text-align: right; }
td.cell {
  min-width: 84px; padding: 6px 8px; border-radius: 6px;
  text-align: center; vertical-align: middle;
}
td.empty {
  min-width: 84px; color: #1f2933; text-align: center;
  border: 1px dashed #1f2933; border-radius: 6px;
}
td.cell .ip { font-size: 11px; opacity: 0.85; }
td.cell .temp { font-size: 16px; font-weight: 700; }
td.cell .hr { font-size: 11px; opacity: 0.85; }
"""
