# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""sitemap command — physical rack/position heatmap from a facility layout.

``dcent sitemap render --csv layout.csv [--html out.html]``

Loads a facility layout CSV (``ip,site,rack,row,position``), joins it with
live (or cached / structure-only) fleet telemetry, and renders a hot/cold
rack overlay in the terminal — plus an optional self-contained HTML export.

LOCAL-ONLY + READ-ONLY: telemetry is *read* from the fleet (the same
read-only backend.get_status path `dcent info` uses) and never written.
``--no-telemetry`` renders structure-only (no miner contact at all), which
is the right mode for sanity-checking a layout file offline.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Dict, List, Sequence

from rich.console import Console

from dcent_toolbox.core.sitemap import (
    HeatThresholds,
    LayoutError,
    Telemetry,
    build_sitemap,
    export_html,
    parse_layout_file,
    render_sitemap,
)


# ---------------------------------------------------------------------------
# Live telemetry provider (read-only) — mirrors `dcent info`'s poll path.
# ---------------------------------------------------------------------------

async def _poll_one(ip: str, password: str | None, timeout: float) -> Telemetry | None:
    """Read-only per-miner telemetry poll. Returns None if unreachable.

    Imports are local so the module (and `dcent sitemap --help`) loads with
    no network deps touched, and so a structure-only / mock run never pulls
    in the backend stack.
    """
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.core.detector import detect_firmware
    from dcent_toolbox.backends import get_backend

    miner = Miner(ip=ip)
    try:
        await asyncio.wait_for(detect_firmware(miner, password=password), timeout=timeout * 2)
        backend = get_backend(miner)
        status = await asyncio.wait_for(backend.get_status(miner), timeout=timeout * 2)
    except Exception:
        return None
    if status is None:
        return None
    return {
        "temps": list(status.temps or []),
        "hashrate_ghs": status.hashrate_ghs,
        "power_w": status.power_w,
        "model": miner.model,
        "firmware": miner.firmware.value if miner.firmware else "",
    }


def _live_telemetry(
    ips: Sequence[str],
    *,
    password: str | None,
    timeout: float,
    concurrency: int,
) -> Dict[str, Telemetry]:
    """Synchronous telemetry provider over a bounded async poll."""

    async def gather() -> Dict[str, Telemetry]:
        sem = asyncio.Semaphore(max(1, concurrency))
        out: Dict[str, Telemetry] = {}

        async def one(ip: str) -> None:
            async with sem:
                tel = await _poll_one(ip, password, timeout)
            if tel is not None:
                out[ip] = tel

        await asyncio.gather(*(one(ip) for ip in ips))
        return out

    return asyncio.run(gather())


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "sitemap",
        help="Physical rack/position site map + hot/cold heatmap",
        description=(
            "Load a facility layout CSV (ip,site,rack,row,position), join it "
            "with live fleet telemetry (temps/hashrate), and render a hot/cold "
            "rack overlay in the terminal plus an optional self-contained HTML "
            "export. Local-only; reads telemetry, never writes to a miner."
        ),
    )
    sub = p.add_subparsers(dest="sitemap_cmd")

    r = sub.add_parser(
        "render",
        help="Render the site map heatmap from a layout CSV",
        description=(
            "Render the rack heatmap. Requires --csv. With --html, also writes "
            "a self-contained HTML report (inline CSS, opens offline)."
        ),
    )
    r.add_argument(
        "--csv", required=True, metavar="PATH",
        help="Facility layout CSV: ip,site,rack,row,position",
    )
    r.add_argument(
        "--html", metavar="PATH", default=None,
        help="Also write a self-contained HTML heatmap to this path",
    )
    r.add_argument(
        "--no-telemetry", action="store_true",
        help="Structure-only: render the layout without contacting any miner",
    )
    r.add_argument(
        "--title", default="DCENT Site Map",
        help="Title for the HTML export (default: DCENT Site Map)",
    )
    # Hot/cold band overrides (degrees Celsius).
    r.add_argument("--cold-c", type=float, default=None, help="cold band ceiling (default 45)")
    r.add_argument("--warm-c", type=float, default=None, help="warm band floor (default 60)")
    r.add_argument("--hot-c", type=float, default=None, help="hot band floor (default 75)")
    r.add_argument("--crit-c", type=float, default=None, help="crit band floor (default 85)")
    # Poll knobs.
    r.add_argument("--timeout", type=float, default=3.0, help="Per-miner read timeout (default 3)")
    r.add_argument("--concurrency", type=int, default=16, help="Max concurrent reads (default 16)")
    r.set_defaults(func=run)

    # `dcent sitemap` with no subcommand defaults to render.
    p.set_defaults(func=run, sitemap_cmd=None)


def _thresholds_from_args(args: argparse.Namespace) -> HeatThresholds:
    base = HeatThresholds()
    return HeatThresholds(
        cold_c=getattr(args, "cold_c", None) if getattr(args, "cold_c", None) is not None else base.cold_c,
        warm_c=getattr(args, "warm_c", None) if getattr(args, "warm_c", None) is not None else base.warm_c,
        hot_c=getattr(args, "hot_c", None) if getattr(args, "hot_c", None) is not None else base.hot_c,
        crit_c=getattr(args, "crit_c", None) if getattr(args, "crit_c", None) is not None else base.crit_c,
    )


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")

    csv_path = getattr(args, "csv", None)
    if not csv_path:
        console.print("[red]sitemap render requires --csv PATH[/red]")
        console.print("[dim]usage: dcent sitemap render --csv layout.csv [--html out.html][/dim]")
        return

    # Parse + validate the layout.
    try:
        placements = parse_layout_file(csv_path)
    except FileNotFoundError:
        console.print(f"[red]layout CSV not found: {csv_path}[/red]")
        return
    except LayoutError as e:
        console.print(f"[red]invalid layout CSV: {e}[/red]")
        return

    try:
        thresholds = _thresholds_from_args(args)
    except ValueError as e:
        console.print(f"[red]invalid heat thresholds: {e}[/red]")
        return

    # Telemetry join (read-only). --no-telemetry => structure-only.
    telemetry: Dict[str, Telemetry] = {}
    if not getattr(args, "no_telemetry", False):
        ips = [p.ip for p in placements]
        telemetry = _live_telemetry(
            ips,
            password=getattr(args, "password", None),
            timeout=getattr(args, "timeout", 3.0),
            concurrency=getattr(args, "concurrency", 16),
        )

    sitemap = build_sitemap(placements, telemetry, thresholds)

    # HTML export (optional, independent of output format).
    html_path = getattr(args, "html", None)
    if html_path:
        try:
            export_html(sitemap, html_path, title=getattr(args, "title", "DCENT Site Map"))
        except OSError as e:
            console.print(f"[red]failed to write HTML to {html_path}: {e}[/red]")
            return

    if fmt == "json":
        payload = sitemap.to_dict()
        if html_path:
            payload["html_export"] = html_path
        print(json.dumps(payload, indent=2))
        return

    if fmt == "csv":
        import csv as _csv
        import io as _io
        out = _io.StringIO()
        writer = _csv.writer(out)
        writer.writerow(["ip", "site", "rack", "row", "position", "temp_c", "hashrate_ghs", "online", "heat_class"])
        for s in sitemap.placements:
            writer.writerow([
                s.ip, s.site, s.rack, s.row, s.position,
                "" if s.temp_c is None else f"{s.temp_c:.1f}",
                "" if s.hashrate_ghs is None else f"{s.hashrate_ghs:.2f}",
                s.online, s.heat_class,
            ])
        print(out.getvalue().rstrip())
        return

    render_sitemap(sitemap, console)
    if html_path:
        console.print(f"[green]HTML site map written to {html_path}[/green]")
