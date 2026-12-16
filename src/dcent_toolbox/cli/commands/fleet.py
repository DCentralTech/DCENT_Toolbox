# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""fleet command — fleet discovery, status, parallel OTA, and export."""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash
from dcent_toolbox.core.fleet_batch import (
    BatchAbortHandler,
    batch_exit_code,
    load_scan_records,
    parse_targets,
    render_report_table,
    resolve_migrate_bin,
    run_batch_convert,
    write_report,
)
from dcent_toolbox.core.fleet_rollback import (
    load_states_documents,
    resolve_rollback_bin,
    rollback_batch_exit_code,
    run_batch_rollback,
    write_report as write_rollback_report,
)
from dcent_toolbox.core.fleet_rollback import (
    render_report_table as render_rollback_report_table,
)
from dcent_toolbox.transport.http import http_get_json, http_post
from dcent_toolbox.utils.logging import log
from dcent_toolbox.utils.network import check_port


# ---------------------------------------------------------------------------
# Data model for a discovered fleet device
# ---------------------------------------------------------------------------

@dataclass
class FleetDevice:
    """A BitAxe / DCENT_axe device discovered on the network."""
    ip: str
    hostname: str = ""
    model: str = ""
    hashrate_ghs: float = 0.0
    temp: float = 0.0
    uptime_seconds: int = 0
    shares_accepted: int = 0
    shares_rejected: int = 0
    best_diff: float = 0.0
    best_diff_string: str = ""
    best_streak: int = 0
    fw_version: str = ""
    board_target: str = ""
    board_version: str = ""
    verified_tps_revision: str = ""
    power_w: float = 0.0
    fan_rpm: int = 0
    mac: str = ""
    voltage: int = 0
    frequency: int = 0
    raw: dict = field(default_factory=dict)

    @property
    def uptime_str(self) -> str:
        s = self.uptime_seconds
        days, s = divmod(s, 86400)
        hours, s = divmod(s, 3600)
        mins, _ = divmod(s, 60)
        if days > 0:
            return f"{days}d {hours}h {mins}m"
        if hours > 0:
            return f"{hours}h {mins}m"
        return f"{mins}m"

    @property
    def hashrate_str(self) -> str:
        ghs = self.hashrate_ghs
        if ghs >= 1000:
            return f"{ghs / 1000:.2f} TH/s"
        if ghs >= 1:
            return f"{ghs:.2f} GH/s"
        return f"{ghs * 1000:.1f} MH/s"

    @property
    def efficiency(self) -> float:
        """J/TH — lower is better. Returns 0 if no hashrate."""
        if self.hashrate_ghs <= 0 or self.power_w <= 0:
            return 0.0
        th = self.hashrate_ghs / 1000
        return self.power_w / th

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "model": self.model,
            "hashrate_ghs": self.hashrate_ghs,
            "hashrate": self.hashrate_str,
            "temp": self.temp,
            "uptime_seconds": self.uptime_seconds,
            "uptime": self.uptime_str,
            "shares_accepted": self.shares_accepted,
            "shares_rejected": self.shares_rejected,
            "best_diff": self.best_diff,
            "best_diff_string": self.best_diff_string,
            "best_streak": self.best_streak,
            "fw_version": self.fw_version,
            "power_w": self.power_w,
            "fan_rpm": self.fan_rpm,
            "mac": self.mac,
            "voltage": self.voltage,
            "frequency": self.frequency,
            "efficiency_jth": round(self.efficiency, 1),
        }


# ---------------------------------------------------------------------------
# Fleet discovery
# ---------------------------------------------------------------------------

async def discover_device(ip: str, timeout: float = 3.0) -> FleetDevice | None:
    """Try to contact a single IP and get AxeOS system info."""
    data = await http_get_json(f"http://{ip}/api/system/info", timeout=timeout)
    if data is None:
        return None

    # Must look like an AxeOS device (has hashRate or ASICModel)
    if "hashRate" not in data and "ASICModel" not in data:
        return None

    dev = FleetDevice(ip=ip, raw=data)
    dev.hostname = data.get("hostname", "")
    dev.model = data.get("ASICModel", data.get("boardVersion", ""))
    dev.hashrate_ghs = float(data.get("hashRate", 0)) / 1000  # AxeOS reports MH/s
    dev.temp = float(data.get("temp", 0))
    dev.uptime_seconds = int(data.get("uptimeSeconds", 0))
    dev.shares_accepted = int(data.get("sharesAccepted", 0))
    dev.shares_rejected = int(data.get("sharesRejected", 0))
    dev.best_diff = float(data.get("bestDiff", data.get("best_diff", 0)))
    dev.best_diff_string = data.get("bestDiffString", data.get("best_diff_string", ""))
    dev.best_streak = int(data.get("bestStreak", data.get("best_streak", 0)))
    dev.fw_version = data.get("version", "")
    dev.board_target = data.get("boardTarget", "")
    dev.board_version = str(data.get("boardVersion") or "")
    dev.verified_tps_revision = str(data.get("tpsVerifiedRevision") or "")
    dev.power_w = float(data.get("power", 0))
    dev.fan_rpm = int(data.get("fanrpm", data.get("fanSpeed", 0)))
    dev.mac = data.get("macAddr", "")
    dev.voltage = int(data.get("coreVoltage", 0))
    dev.frequency = int(data.get("frequency", 0))

    return dev


async def discover_fleet(
    network: str | None = None,
    timeout: float = 2.0,
    concurrency: int = 50,
    *,
    arp_text: str | None = None,
    read_arp: bool = True,
    presence_hits: Iterable[str] | None = None,
    probe: bool = True,
) -> list[FleetDevice]:
    """Neighbour-first fleet probe. CIDR is optional presence fallback.

    Never expands a /24 into a 6-port identify sweep. ARP first; empty
    ARP plans a cheap port-80 probe, then HTTP-identify only responders.
    """
    from dcent_toolbox.core.fleet_discovery import (
        candidate_ips_for_fleet,
        is_neighbour_first_range,
        presence_fallback_targets,
    )
    from dcent_toolbox.core.lan_discovery import probe_presence

    candidates = candidate_ips_for_fleet(
        range_spec=network,
        arp_text=arp_text,
        read_arp=read_arp,
        presence_hits=presence_hits or (),
    )
    ips = list(candidates.ips)
    if not ips and probe and presence_hits is None:
        hits = await probe_presence(
            list(presence_fallback_targets(network)),
            timeout=min(timeout, 0.3),
            concurrency=concurrency,
        )
        candidates = candidate_ips_for_fleet(
            range_spec=network,
            arp_text="",
            read_arp=False,
            presence_hits=hits,
        )
        ips = list(candidates.ips)
    log.info(
        "Fleet scan: %s addresses (mode=%s neighbour_first=%s)",
        len(ips),
        candidates.plan.mode,
        is_neighbour_first_range(network),
    )

    semaphore = asyncio.Semaphore(concurrency)
    devices: list[FleetDevice] = []

    async def probe(ip: str) -> FleetDevice | None:
        async with semaphore:
            # Quick port check first
            if not await check_port(ip, 80, timeout=min(timeout, 1.0)):
                return None
            return await discover_device(ip, timeout=timeout)

    tasks = [probe(ip) for ip in ips]

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]Scanning fleet..."),
        BarColumn(),
        TaskProgressColumn(),
        TextColumn("[cyan]{task.completed}/{task.total}"),
        transient=True,
    ) as progress:
        task_id = progress.add_task("Scanning", total=len(tasks))
        for coro in asyncio.as_completed(tasks):
            result = await coro
            if result is not None:
                devices.append(result)
            progress.advance(task_id)

    return devices


# ---------------------------------------------------------------------------
# Table rendering
# ---------------------------------------------------------------------------

SORT_KEYS = {
    "hashrate": lambda d: d.hashrate_ghs,
    "temp": lambda d: d.temp,
    "uptime": lambda d: d.uptime_seconds,
    "ip": lambda d: tuple(int(x) for x in d.ip.split(".")),
    "shares": lambda d: d.shares_accepted,
    "diff": lambda d: d.best_diff,
    "name": lambda d: d.hostname.lower(),
}


def build_fleet_table(
    devices: list[FleetDevice],
    sort_by: str = "hashrate",
    title: str | None = None,
) -> Table:
    """Build a Rich table from fleet devices."""
    key_fn = SORT_KEYS.get(sort_by, SORT_KEYS["hashrate"])
    sorted_devs = sorted(devices, key=key_fn, reverse=(sort_by != "ip" and sort_by != "name"))

    table = Table(
        title=title or f"Fleet ({len(devices)} devices)",
        show_lines=False,
        expand=True,
    )
    table.add_column("#", justify="right", style="dim", width=3)
    table.add_column("Hostname", style="bold")
    table.add_column("IP", style="cyan", no_wrap=True)
    table.add_column("Model")
    table.add_column("Hashrate", justify="right", style="green")
    table.add_column("Temp", justify="right")
    table.add_column("Uptime", justify="right")
    table.add_column("Shares", justify="right")
    table.add_column("Best Diff", justify="right", style="yellow")
    table.add_column("Streak", justify="right")
    table.add_column("FW Version", style="dim")

    for i, d in enumerate(sorted_devs, 1):
        # Color temp based on value
        if d.temp >= 70:
            temp_style = "[bold red]"
        elif d.temp >= 60:
            temp_style = "[yellow]"
        else:
            temp_style = "[green]"
        temp_str = f"{temp_style}{d.temp:.0f}C[/]" if d.temp > 0 else "-"

        table.add_row(
            str(i),
            d.hostname or "-",
            d.ip,
            d.model or "-",
            d.hashrate_str,
            temp_str,
            d.uptime_str,
            str(d.shares_accepted),
            d.best_diff_string or f"{d.best_diff:.0f}",
            str(d.best_streak),
            d.fw_version or "-",
        )

    return table


def fleet_aggregate(devices: list[FleetDevice]) -> dict[str, Any]:
    """Pure roll-up of fleet totals.

    Single source of truth so the human summary panel
    (:func:`build_summary_panel`) and the machine-readable JSON envelope
    (:func:`format_fleet_json`) can never drift.

    * ``efficiency_jth`` = ``total_power_w / (total_hashrate_ghs / 1000)``
      when both inputs are > 0, else 0.0. J/TH is the headline home-miner
      metric, so a machine consumer must not have to re-derive it.
    * ``reject_rate_pct`` = ``rejected / (accepted + rejected) * 100`` when
      the denominator is > 0, else 0.0.
    * ``avg_temp`` averages ONLY units that actually report a temperature
      (``temp > 0``). A non-reporting unit renders as ``-`` in the table, so
      counting its 0 would drag the fleet average toward 0 and contradict the
      table. ``temp_reporting_count`` exposes how many units fed that average.
    """
    device_count = len(devices)
    total_hashrate_ghs = sum(d.hashrate_ghs for d in devices)
    total_power_w = sum(d.power_w for d in devices)
    total_accepted = sum(d.shares_accepted for d in devices)
    total_rejected = sum(d.shares_rejected for d in devices)

    denom = total_accepted + total_rejected
    reject_rate_pct = (total_rejected / denom * 100) if denom > 0 else 0.0

    if total_hashrate_ghs > 0 and total_power_w > 0:
        efficiency_jth = total_power_w / (total_hashrate_ghs / 1000)
    else:
        efficiency_jth = 0.0

    temps = [d.temp for d in devices if d.temp > 0]
    temp_reporting_count = len(temps)
    avg_temp = (sum(temps) / len(temps)) if temps else 0.0

    return {
        "device_count": device_count,
        "total_hashrate_ghs": total_hashrate_ghs,
        "total_power_w": total_power_w,
        "total_shares_accepted": total_accepted,
        "total_shares_rejected": total_rejected,
        "reject_rate_pct": reject_rate_pct,
        "efficiency_jth": efficiency_jth,
        "avg_temp": avg_temp,
        "temp_reporting_count": temp_reporting_count,
    }


def build_summary_panel(devices: list[FleetDevice]) -> Panel:
    """Build a summary panel with fleet totals."""
    agg = fleet_aggregate(devices)
    total_hr = agg["total_hashrate_ghs"]
    avg_temp = agg["avg_temp"]
    total_shares = agg["total_shares_accepted"]
    total_rejected = agg["total_shares_rejected"]
    total_power = agg["total_power_w"]
    best_dev = max(devices, key=lambda d: d.best_diff) if devices else None

    lines = []
    if total_hr >= 1000:
        lines.append(f"[bold]Total Hashrate:[/bold] [green]{total_hr / 1000:.2f} TH/s[/green]")
    elif total_hr >= 1:
        lines.append(f"[bold]Total Hashrate:[/bold] [green]{total_hr:.2f} GH/s[/green]")
    else:
        lines.append(f"[bold]Total Hashrate:[/bold] [green]{total_hr * 1000:.1f} MH/s[/green]")

    lines.append(
        f"[bold]Avg Temperature:[/bold] {avg_temp:.1f}C "
        f"({agg['temp_reporting_count']}/{agg['device_count']} reporting)"
    )
    lines.append(f"[bold]Total Shares:[/bold] {total_shares:,} accepted, {total_rejected:,} rejected")
    if total_power > 0:
        lines.append(f"[bold]Total Power:[/bold] {total_power:.0f} W")
        if agg["efficiency_jth"] > 0:
            lines.append(f"[bold]Fleet Efficiency:[/bold] {agg['efficiency_jth']:.1f} J/TH")
    lines.append(f"[bold]Devices:[/bold] {agg['device_count']}")
    if best_dev:
        diff_str = best_dev.best_diff_string or f"{best_dev.best_diff:.0f}"
        lines.append(f"[bold]Fleet Best Diff:[/bold] [yellow]{diff_str}[/yellow] ({best_dev.hostname or best_dev.ip})")

    return Panel("\n".join(lines), title="Fleet Summary", border_style="cyan")


def format_fleet_json(devices: list[FleetDevice]) -> str:
    """Format fleet data as JSON.

    The top-level roll-up mirrors :func:`build_summary_panel` via the shared
    :func:`fleet_aggregate` helper, so a machine consumer gets fleet
    reject-rate / watts / J/TH without having to re-sum the device array.
    """
    agg = fleet_aggregate(devices)
    data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_count": agg["device_count"],
        "total_hashrate_ghs": agg["total_hashrate_ghs"],
        "total_power_w": agg["total_power_w"],
        "total_shares_accepted": agg["total_shares_accepted"],
        "total_shares_rejected": agg["total_shares_rejected"],
        "reject_rate_pct": round(agg["reject_rate_pct"], 2),
        "efficiency_jth": round(agg["efficiency_jth"], 1),
        "avg_temp": round(agg["avg_temp"], 1),
        "temp_reporting_count": agg["temp_reporting_count"],
        "devices": [d.to_dict() for d in devices],
    }
    return json.dumps(data, indent=2)


def format_fleet_csv(devices: list[FleetDevice]) -> str:
    """Format fleet data as CSV."""
    output = io.StringIO()
    fieldnames = [
        "ip", "hostname", "model", "hashrate_ghs", "temp", "uptime_seconds",
        "shares_accepted", "shares_rejected", "best_diff", "best_streak",
        "fw_version", "power_w", "fan_rpm", "mac", "voltage", "frequency",
        "efficiency_jth",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for d in devices:
        row = d.to_dict()
        # Only include CSV fieldnames
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return output.getvalue()


# ---------------------------------------------------------------------------
# CLI registration
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("fleet", help="Fleet discovery, status, OTA update, and export")
    sub = p.add_subparsers(dest="fleet_action", help="Fleet action")

    rail = sub.add_parser("rail", help="Review or revoke mining consent for each running device and image")
    rail.add_argument("--device", action="append", required=True, help="One device IPv4 address. Repeat per device.")
    action = rail.add_mutually_exclusive_group()
    action.add_argument("--accept-ds4432u-risk", action="append", default=[], metavar="SCOPE")
    action.add_argument("--accept-crash-cut-gap", action="append", default=[], metavar="SCOPE")
    action.add_argument("--revoke-crash-cut-gap", action="append", default=[], metavar="SCOPE")
    action.add_argument("--revoke-ds4432u-risk", action="append", default=[], metavar="SCOPE")
    rail.add_argument("--pcb-revision", action="append", metavar="IP=REV", default=[],
                      help="Confirm the revision printed on each device before execution.")
    rail.add_argument("--dry-run", "--plan", action="store_true", help="Read the warning and exact bindings")
    rail.set_defaults(func=run_rail_consent)

    # fleet status (default / main command)
    st = sub.add_parser("status", help="Discover and display fleet status")
    st.add_argument(
        "--range", "-r", default="",
        help="Optional CIDR presence-probe fallback. Empty = neighbour-first (ARP/UDP).",
    )
    st.add_argument(
        "--sort", "-s", default="hashrate",
        choices=list(SORT_KEYS.keys()),
        help="Sort column (default: hashrate)",
    )
    st.add_argument("--watch", "-w", action="store_true", help="Auto-refresh every 10 seconds")
    st.add_argument("--interval", type=int, default=10, help="Watch refresh interval in seconds (default: 10)")
    st.add_argument("--timeout", type=float, default=2.0, help="Per-device timeout in seconds (default: 2)")
    st.add_argument("--concurrency", type=int, default=50, help="Max concurrent scans (default: 50)")
    st.set_defaults(func=run_status)

    # fleet update — parallel OTA
    up = sub.add_parser("update", help="Parallel OTA firmware update to all fleet devices")
    up.add_argument(
        "--range", "-r", default="",
        help="Optional CIDR presence-probe fallback. Empty = neighbour-first (ARP/UDP).",
    )
    up.add_argument(
        "--firmware", "-f", required=True,
        help="Firmware .bin file to flash",
    )
    up.add_argument(
        "--max-concurrent", type=int, default=5,
        help="Max parallel OTA flashes (default: 5)",
    )
    up.add_argument(
        "--filter", default=None,
        help="Regex filter on hostname or model (only update matching devices)",
    )
    up.add_argument("--timeout", type=float, default=2.0, help="Discovery timeout (default: 2)")
    up.add_argument("--ota-timeout", type=int, default=120, help="OTA flash timeout per device (default: 120)")
    up.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show fleet update plan only; do not contact devices or upload firmware",
    )
    from dcent_toolbox.core.esp_rail_risk import add_ds4432u_argument
    add_ds4432u_argument(up)
    up.add_argument("--plan-device", action="append", default=[], metavar="IP=PCB_REVISION",
                    help="Preview an individual device offline. Use unknown for an unidentified revision.")
    up.set_defaults(func=run_update)

    # fleet map — keygen-aesthetic dashboard
    mp = sub.add_parser(
        "map",
        help=(
            "Keygen-aesthetic fleet dashboard with live nonce stream + "
            "sparklines + chiptune (TUI; read-only)"
        ),
        description=(
            "Launch the FleetMapScreen — per-miner sparklines + "
            "matrix-rain LIVE NONCE STREAM (cyan for own miners, magenta "
            "for accepted-share events) + chain-yield bar chart. Reuses "
            "the existing FX primitives (BounceScroller, RainbowHueTicker) "
            "with chiptune stings on accepted-share events. Pass --no-fx "
            "for a static text grid with no animations."
        ),
    )
    mp.add_argument(
        "--scan", default="",
        help="Optional CIDR presence-probe fallback. Empty = neighbour-first.",
    )
    mp.add_argument(
        "--targets", default="",
        help=(
            "Comma-separated list of IPs to poll directly. Skips CIDR "
            "discovery."
        ),
    )
    mp.add_argument(
        "--mock", action="store_true",
        help="Use the offline mock data source (demo/test).",
    )
    mp.add_argument(
        "--seed", type=int, default=None,
        help="Seed mock RNG for reproducible animations (testing).",
    )
    mp.add_argument(
        "--no-fx", action="store_true",
        help=(
            "Strip animations: static sparklines + bar chart, no "
            "matrix-rain nonce stream, no rainbow border."
        ),
    )
    mp.add_argument(
        "--auto-scan", action="store_true",
        help="Scan the network on launch (default: empty until R is pressed)",
    )
    mp.set_defaults(func=run_map)

    # fleet matrix — chiptune-soundtracked status grid
    mx = sub.add_parser(
        "matrix",
        help="Chiptune-soundtracked fleet status grid (TUI; read-only)",
        description=(
            "Launch the FleetMatrixScreen — flat DataTable of every miner "
            "with model / OS / hashrate / temp / utilization / status. "
            "Cells colour-cycle via the rainbow hue ticker. Footer is "
            "F1 Help · M Mute · F10 Quit. Honours --no-fx."
        ),
    )
    mx.add_argument(
        "--scan", default="",
        help="Optional CIDR presence-probe fallback. Empty = neighbour-first.",
    )
    mx.add_argument(
        "--targets", default="",
        help="Comma-separated list of IPs to poll directly. Skips CIDR.",
    )
    mx.add_argument(
        "--mock", action="store_true",
        help="Use the offline mock data source (demo/test).",
    )
    mx.add_argument(
        "--seed", type=int, default=None,
        help="Seed mock RNG for reproducible animations (testing).",
    )
    mx.add_argument(
        "--no-fx", action="store_true",
        help="Strip animations: static cyan accent, no rainbow hue cycle.",
    )
    mx.add_argument(
        "--auto-scan", action="store_true",
        help="Scan the network on launch (default: empty until R is pressed)",
    )
    mx.set_defaults(func=run_matrix)

    # fleet convert — batch DCENT_OS conversion via dcent-migrate (wave-17
    # fleet-gui lane: the wave-16 census #1 install-parity gap).
    cv = sub.add_parser(
        "convert",
        help="Batch fleet conversion to DCENT_OS via dcent-migrate (multi-device, isolated, quarantined)",
        description=(
            "Convert a batch of miners to DCENT_OS by driving the proven "
            "dcent-migrate converter per device. One device's failure NEVER "
            "aborts another (isolation law): failures are quarantined and "
            "reported at the end. Dry-run prints the per-device plan matrix "
            "and never touches a device. Every dcent-migrate gate stays "
            "intact (--yes, sidecar verify, /tmp staging, readback verify)."
        ),
    )
    cv.add_argument(
        "--plan", dest="plan_targets", required=True,
        help=(
            "Targets: comma-separated IPs or a CSV file "
            "(ip[,ssh_port][,http_port][,firmware_class][,board][,label]"
            "[,artifact]) — the optional per-device artifact column overrides "
            "--artifact for mixed control-board fleets"
        ),
    )
    cv.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Plan matrix only; NEVER touches devices (not even a passive "
            "probe). Requires classification input: --records or a pinned "
            "firmware_class per target."
        ),
    )
    cv.add_argument(
        "--max-parallel", type=int, default=3,
        help="Max simultaneous device conversions (default: 3)",
    )
    cv.add_argument(
        "--continue-on-error", action="store_true",
        help=(
            "Explicit affirmation of the default: one device's failure never "
            "aborts others. There is no stop-on-failure mode by design."
        ),
    )
    cv.add_argument(
        "--records", default=None, metavar="FILE",
        help="dcent-migrate scan records (ip|field|payload) for classification without probing",
    )
    cv.add_argument(
        "--artifact", default=None, metavar="CAPSULE.tar.gz",
        help="Install capsule (dcent-migrate shape: install.sh + READBACK.tsv + .sha256 sidecar)",
    )
    cv.add_argument(
        "--identity", default=None, metavar="KEY",
        help="SSH identity file passed through to dcent-migrate",
    )
    cv.add_argument(
        "--ssh-user", default="root",
        help="Device ssh user passed through to dcent-migrate (default: root)",
    )
    cv.add_argument(
        "--timeout", type=int, default=600,
        help="Per-device convert timeout in seconds (default: 600)",
    )
    cv.add_argument(
        "--output-dir", default=None, metavar="DIR",
        help=(
            "Where to write batch-report.json + batch-report.txt "
            "(default: fleet-convert-reports/<timestamp> under cwd)"
        ),
    )
    cv.set_defaults(func=run_convert)

    # fleet rollback — batch rollback through the revert rail (wave-18
    # FLEET-ROLLBACK lane: the wave-17 fleet batch rail x the wave-17
    # never-destructive revert rail; install AND uninstall at fleet scale).
    rb = sub.add_parser(
        "rollback",
        help="Batch fleet rollback via dcent-rollback (multi-device, isolated, quarantined)",
        description=(
            "Roll a batch of miners back to their previous firmware by "
            "driving the proven dcent-rollback rail per device. One "
            "device's failure NEVER aborts another (isolation law): "
            "failures are quarantined and reported at the end. Dry-run "
            "prints the per-device eligibility matrix from saved probe "
            "documents and never touches a device. Every rail gate stays "
            "intact (read-only probe, fresh plan at execute time, "
            "device-side executor re-verification, fw_setenv-only "
            "mutation — never destructive, at fleet scale)."
        ),
    )
    rb.add_argument(
        "--plan", dest="plan_targets", required=True,
        help=(
            "Targets: comma-separated IPs or a CSV file "
            "(ip[,ssh_port][,http_port][,firmware_class][,board][,label]"
            "[,artifact]) — same grammar as fleet convert"
        ),
    )
    rb.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Eligibility matrix only; NEVER touches devices (not even the "
            "read-only probe). Requires saved probe documents: --states."
        ),
    )
    rb.add_argument(
        "--states", default=None, metavar="FILE|DIR",
        help=(
            "Saved 'dcent-rollback --targets <ip>' documents: a directory "
            "of <ip>.json files or a single JSON {ip: document} file. "
            "Required by --dry-run (the zero-contact eligibility source)."
        ),
    )
    rb.add_argument(
        "--kind", default=None, metavar="KIND",
        choices=["zynq_slot_flip", "am2_native_env_replay"],
        help=(
            "Pin the rollback kind (default: the best eligible target per "
            "device — verified_previous beats eligible, the rail's order)"
        ),
    )
    rb.add_argument(
        "--max-parallel", type=int, default=3,
        help="Max simultaneous device rollbacks (default: 3)",
    )
    rb.add_argument(
        "--continue-on-error", action="store_true",
        help=(
            "Explicit affirmation of the default: one device's failure never "
            "aborts others. There is no stop-on-failure mode by design."
        ),
    )
    rb.add_argument(
        "--identity", default=None, metavar="KEY",
        help="SSH identity file passed through to dcent-rollback",
    )
    rb.add_argument(
        "--ssh-user", default="root",
        help="Device ssh user passed through to dcent-rollback (default: root)",
    )
    rb.add_argument(
        "--timeout", type=int, default=600,
        help="Per-device rollback timeout in seconds (default: 600)",
    )
    rb.add_argument(
        "--output-dir", default=None, metavar="DIR",
        help=(
            "Where to write batch-report.json + batch-report.txt "
            "(default: fleet-rollback-reports/<timestamp> under cwd)"
        ),
    )
    rb.set_defaults(func=run_rollback)

    # fleet export
    ex = sub.add_parser("export", help="Export fleet data to CSV or JSON file")
    ex.add_argument(
        "--range", "-r", default="",
        help="Optional CIDR presence-probe fallback. Empty = neighbour-first (ARP/UDP).",
    )
    ex.add_argument("--csv", dest="export_csv", default=None, metavar="FILE", help="Export to CSV file")
    ex.add_argument("--json", dest="export_json", default=None, metavar="FILE", help="Export to JSON file")
    ex.add_argument("--timeout", type=float, default=2.0, help="Per-device timeout (default: 2)")
    ex.add_argument("--concurrency", type=int, default=50, help="Max concurrent scans (default: 50)")
    ex.set_defaults(func=run_export)

    # If no subcommand, default to status
    p.set_defaults(func=run_status_default)


# ---------------------------------------------------------------------------
# Command runners
# ---------------------------------------------------------------------------

def run_status_default(args: argparse.Namespace) -> None:
    """When `dcent fleet` is run with no subcommand, show status."""
    # Set defaults for when called without subcommand
    if not hasattr(args, "range") or args.range is None:
        args.range = ""
    if not hasattr(args, "sort"):
        args.sort = "hashrate"
    if not hasattr(args, "watch"):
        args.watch = False
    if not hasattr(args, "interval"):
        args.interval = 10
    if not hasattr(args, "timeout"):
        args.timeout = 2.0
    if not hasattr(args, "concurrency"):
        args.concurrency = 50
    run_status(args)


def run_status(args: argparse.Namespace) -> None:
    console = Console()
    network = getattr(args, "range", "") or ""
    sort_by = getattr(args, "sort", "hashrate")
    watch = getattr(args, "watch", False)
    interval = getattr(args, "interval", 10)
    timeout = getattr(args, "timeout", 2.0)
    concurrency = getattr(args, "concurrency", 50)

    fmt = getattr(args, "output_format", "table")

    if watch and fmt == "table":
        _run_watch(console, network, sort_by, interval, timeout, concurrency)
        return

    devices = asyncio.run(discover_fleet(network, timeout=timeout, concurrency=concurrency))

    if not devices:
        # An empty network must still emit a parseable envelope in
        # structured modes — `format_fleet_json([])` / `format_fleet_csv([])`
        # already produce a valid empty roll-up (device_count=0) /
        # header-only CSV. Scripted/cron/Prometheus-shim pollers break if we
        # print human text here. Only TABLE mode prints the yellow hint.
        if fmt == "json":
            print(format_fleet_json(devices))
        elif fmt == "csv":
            print(format_fleet_csv(devices))
        else:
            console.print("[yellow]No BitAxe/DCENT_axe devices found. Check network range.[/yellow]")
        return

    if fmt == "json":
        print(format_fleet_json(devices))
    elif fmt == "csv":
        print(format_fleet_csv(devices))
    else:
        table = build_fleet_table(devices, sort_by=sort_by)
        console.print(table)
        console.print(build_summary_panel(devices))


def _run_watch(
    console: Console,
    network: str,
    sort_by: str,
    interval: int,
    timeout: float,
    concurrency: int,
) -> None:
    """Auto-refreshing fleet status display."""
    console.print(f"[bold cyan]Fleet watch mode — refreshing every {interval}s (Ctrl+C to stop)[/bold cyan]\n")

    try:
        while True:
            devices = asyncio.run(discover_fleet(network, timeout=timeout, concurrency=concurrency))
            console.clear()
            if devices:
                table = build_fleet_table(
                    devices,
                    sort_by=sort_by,
                    title=f"Fleet ({len(devices)} devices) — {datetime.now().strftime('%H:%M:%S')}",
                )
                console.print(table)
                console.print(build_summary_panel(devices))
            else:
                console.print("[yellow]No devices found[/yellow]")

            console.print(f"\n[dim]Next refresh in {interval}s — Ctrl+C to stop[/dim]")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Watch stopped[/yellow]")


FLEET_UPDATE_STATE_DRY_RUN_READY = "dry_run_ready"
FLEET_UPDATE_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
FLEET_UPDATE_STATE_OTA_UPLOAD_ACCEPTED = "ota_upload_accepted"
FLEET_UPDATE_STATE_OTA_FAILED = "ota_failed"

FLEET_UPDATE_VERIFICATION_NOT_ATTEMPTED = "not_attempted"

FLEET_UPDATE_CONFIRMATION_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
FLEET_UPDATE_CONFIRMATION_REQUIRED = "required"
FLEET_UPDATE_CONFIRMATION_ACKNOWLEDGED_YES = "acknowledged_yes"

FLEET_UPDATE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
FLEET_UPDATE_PROOF_OTA_UPLOAD_ACCEPTED = "ota_upload_accepted"
FLEET_UPDATE_PROOF_OTA_UPLOAD_FAILED = "ota_upload_failed"

FLEET_UPDATE_UNPROVEN = (
    "post-OTA reboot, expected firmware version on device, rollback if image "
    "is bad, accepted-share proof against the new firmware"
)

_FLEET_RISK_FIELDNAMES = ("risk_warning", "risk_acknowledged", "risk_scope", "risk_flag")

_FLEET_UPDATE_FIELDNAMES = (
    "ip",
    "hostname",
    "success",
    "fleet_update_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "old_version",
    "detail",
)


def _fleet_update_row(
    *,
    ip: str,
    hostname: str,
    success: bool,
    fleet_update_state: str,
    proof_scope: str,
    confirmation_state: str,
    old_version: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "hostname": hostname,
        "success": success,
        "fleet_update_state": fleet_update_state,
        "verification_state": FLEET_UPDATE_VERIFICATION_NOT_ATTEMPTED,
        "proof_ladder_state": fleet_update_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "old_version": old_version,
        "detail": detail,
    }


def _print_fleet_update_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        fields = _FLEET_UPDATE_FIELDNAMES
        if any("risk_scope" in row for row in rows):
            fields += _FLEET_RISK_FIELDNAMES
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    result_table = Table(title="OTA Update Results")
    result_table.add_column("Device", style="cyan")
    result_table.add_column("Hostname")
    result_table.add_column("Status")
    result_table.add_column("Old Version")
    result_table.add_column("Message")
    for row in rows:
        state = row.get("fleet_update_state")
        if state == FLEET_UPDATE_STATE_OTA_UPLOAD_ACCEPTED:
            status = "[green]OK[/green]"
        elif state in (FLEET_UPDATE_STATE_DRY_RUN_READY, FLEET_UPDATE_STATE_CONFIRMATION_REQUIRED):
            status = f"[yellow]{state}[/yellow]"
        else:
            status = "[red]FAIL[/red]"
        result_table.add_row(
            str(row.get("ip", "")),
            str(row.get("hostname", "")),
            status,
            str(row.get("old_version", "")),
            str(row.get("detail", "")),
        )
    console.print(result_table)


def _empty_envelope_fleet_update(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FLEET_UPDATE_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _emit_fleet_update_top_level_error(console: Console, *, fmt: str, detail: str) -> None:
    if fmt in ("json", "csv"):
        rows = [_fleet_update_row(
            ip="",
            hostname="",
            success=False,
            fleet_update_state=FLEET_UPDATE_STATE_OTA_FAILED,
            proof_scope=FLEET_UPDATE_PROOF_NOT_TARGET_CONTACTED,
            confirmation_state=FLEET_UPDATE_CONFIRMATION_REQUIRED,
            old_version="",
            detail=detail,
        )]
        _print_fleet_update_rows(console, rows, fmt=fmt)
        return
    console.print(f"[red]{detail}[/red]")


def _emit_fleet_update_confirmation_required(
    console: Console, *, fmt: str, network: str, detail: str
) -> None:
    row = _fleet_update_row(
        ip=network,
        hostname="",
        success=False,
        fleet_update_state=FLEET_UPDATE_STATE_CONFIRMATION_REQUIRED,
        proof_scope=FLEET_UPDATE_PROOF_NOT_TARGET_CONTACTED,
        confirmation_state=FLEET_UPDATE_CONFIRMATION_REQUIRED,
        old_version="",
        detail=detail,
    )
    _print_fleet_update_rows(console, [row], fmt=fmt)


async def device_rail_decision(ip, accepted, revoked, *, plan_only, confirmed_revision, owner_password, show, crash_accepted=(), crash_revoked=()):
    """Read the running device before considering a separate mining action."""
    from ipaddress import IPv4Address
    from dcent_toolbox.transport.http import issue_bearer_session

    ip = str(IPv4Address(ip))
    info = await http_get_json(f"http://{ip}/api/system/info") or {}
    info = info if isinstance(info, dict) else {}
    scope = info.get("ds4432uScope")
    warning = info.get("ds4432uRisk")
    challenge = info.get("ds4432uChallenge")
    row = {"device": ip, "scope": scope, "warning": warning, "evidence": "experimental",
           "acknowledged": info.get("ds4432uAccepted") is True, "submitted": False}
    if not (isinstance(scope, str) and scope.startswith("ds-mining-v1@")
            and len(scope.split("@")) == 6 and warning and challenge):
        if any(accepted) or any(revoked) or (info.get("boardVersion") and not info.get("crashCutGapProtocol")
                                             and not any(crash_accepted) and not any(crash_revoked)):
            return {**row, "detail": "No resolved DS4432U mining binding on the running device."}
        from dcent_toolbox.core.crash_cut_consent import native_rail_decision
        return await native_rail_decision(ip, crash_accepted, crash_revoked, plan_only=plan_only,
                                          confirmed_revision=confirmed_revision, owner_password=owner_password, show=show)
    from dcent_toolbox.core.board_catalog import lookup_esp_board_version
    _, device_id, board, revision, route, image = scope.split("@")
    profile = lookup_esp_board_version(revision)
    if (not profile or profile.power_controller != "Ds4432u" or profile.board_target != board
            or not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", device_id)
            or not re.fullmatch(r"esp-[a-z0-9-]+-(?:single|split)", route)
            or not re.fullmatch(r"[a-f0-9]{64}", image)):
        return {**row, "scope": "", "detail": "Invalid DS4432U device, revision, route or running-image digest."}
    row["flag"] = "--accept-ds4432u-risk"
    if info.get("boardVersion") != revision:
        return {**row, "scope": "", "detail": "Device profile and consent revision disagree."}
    from dcent_toolbox.core.crash_cut_consent import WARNING as crash_warning
    from dcent_toolbox.core.esp_rail_risk import ELECTRICAL_RISK
    row["warning"] = f"{crash_warning} {ELECTRICAL_RISK}"
    show(f"{ip} · Experimental · {row['warning']}\n{warning}\n{scope}")
    if plan_only or (scope not in accepted and scope not in revoked):
        return {**row, "detail": "Review this PCB revision and pass its exact scope with the named flag."}
    if confirmed_revision != revision:
        return {**row, "detail": "Enter the revision printed on this PCB before execution."}
    if scope in accepted and scope in revoked:
        return {**row, "detail": "Choose one decision for this device."}
    action = "--accept-ds4432u-risk" if scope in accepted else "--revoke-ds4432u-risk"
    token = await issue_bearer_session(ip, owner_password(ip), label="toolbox-rail")
    if not token:
        return {**row, "detail": "Owner session required."}
    headers = {"Authorization": f"Bearer {token}", "X-Requested-With": "XMLHttpRequest",
               "X-DCENT-Rail-Action": action, "X-DCENT-Rail-Scope": scope,
               "X-DCENT-PCB-Revision": revision, "X-DCENT-Rail-Challenge": challenge}
    reply = await http_post(f"http://{ip}/api/mining/start", headers=headers)
    saved = reply is not None and reply.status_code == 202
    detail = (
        ("Decision saved; reboot pending." if action == "--accept-ds4432u-risk" else "Permission withdrawn; work inhibited.")
        if saved
        else "Device refused the decision."
    )
    return {**row, "submitted": saved, "detail": detail}


def run_rail_consent(args: argparse.Namespace) -> None:
    from getpass import getpass
    import sys

    async def run():
        rows = []
        confirmed = {}
        for entry in args.pcb_revision:
            device, sep, revision = entry.partition("=")
            if not sep or not revision or device in confirmed:
                raise ValueError("Each --pcb-revision must be a unique IP=REV pair.")
            confirmed[device] = revision
        for device in dict.fromkeys(args.device):
            rows.append(await device_rail_decision(device, args.accept_ds4432u_risk, args.revoke_ds4432u_risk,
                plan_only=args.dry_run, confirmed_revision=confirmed.get(device), owner_password=lambda ip: getpass(f"Owner password for {ip}: "),
                show=lambda message: print(message, file=sys.stderr),
                crash_accepted=args.accept_crash_cut_gap, crash_revoked=args.revoke_crash_cut_gap))
        return rows

    print(json.dumps({"results": asyncio.run(run())}, indent=2))


def run_update(args: argparse.Namespace) -> None:
    console = Console()
    network = getattr(args, "range", "") or ""
    firmware_path = Path(args.firmware)
    max_concurrent = getattr(args, "max_concurrent", 5)
    filter_pattern = getattr(args, "filter", None)
    timeout = getattr(args, "timeout", 2.0)
    ota_timeout = getattr(args, "ota_timeout", 120)
    yes = getattr(args, "yes", False)
    dry_run = getattr(args, "dry_run", False)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")

    if not firmware_path.exists():
        _emit_fleet_update_top_level_error(
            console,
            fmt=fmt,
            detail=f"Firmware file not found: {firmware_path}",
        )
        return

    if not firmware_path.is_file() or firmware_path.is_symlink():
        _emit_fleet_update_top_level_error(
            console,
            fmt=fmt,
            detail=f"Firmware input must be a regular non-symlink file: {firmware_path}",
        )
        return

    artifact_gate = validate_dcentaxe_esp_flash(
        firmware_path,
        required_payload_name="update",
        accept_unsigned_esp_lab_only=False,
    )
    if not artifact_gate.ok:
        _emit_fleet_update_top_level_error(
            console,
            fmt=fmt,
            detail=f"Fleet update artifact refused before discovery: {artifact_gate.detail}",
        )
        return

    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    tokens = getattr(args, "accept_ds4432u_risk", ())
    if dry_run:
        row = _fleet_update_row(
            ip=network,
            hostname="",
            success=True,
            fleet_update_state=FLEET_UPDATE_STATE_DRY_RUN_READY,
            proof_scope=FLEET_UPDATE_PROOF_NOT_TARGET_CONTACTED,
            confirmation_state=FLEET_UPDATE_CONFIRMATION_NOT_REQUIRED_DRY_RUN,
            old_version="",
            detail=(
                f"Local plan only; signed update artifact {firmware_path.name} "
                f"({firmware_path.stat().st_size:,} bytes) is eligible for fleet "
                f"discovery in {network}. No miner was discovered or contacted; "
                f"no upload or reboot occurred. Proof pending after execute: "
                f"{FLEET_UPDATE_UNPROVEN}."
            ),
        )
        from ipaddress import IPv4Address
        from dcent_toolbox.core.board_catalog import lookup_esp_board_version
        inventory = []
        for item in getattr(args, "plan_device", ()):
            host, sep, version = item.partition("=")
            profile = lookup_esp_board_version(version)
            try:
                host = str(IPv4Address(host))
            except ValueError:
                sep = ""
            if not sep or (profile is None and version != "unknown"):
                _emit_fleet_update_top_level_error(console, fmt=fmt, detail="--plan-device requires IP=PCB_REVISION")
                return
            inventory.append((host, version, profile.board_target if profile else None))
        rows = []
        for host, version, family in inventory or [("<device-ip>", None, None)]:
            planned = dict(row)
            if version:
                planned.update(ip=host, board_version=version, identity_source="operator-supplied")
            risk = electrical_warning(artifact_gate, "update", host, image=firmware_path,
                                      runtime_target=family, board_version=version, accepted=tokens)
            if risk:
                planned.update(risk.fields())
                planned["detail"] += " " + risk.detail()
            rows.append(planned)
        _print_fleet_update_rows(console, rows, fmt=fmt)
        return

    if not yes:
        detail = (
            f"Fleet update requires --yes before discovering devices in {network}. "
            "Review the signed artifact and run --dry-run/--plan first."
        )
        if structured:
            _emit_fleet_update_confirmation_required(
                console,
                fmt=fmt,
                network=network,
                detail=detail,
            )
            return
        console.print(f"[bold]Firmware:[/bold] {firmware_path.name} ({firmware_path.stat().st_size:,} bytes)")
        console.print(f"[bold]Discovery range:[/bold] {network}")
        console.print("[yellow]Discovery contacts miners; accepted OTA uploads reboot devices.[/yellow]")
        confirm = input("Discover the fleet and proceed to update matching devices? [y/N] ")
        if confirm.strip().lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return
        yes = True

    # Discover fleet
    if not structured:
        console.print("[bold]Discovering fleet...[/bold]")
    devices = asyncio.run(discover_fleet(network, timeout=timeout))

    if not devices:
        if structured:
            _empty_envelope_fleet_update(fmt)
            return
        console.print("[yellow]No devices found on network[/yellow]")
        return

    # Apply filter if specified
    if filter_pattern:
        try:
            pattern = re.compile(filter_pattern, re.IGNORECASE)
            devices = [
                d for d in devices
                if pattern.search(d.hostname) or pattern.search(d.model) or pattern.search(d.ip)
            ]
        except re.error as e:
            _emit_fleet_update_top_level_error(
                console,
                fmt=fmt,
                detail=f"Invalid filter regex: {e}",
            )
            return

        if not devices:
            if structured:
                _empty_envelope_fleet_update(fmt)
                return
            console.print(f"[yellow]No devices matched filter '{filter_pattern}'[/yellow]")
            return

    # Perform parallel OTA
    async def do_fleet_ota() -> list[dict]:
        from dcent_toolbox.transport.ota import ota_update

        semaphore = asyncio.Semaphore(max_concurrent)
        results = []

        async def flash_one(device: FleetDevice) -> dict:
            async with semaphore:
                old_version = device.fw_version
                try:
                    risk = electrical_warning(artifact_gate, "update", device.ip, image=firmware_path,
                                              accepted=tokens, runtime_target=getattr(device, "board_target", ""),
                                              board_version=getattr(device, "board_version", ""),
                                              verified_tps_revision=device.verified_tps_revision)
                    if risk and risk.pending:
                        return {"ip": device.ip, "hostname": device.hostname, "old_version": old_version,
                                "success": False, "message": risk.detail(), **risk.fields()}
                    kwargs = {"accept_ds4432u_risk": (risk.scope,)} if risk else {}
                    if risk:
                        Console(stderr=True).print(risk.detail(), markup=False)
                    success, msg = await ota_update(device.ip, str(firmware_path), timeout=ota_timeout, **kwargs)
                    return {
                        "ip": device.ip,
                        "hostname": device.hostname,
                        "old_version": old_version,
                        "success": success,
                        "message": msg,
                        **(risk.fields() if risk else {}),
                    }
                except Exception as e:
                    return {
                        "ip": device.ip,
                        "hostname": device.hostname,
                        "old_version": old_version,
                        "success": False,
                        "message": str(e),
                    }

        if structured:
            tasks_list = [flash_one(d) for d in devices]
            for coro in asyncio.as_completed(tasks_list):
                result = await coro
                results.append(result)
        else:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold blue]Flashing fleet..."),
                BarColumn(),
                TaskProgressColumn(),
                TextColumn("[cyan]{task.completed}/{task.total}"),
            ) as progress:
                task_id = progress.add_task("OTA", total=len(devices))
                tasks_list = [flash_one(d) for d in devices]
                for coro in asyncio.as_completed(tasks_list):
                    result = await coro
                    results.append(result)
                    progress.advance(task_id)

        return results

    results = asyncio.run(do_fleet_ota())

    rows = []
    for r in results:
        if r["success"]:
            rows.append(_fleet_update_row(
                ip=r["ip"],
                hostname=r.get("hostname", ""),
                success=True,
                fleet_update_state=FLEET_UPDATE_STATE_OTA_UPLOAD_ACCEPTED,
                proof_scope=FLEET_UPDATE_PROOF_OTA_UPLOAD_ACCEPTED,
                confirmation_state=FLEET_UPDATE_CONFIRMATION_ACKNOWLEDGED_YES,
                old_version=r.get("old_version", ""),
                detail=(
                    f"{r.get('message', 'OTA upload accepted')}. "
                    f"Image landed on the device; post-OTA reboot, expected version, "
                    f"rollback, and accepted-share proof require follow-up verification."
                ),
            ))
        else:
            rows.append(_fleet_update_row(
                ip=r["ip"],
                hostname=r.get("hostname", ""),
                success=False,
                fleet_update_state=FLEET_UPDATE_STATE_OTA_FAILED,
                proof_scope=FLEET_UPDATE_PROOF_OTA_UPLOAD_FAILED,
                confirmation_state=FLEET_UPDATE_CONFIRMATION_ACKNOWLEDGED_YES,
                old_version=r.get("old_version", ""),
                detail=r.get("message", "OTA failed"),
            ))

        rows[-1].update({k: r[k] for k in _FLEET_RISK_FIELDNAMES if k in r})
    _print_fleet_update_rows(console, rows, fmt=fmt)

    if fmt == "table":
        success_count = sum(1 for r in results if r["success"])
        console.print(f"\n[bold]{success_count}/{len(results)} devices updated successfully[/bold]")


# ---------------------------------------------------------------------------
# fleet convert — batch DCENT_OS conversion via dcent-migrate (wave-17)
# ---------------------------------------------------------------------------

_FLEET_CONVERT_FIELDNAMES = (
    "ip",
    "label",
    "firmware_class",
    "board",
    "route",
    "verdict",
    "exit_code",
    "readback",
    "duration_s",
    "stage_reached",
    "detail",
)


def _print_fleet_convert_rows(
    console: Console, report, *, fmt: str
) -> None:
    """Render the batch report in the requested output format."""
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FLEET_CONVERT_FIELDNAMES)
        writer.writeheader()
        for r in report.results:
            row = r.to_dict()
            writer.writerow({k: row.get(k, "") for k in _FLEET_CONVERT_FIELDNAMES})
        print(out.getvalue().rstrip())
        return
    console.print(render_report_table(report))
    console.print(
        f"\n[dim]Batch isolation: one device's failure never aborted another. "
        f"Every dcent-migrate gate stayed intact (sidecar verify, /tmp staging, "
        f"readback verify-or-refuse). Fund DCENT_OS: https://d-central.tech/fund/[/dim]"
    )


def _fleet_convert_error(console: Console, *, fmt: str, detail: str) -> None:
    if fmt == "json":
        print(json.dumps({"error": detail}, indent=2))
    else:
        console.print(f"[red]{detail}[/red]")


def run_convert(args: argparse.Namespace) -> None:
    """`dcent fleet convert` — batch orchestration over dcent-migrate."""
    console = Console()
    fmt = getattr(args, "output_format", "table")

    # --- targets ---------------------------------------------------------
    targets = parse_targets(getattr(args, "plan_targets", "") or "")
    if not targets:
        _fleet_convert_error(
            console, fmt=fmt,
            detail=f"No targets parsed from --plan '{getattr(args, 'plan_targets', '')}' "
                   "(expected comma-separated IPs or a CSV targets file).",
        )
        raise SystemExit(2)

    # --- the converter itself ---------------------------------------------
    migrate_bin = resolve_migrate_bin()
    if migrate_bin is None:
        _fleet_convert_error(
            console, fmt=fmt,
            detail=(
                "dcent-migrate not found (looked: $DCENT_MIGRATE_BIN, "
                "<repo>/projects/dcentos/tools/dcent-migrate, PATH). "
                "fleet convert drives that tool per device; install or point "
                "DCENT_MIGRATE_BIN at it."
            ),
        )
        raise SystemExit(2)

    dry_run = bool(getattr(args, "dry_run", False))
    records_file = getattr(args, "records", None)
    artifact = getattr(args, "artifact", None)
    yes = bool(getattr(args, "yes", False))

    # --- dry-run classification-input gate (the DRY-RUN LAW) --------------
    if dry_run:
        records_map = (
            load_scan_records(records_file)
            if records_file and Path(records_file).is_file() else {}
        )
        unclassified = [
            t.ip for t in targets
            if t.ip not in records_map and not t.firmware_class
        ]
        if unclassified:
            _fleet_convert_error(
                console, fmt=fmt,
                detail=(
                    f"--dry-run never touches devices, so it needs classification "
                    f"input: pass --records (from 'dcent-migrate --scan') or pin "
                    f"firmware_class per target in the CSV. Missing for: "
                    f"{', '.join(unclassified)}."
                ),
            )
            raise SystemExit(2)
        if fmt == "table":
            console.print(
                f"[bold cyan]Fleet convert DRY RUN[/bold cyan] — {len(targets)} target(s); "
                "plan matrix only, devices are NOT contacted."
            )
        report = run_batch_convert(
            targets,
            migrate_bin=migrate_bin,
            artifact="",
            dry_run=True,
            records_file=records_file,
            max_parallel=max(1, int(getattr(args, "max_parallel", 3))),
        )
        _print_fleet_convert_rows(console, report, fmt=fmt)
        out_dir = getattr(args, "output_dir", None) or (
            f"fleet-convert-reports/{report.batch_id}"
        )
        json_path, txt_path = write_report(report, out_dir)
        if fmt == "table":
            console.print(f"[green]Dry-run report:[/green] {json_path} + {txt_path}")
        raise SystemExit(batch_exit_code(report))

    # --- live mode gates ----------------------------------------------------
    if not artifact:
        _fleet_convert_error(
            console, fmt=fmt,
            detail="Live conversion needs --artifact <capsule.tar.gz> (or pass --dry-run).",
        )
        raise SystemExit(2)
    if not Path(artifact).is_file():
        _fleet_convert_error(console, fmt=fmt, detail=f"Artifact not found: {artifact}")
        raise SystemExit(2)
    if not yes:
        _fleet_convert_error(
            console, fmt=fmt,
            detail=(
                "Batch fleet conversion requires --yes (it stages and runs an "
                "installer on every target device). Run --dry-run first and read "
                "the plan matrix + the batch report path."
            ),
        )
        raise SystemExit(3)

    max_parallel = max(1, int(getattr(args, "max_parallel", 3)))
    if fmt == "table":
        console.print(
            f"[bold cyan]Fleet convert LIVE[/bold cyan] — {len(targets)} target(s), "
            f"max {max_parallel} parallel, converter: {migrate_bin}"
        )
        if getattr(args, "continue_on_error", False):
            console.print(
                "[dim]--continue-on-error acknowledged (it is the default: one "
                "device's failure never aborts another).[/dim]"
            )

    with BatchAbortHandler() as abort:
        report = run_batch_convert(
            targets,
            migrate_bin=migrate_bin,
            artifact=str(Path(artifact).resolve()),
            identity=getattr(args, "identity", None),
            ssh_user=getattr(args, "ssh_user", "root") or "root",
            max_parallel=max_parallel,
            timeout_s=max(1, int(getattr(args, "timeout", 600))),
            records_file=records_file,
            dry_run=False,
            abort_event=abort.event,
        )

    _print_fleet_convert_rows(console, report, fmt=fmt)
    out_dir = getattr(args, "output_dir", None) or (
        f"fleet-convert-reports/{report.batch_id}"
    )
    json_path, txt_path = write_report(report, out_dir)
    if fmt == "table":
        console.print(f"[green]Batch report:[/green] {json_path} + {txt_path}")
        if report.aborted:
            console.print(
                "[yellow]Batch ABORTED by SIGINT: in-flight conversions finished; "
                "unlaunched devices are recorded aborted_not_started.[/yellow]"
            )
    raise SystemExit(batch_exit_code(report))


# ---------------------------------------------------------------------------
# fleet rollback — batch rollback through the revert rail (wave-18)
# ---------------------------------------------------------------------------

_FLEET_ROLLBACK_FIELDNAMES = (
    "ip",
    "label",
    "board",
    "storage_topology",
    "kind",
    "target_id",
    "state",
    "phase",
    "executed",
    "verdict",
    "exit_code",
    "readback",
    "duration_s",
    "detail",
)


def _print_fleet_rollback_rows(console: Console, report, *, fmt: str) -> None:
    """Render the rollback batch report in the requested output format."""
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FLEET_ROLLBACK_FIELDNAMES)
        writer.writeheader()
        for r in report.results:
            row = r.to_dict()
            writer.writerow({k: row.get(k, "") for k in _FLEET_ROLLBACK_FIELDNAMES})
        print(out.getvalue().rstrip())
        return
    console.print(render_rollback_report_table(report))
    console.print(
        f"\n[dim]Batch isolation: one device's failure never aborted another. "
        f"Every dcent-rollback gate stayed intact (read-only probe, fresh plan, "
        f"device-side verification, fw_setenv-only mutation — never destructive). "
        f"Fund DCENT_OS: https://d-central.tech/fund/[/dim]"
    )


def _fleet_rollback_error(console: Console, *, fmt: str, detail: str) -> None:
    if fmt == "json":
        print(json.dumps({"error": detail}, indent=2))
    else:
        console.print(f"[red]{detail}[/red]")


def run_rollback(args: argparse.Namespace) -> None:
    """`dcent fleet rollback` — batch orchestration over dcent-rollback."""
    console = Console()
    fmt = getattr(args, "output_format", "table")

    # --- targets (same grammar as fleet convert) --------------------------
    targets = parse_targets(getattr(args, "plan_targets", "") or "")
    if not targets:
        _fleet_rollback_error(
            console, fmt=fmt,
            detail=f"No targets parsed from --plan '{getattr(args, 'plan_targets', '')}' "
                   "(expected comma-separated IPs or a CSV targets file).",
        )
        raise SystemExit(2)

    # --- the rail's host tool ---------------------------------------------
    rollback_bin = resolve_rollback_bin()
    if rollback_bin is None:
        _fleet_rollback_error(
            console, fmt=fmt,
            detail=(
                "dcent-rollback not found (looked: $DCENT_ROLLBACK_BIN, "
                "<repo>/projects/dcentos/tools/dcent-rollback, PATH). "
                "fleet rollback drives that tool per device; install or point "
                "DCENT_ROLLBACK_BIN at it."
            ),
        )
        raise SystemExit(2)

    dry_run = bool(getattr(args, "dry_run", False))
    states_path = getattr(args, "states", None)
    kind_pin = getattr(args, "kind", None) or ""
    yes = bool(getattr(args, "yes", False))

    # --- dry-run states gate (the DRY-RUN LAW) -----------------------------
    if dry_run:
        states_map = load_states_documents(states_path, targets)
        uncovered = [t.ip for t in targets if t.ip not in states_map]
        if uncovered:
            _fleet_rollback_error(
                console, fmt=fmt,
                detail=(
                    f"--dry-run never touches devices, so it needs saved probe "
                    f"documents: pass --states (a directory of <ip>.json from "
                    f"'dcent-rollback --targets <ip>', or a single JSON "
                    f"{{ip: document}} file). Missing for: {', '.join(uncovered)}."
                ),
            )
            raise SystemExit(2)
        if fmt == "table":
            console.print(
                f"[bold cyan]Fleet rollback DRY RUN[/bold cyan] — {len(targets)} target(s); "
                "eligibility matrix from saved probe documents, devices are NOT contacted."
            )
        report = run_batch_rollback(
            targets,
            rollback_bin=rollback_bin,
            dry_run=True,
            states_path=states_path,
            kind_pin=kind_pin,
            max_parallel=max(1, int(getattr(args, "max_parallel", 3))),
        )
        _print_fleet_rollback_rows(console, report, fmt=fmt)
        out_dir = getattr(args, "output_dir", None) or (
            f"fleet-rollback-reports/{report.batch_id}"
        )
        json_path, txt_path = write_rollback_report(report, out_dir)
        if fmt == "table":
            console.print(f"[green]Dry-run report:[/green] {json_path} + {txt_path}")
        raise SystemExit(rollback_batch_exit_code(report))

    # --- live mode gates -----------------------------------------------------
    if not yes:
        _fleet_rollback_error(
            console, fmt=fmt,
            detail=(
                "Batch fleet rollback requires --yes (it flips the boot "
                "selection on every eligible target device, through the "
                "device-side executors' own verification). Run --dry-run "
                "first and read the eligibility matrix + the batch report path."
            ),
        )
        raise SystemExit(3)

    max_parallel = max(1, int(getattr(args, "max_parallel", 3)))
    if fmt == "table":
        console.print(
            f"[bold cyan]Fleet rollback LIVE[/bold cyan] — {len(targets)} target(s), "
            f"max {max_parallel} parallel, rail tool: {rollback_bin}"
        )
        if getattr(args, "continue_on_error", False):
            console.print(
                "[dim]--continue-on-error acknowledged (it is the default: one "
                "device's failure never aborts another).[/dim]"
            )

    with BatchAbortHandler() as abort:
        report = run_batch_rollback(
            targets,
            rollback_bin=rollback_bin,
            max_parallel=max_parallel,
            timeout_s=max(1, int(getattr(args, "timeout", 600))),
            ssh_user=getattr(args, "ssh_user", "root") or "root",
            identity=getattr(args, "identity", None),
            kind_pin=kind_pin,
            dry_run=False,
            abort_event=abort.event,
        )

    _print_fleet_rollback_rows(console, report, fmt=fmt)
    out_dir = getattr(args, "output_dir", None) or (
        f"fleet-rollback-reports/{report.batch_id}"
    )
    json_path, txt_path = write_rollback_report(report, out_dir)
    if fmt == "table":
        console.print(f"[green]Batch report:[/green] {json_path} + {txt_path}")
        if report.aborted:
            console.print(
                "[yellow]Batch ABORTED by SIGINT: in-flight rollbacks finished; "
                "unlaunched devices are recorded aborted_not_started.[/yellow]"
            )
    raise SystemExit(rollback_batch_exit_code(report))


def _trigger_accepted_share_sting() -> None:
    """Ring the chiptune accepted-share sting (defensive, never raises).

    ``dcent_toolbox.audio.player.trigger_sting(name)`` exists, is a
    safe no-op when audio is unavailable / ``--no-audio`` /
    ``DCENT_NO_AUDIO``, and never raises. We import it **defensively**
    (try/except → no-op shim) so that if for any reason the symbol
    isn't present the visual half (flash + the magenta nonce stream +
    the ``▲`` LogLine glyph) still fires.
    """
    try:
        from dcent_toolbox.audio.player import trigger_sting  # type: ignore
    except Exception:  # noqa: BLE001 — symbol absent / audio extra missing
        return
    try:
        trigger_sting("accepted_share")
    except Exception:  # noqa: BLE001 — contract says it never raises;
        # belt-and-braces so a buggy build can't crash the fleet TUI.
        return


def _build_fleet_map_data_source(args: argparse.Namespace):
    """Construct a MinerDataSource for the fleet map/matrix screens.

    ``--mock`` uses :class:`MockDataSource` (offline). Otherwise we
    build a :class:`LiveMinerDataSource` configured the same way
    ``dcent tui`` does (opt-in discovery, optional targets list).
    Returns a tuple of (data_source, enable_fx, accepts_share_hook).

    The third element is ``None`` here; the real callback is built by
    :func:`_launch_fleet_screen`, which owns the host app + the
    copper-flash bar, so it can bind the flash widget it mounts.
    """
    use_mock = bool(getattr(args, "mock", False))
    enable_fx = not bool(getattr(args, "no_fx", False))
    seed = getattr(args, "seed", None)
    if use_mock:
        from dcent_toolbox.tui.data import MockDataSource
        return MockDataSource(seed=seed), enable_fx, None
    # Live source — same construction as `dcent tui`.
    from dcent_toolbox.tui.sources.live import (
        DEFAULT_POLL_INTERVAL_S,
        LiveMinerDataSource,
    )
    scan_range = getattr(args, "scan", "") or ""
    targets_csv = getattr(args, "targets", "") or ""
    targets = tuple(t.strip() for t in targets_csv.split(",") if t.strip())
    auto_scan = bool(getattr(args, "auto_scan", False))
    return (
        LiveMinerDataSource(
            scan_range=scan_range,
            targets=targets,
            poll_interval_s=DEFAULT_POLL_INTERVAL_S,
            enable_net_stats=True,
            auto_scan=auto_scan,
        ),
        enable_fx,
        None,
    )


def _make_fleet_host_app(
    screen_factory,
    *,
    enable_fx: bool,
    wants_accept_drop: bool = False,
):
    """Construct (but do not run) the fleet TUI host App.

    Split out from :func:`_launch_fleet_screen` so the host app — which
    owns the real ChiptunePlayer plus the ``M`` mute action — is
    unit-testable under :meth:`App.run_test` without spawning a real
    terminal session. Returns ``None`` when Textual isn't installed.

    The host app owns a real ChiptunePlayer and mounts a one-shot
    copper-flash bar, and passes a real ``on_accepted_share`` callback
    into the screen factory.

    ``screen_factory`` is called with one argument: the accepted-share
    hook (or ``None`` when ``wants_accept_drop`` is False, e.g. the
    matrix screen which has no hook parameter). It must return the
    screen to push.

    The player is constructed with the **exact same gating** as
    ``app.py:_start_audio`` (``ChiptunePlayer`` self-mutes on
    ``NO_AUDIO`` / ``DCENT_NO_AUDIO`` / ``CI`` / non-tty / missing
    sounddevice — we never bypass those).
    """
    try:
        from textual.app import App as _App
    except ImportError:
        return None

    class _FleetHostApp(_App):
        # The copper-flash bar floats over the screen on the fx-overlay
        # layer; idle = invisible 1-row bar, so no layout shift.
        CSS = """
        Screen { layers: base accept-flash; }
        #fleet-accept-flash { layer: accept-flash; dock: top; height: 1; }
        """

        def __init__(self) -> None:
            super().__init__()
            self._screen_factory = screen_factory
            self.player = None  # ChiptunePlayer | None
            self._accept_flash = None  # AcceptFlash | None

        # -- audio lifecycle (mirrors tui/app.py:_start_audio gating) --
        def _start_audio(self) -> None:
            try:
                from dcent_toolbox.audio import ChiptunePlayer
                from dcent_toolbox.audio.compose import asset_path
            except Exception:  # noqa: BLE001 — optional [audio] extra
                return
            try:
                # ChiptunePlayer self-mutes on NO_AUDIO / DCENT_NO_AUDIO
                # / CI / non-tty / missing PortAudio. We do NOT bypass
                # any of those gates.
                self.player = ChiptunePlayer(asset_path=asset_path())
                self.player.start()
            except Exception:  # noqa: BLE001
                self.player = None

        def _stop_audio(self) -> None:
            player = self.player
            self.player = None
            if player is not None:
                try:
                    player.stop()
                except Exception:  # noqa: BLE001
                    pass

        # -- M Mute action (mirrors tui/app.py:action_toggle_mute) ----
        def action_toggle_mute(self) -> None:
            """Flip mute on the running chiptune player.

            The fleet map/matrix screens advertise "M Mute" and bind
            ``m`` → ``toggle_mute``; their screen-level
            ``action_toggle_mute`` forwards here (Textual does NOT
            auto-bubble a screen-bound action up to the App, so the
            screen delegates explicitly to ``self.app``). Safe no-op when
            no player is running (``[audio]`` extra absent / self-muted env).
            """
            player = self.player
            if player is None:
                return
            try:
                player.toggle_mute()
            except Exception:  # noqa: BLE001 — toggle_mute never raises by contract
                pass

        # -- accepted-share hook: copper-flash + chiptune sting ------
        def on_accepted_share(self, line) -> None:  # noqa: ANN001
            """Fire the visible copper-flash + the chiptune sting.

            Event-driven one-shot: the flash widget self-stops after
            ~500 ms; the sting is a single one-shot. Never raises
            (the fleet-map drain calls this fire-and-forget).
            """
            flash = self._accept_flash
            if flash is not None:
                try:
                    flash.flash()
                except Exception:  # noqa: BLE001
                    pass
            _trigger_accepted_share_sting()

        def on_mount(self) -> None:
            self._start_audio()
            hook = self.on_accepted_share if wants_accept_drop else None
            self.push_screen(self._screen_factory(hook))
            # Mount the one-shot copper-flash bar on top of the screen.
            # fx=enable_fx → under --no-fx flash() is a no-op (the
            # accepted-share colour + ▲ glyph in LogLine.render still
            # fires; FX additive, never load-bearing).
            try:
                from dcent_toolbox.tui.fx.accept_flash import AcceptFlash

                self._accept_flash = AcceptFlash(
                    fx=enable_fx, id="fleet-accept-flash"
                )
                self.screen.mount(self._accept_flash)
            except Exception:  # noqa: BLE001 — flash is additive only
                self._accept_flash = None

        def on_unmount(self) -> None:
            self._stop_audio()

    return _FleetHostApp()


def _launch_fleet_screen(
    screen_factory,
    data_source,
    *,
    enable_fx: bool,
    console: Console,
    wants_accept_drop: bool = False,
) -> None:
    """Spin up a tiny Textual App that hosts ``screen_factory(hook)``.

    Builds the host app via :func:`_make_fleet_host_app`, runs it, and
    guarantees the audio thread is torn down. Returns when the screen
    dismisses.
    """
    app = _make_fleet_host_app(
        screen_factory,
        enable_fx=enable_fx,
        wants_accept_drop=wants_accept_drop,
    )
    if app is None:
        console.print(
            "[red]Textual is not installed.[/red] "
            "Run [bold]pip install 'dcent-toolbox[tui]'[/bold]"
        )
        return
    try:
        app.run()
    except KeyboardInterrupt:
        pass
    finally:
        # Defensive: ensure the audio thread is torn down even if
        # ``run()`` raised before/after the normal unmount path.
        try:
            app._stop_audio()
        except Exception:  # noqa: BLE001
            pass


def run_map(args: argparse.Namespace) -> None:
    """Launch the FleetMapScreen — keygen-aesthetic fleet dashboard."""
    console = Console()
    try:
        from dcent_toolbox.tui.screens.fleet_map import FleetMapScreen
    except ImportError as exc:
        console.print(
            "[red]Textual is not installed.[/red] "
            "Run [bold]pip install 'dcent-toolbox[tui]'[/bold] "
            f"({exc})"
        )
        return
    data_source, enable_fx, _ = _build_fleet_map_data_source(args)

    def _make_screen(hook):
        # ``hook`` is the host app's real accepted-share callback (flash
        # + chiptune sting). The fleet-map screen's
        # _drain_accepted_share_events fires it per accepted line
        # (fire-and-forget; the hook never raises).
        return FleetMapScreen(
            data_source,
            enable_fx=enable_fx,
            on_accepted_share=hook,
        )

    _launch_fleet_screen(
        _make_screen,
        data_source,
        enable_fx=enable_fx,
        console=console,
        wants_accept_drop=True,
    )


def run_matrix(args: argparse.Namespace) -> None:
    """Launch the FleetMatrixScreen — chiptune-soundtracked status grid."""
    console = Console()
    try:
        from dcent_toolbox.tui.screens.fleet_matrix import FleetMatrixScreen
    except ImportError as exc:
        console.print(
            "[red]Textual is not installed.[/red] "
            "Run [bold]pip install 'dcent-toolbox[tui]'[/bold] "
            f"({exc})"
        )
        return
    data_source, enable_fx, _ = _build_fleet_map_data_source(args)
    # FleetMatrixScreen has no on_accepted_share parameter, so the
    # factory ignores the hook arg. The host app still owns a
    # ChiptunePlayer (so its "M Mute" footer is no longer theatre) but
    # no accepted-share copper-flash is wired here — that's the fleet
    # *map* surface (run_map). wants_accept_drop=False.
    _launch_fleet_screen(
        lambda _hook: FleetMatrixScreen(data_source, enable_fx=enable_fx),
        data_source,
        enable_fx=enable_fx,
        console=console,
        wants_accept_drop=False,
    )


def run_export(args: argparse.Namespace) -> None:
    console = Console()
    network = getattr(args, "range", "") or ""
    timeout = getattr(args, "timeout", 2.0)
    concurrency = getattr(args, "concurrency", 50)
    csv_path = getattr(args, "export_csv", None)
    json_path = getattr(args, "export_json", None)

    # Default: CSV with date-stamped name
    if csv_path is None and json_path is None:
        csv_path = f"fleet_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    # Discover
    console.print("[bold]Discovering fleet...[/bold]")
    devices = asyncio.run(discover_fleet(network, timeout=timeout, concurrency=concurrency))

    if not devices:
        console.print("[yellow]No devices found[/yellow]")
        return

    if csv_path:
        csv_data = format_fleet_csv(devices)
        Path(csv_path).write_text(csv_data, encoding="utf-8")
        console.print(f"[green]Exported {len(devices)} devices to {csv_path}[/green]")

    if json_path:
        json_data = format_fleet_json(devices)
        Path(json_path).write_text(json_data, encoding="utf-8")
        console.print(f"[green]Exported {len(devices)} devices to {json_path}[/green]")
