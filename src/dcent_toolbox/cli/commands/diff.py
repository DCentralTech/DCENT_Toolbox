# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""diff command - compare running firmware vs latest available version.

Single-target. Combines two reads:
1. Running firmware version (network → device).
2. Latest available version (manual / manifest / GitHub fallback).

Reports BOTH a target proof scope (`target_observed` vs
`target_unreachable`) AND a separate `latest_source` + `latest_proof_scope`
so automation can tell exactly how confident the comparison is.

States:
- up_to_date — running == latest.
- update_available — running < latest.
- ahead — running > latest (dev / custom build).
- unreachable — couldn't read running version.
- comparison_unavailable — got running but no latest.
- unknown — missing both (never expected, defensive).
- dry_run_ready — `--dry-run/--plan` only.

Caveats embedded in detail:
- "running version reflects what the device reported at the moment of
  read; the device may be mid-update or rolled back since".
- bundled / manifest / manual sources may be stale relative to GitHub.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from dcent_toolbox.core.versions import (
    get_device_version,
    get_latest_version,
    compare_versions,
    scan_firmware_dir,
    get_github_release_notes,
    parse_changelog,
)


DIFF_STATE_DRY_RUN_READY = "dry_run_ready"
DIFF_STATE_UP_TO_DATE = "up_to_date"
DIFF_STATE_UPDATE_AVAILABLE = "update_available"
DIFF_STATE_AHEAD = "ahead"
DIFF_STATE_UNREACHABLE = "unreachable"
DIFF_STATE_COMPARISON_UNAVAILABLE = "comparison_unavailable"
DIFF_STATE_UNKNOWN = "unknown"

DIFF_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
DIFF_PROOF_TARGET_OBSERVED = "target_observed"
DIFF_PROOF_TARGET_UNREACHABLE = "target_unreachable"

LATEST_SOURCE_MANUAL = "manual"
LATEST_SOURCE_MANIFEST = "manifest"
LATEST_SOURCE_GITHUB = "github"
LATEST_SOURCE_UNAVAILABLE = "unavailable"

LATEST_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
LATEST_PROOF_NETWORK_OBSERVED = "network_observed"
LATEST_PROOF_LOCAL_REFERENCE_MISSING = "local_reference_missing"

DIFF_OBSERVATION_CAVEAT = (
    "running version reflects what the device reported at the moment of "
    "read; the device may be mid-update or rolled back since"
)
LATEST_LOCAL_CAVEAT = (
    "latest version came from a local source (manual / manifest); "
    "the upstream may have moved past it"
)


_FIELDNAMES = (
    "ip",
    "success",
    "diff_state",
    "proof_ladder_state",
    "proof_scope",
    "running",
    "latest",
    "latest_source",
    "latest_proof_scope",
    "latest_source_detail",
    "changelog_entries_count",
    "firmware_files_count",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "diff",
        help="Diff firmware: running-vs-latest (version), fleet drift",
        description=(
            "Diff parent command. Subactions:\n"
            "  version <ip>                    — running vs latest firmware\n"
            "  fleet <baseline.json> <target>  — fleet drift vs baseline\n"
            "\n"
            "If no subaction is given, the legacy `diff <ip>` shape routes "
            "to `version <ip>` for backwards compatibility."
        ),
    )
    sub = p.add_subparsers(dest="diff_action", help="Diff action")

    # --- version (legacy default) -------------------------------------
    version_p = sub.add_parser(
        "version",
        help="Compare running firmware vs latest available version",
        description=(
            "Single-target firmware version diff. Reports a top-level "
            "diff_state (up_to_date / update_available / ahead / "
            "unreachable / comparison_unavailable / unknown / "
            "dry_run_ready), target proof_scope (target_observed / "
            "target_unreachable / not_target_contacted), AND a separate "
            "latest_source (manual / manifest / github / unavailable) "
            "with its own latest_proof_scope so automation can decide "
            "whether the comparison is current truth or local-stale."
        ),
    )
    version_p.add_argument("ip", help="Device IP address")
    version_p.add_argument(
        "--latest", default=None, metavar="VERSION",
        help="Manually specify the latest version string (e.g. v0.3.0)",
    )
    version_p.add_argument(
        "--channel", default="stable", choices=("stable", "prerelease", "beta"),
        help="Release discovery channel (default: stable)",
    )
    version_p.add_argument(
        "--firmware-dir", default=None, metavar="PATH",
        help="Scan directory for .bin firmware files",
    )
    version_p.add_argument(
        "--changelog-path", default=None, metavar="PATH",
        help="Path to CHANGELOG.md for diff details",
    )
    version_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact miner or upstream",
    )
    version_p.set_defaults(func=run)

    # --- fleet --------------------------------------------------------
    fleet_p = sub.add_parser(
        "fleet",
        help="Fleet-wide tamper detection against a baseline manifest",
        description=(
            "Probe each host in <target-ip-or-cidr> against a baseline "
            "manifest of expected file SHA256s. Read-only — runs "
            "`sha256sum` per declared remote path over SSH. Reports drift "
            "vs the baseline."
        ),
    )
    fleet_p.add_argument("baseline", help="Path to baseline manifest JSON")
    fleet_p.add_argument(
        "target",
        help="Target IP, CIDR (e.g. 192.168.1.0/24), range, or CSV file",
    )
    fleet_p.add_argument(
        "--diff-format", "-F", dest="fleet_format",
        choices=("json", "md", "tree"), default="tree",
        help="Drift renderer (default: tree)",
    )
    fleet_p.add_argument(
        "--concurrency", type=int, default=8,
        help="Max concurrent SSH probes (default: 8)",
    )
    fleet_p.add_argument(
        "--timeout", type=float, default=10.0,
        help="Per-command SSH timeout in seconds (default: 10)",
    )
    fleet_p.set_defaults(func=run_fleet)

    # Default: if no subaction was given but ip-style positional was
    # passed, fall back to the legacy version-diff handler. argparse
    # alone can't do that elegantly, so we route through ``_dispatch``.
    p.set_defaults(func=_dispatch)


def _dispatch(args: argparse.Namespace) -> None:
    """Top-level dispatcher when no subaction is given.

    Preserves the legacy ``dcent diff <ip>`` shape — if ``args.ip`` was
    bound (legacy callers building Namespace directly), forward to
    :func:`run`. Otherwise print help.
    """
    if getattr(args, "ip", None):
        run(args)
        return
    print(
        "usage: dcent diff {version,fleet} ...\n"
        "       dcent diff version <ip>\n"
        "       dcent diff fleet <baseline.json> <target>"
    )


def _classify_latest_source(raw_source: str, latest_value: str | None) -> tuple[str, str]:
    """Map the raw `get_latest_version` source string to a normalized
    source bucket + a proof_scope value."""
    if latest_value is None:
        return LATEST_SOURCE_UNAVAILABLE, LATEST_PROOF_LOCAL_REFERENCE_MISSING
    raw = (raw_source or "").lower()
    if raw == "manual":
        return LATEST_SOURCE_MANUAL, LATEST_PROOF_LOCAL_ARTIFACT_ONLY
    if raw.startswith("manifest"):
        return LATEST_SOURCE_MANIFEST, LATEST_PROOF_LOCAL_ARTIFACT_ONLY
    if raw.startswith("github"):
        return LATEST_SOURCE_GITHUB, LATEST_PROOF_NETWORK_OBSERVED
    return LATEST_SOURCE_UNAVAILABLE, LATEST_PROOF_LOCAL_REFERENCE_MISSING


def _diff_row(
    *,
    ip: str,
    success: bool,
    diff_state: str,
    proof_scope: str,
    running: str | None,
    latest: str | None,
    latest_source: str,
    latest_proof_scope: str,
    latest_source_detail: str,
    changelog_entries_count: int,
    firmware_files_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "diff_state": diff_state,
        "proof_ladder_state": diff_state,
        "proof_scope": proof_scope,
        "running": running or "",
        "latest": latest or "",
        "latest_source": latest_source,
        "latest_proof_scope": latest_proof_scope,
        "latest_source_detail": latest_source_detail,
        "changelog_entries_count": changelog_entries_count,
        "firmware_files_count": firmware_files_count,
        "detail": detail,
    }


def _print_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    raw_result: dict | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if raw_result is not None:
            envelope["result"]["changelog"] = raw_result.get("changelog", [])
            envelope["result"]["firmware_files"] = raw_result.get("firmware_files", [])
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    _print_diff_table(console, row=row, raw_result=raw_result)


def _print_diff_table(
    console: Console,
    *,
    row: dict[str, object],
    raw_result: dict | None,
) -> None:
    state = row["diff_state"]
    status_map = {
        DIFF_STATE_UP_TO_DATE: ("[green]UP TO DATE[/green]", "green"),
        DIFF_STATE_UPDATE_AVAILABLE: ("[yellow]UPDATE AVAILABLE[/yellow]", "yellow"),
        DIFF_STATE_AHEAD: ("[cyan]AHEAD (dev/custom build)[/cyan]", "cyan"),
        DIFF_STATE_UNREACHABLE: ("[red]DEVICE UNREACHABLE[/red]", "red"),
        DIFF_STATE_COMPARISON_UNAVAILABLE: ("[yellow]COMPARISON UNAVAILABLE[/yellow]", "yellow"),
        DIFF_STATE_UNKNOWN: ("[dim]UNKNOWN[/dim]", "dim"),
        DIFF_STATE_DRY_RUN_READY: ("[yellow]DRY RUN[/yellow]", "yellow"),
    }
    status_text, border_color = status_map.get(state, ("[dim]UNKNOWN[/dim]", "dim"))
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Label", style="bold")
    table.add_column("Value")
    table.add_row("Device", str(row.get("ip", "")))
    table.add_row("Running", str(row.get("running") or "[red]unreachable[/red]"))
    latest_source = row.get("latest_source", "")
    latest_text = (
        f"{row.get('latest')} [dim]({latest_source})[/dim]"
        if row.get("latest") else "[dim]unknown[/dim]"
    )
    table.add_row("Latest", latest_text)
    table.add_row("Status", status_text)
    table.add_row("Proof scope", str(row.get("proof_scope", "")))
    table.add_row("Latest proof scope", str(row.get("latest_proof_scope", "")))
    console.print(Panel(table, title="Firmware Version Check", border_style=border_color))

    if raw_result and raw_result.get("changelog"):
        running = row.get("running")
        console.print(f"\n[bold]Changes since {running}:[/bold]")
        for entry in raw_result["changelog"]:
            version = entry.get("version", "")
            date = entry.get("date", "")
            header = f"  [bold cyan]{version}[/bold cyan]"
            if date:
                header += f" [dim]({date})[/dim]"
            console.print(header)
            for category, items in entry.get("changes", {}).items():
                color = "red" if category.lower() == "breaking" else "white"
                for item in items:
                    console.print(f"    [{color}]- [{category}] {item}[/{color}]")
        console.print()

    if raw_result and raw_result.get("firmware_files"):
        latest = row.get("latest")
        running = row.get("running")
        fw_table = Table(title="Firmware Files", show_lines=False)
        fw_table.add_column("Filename", style="cyan")
        fw_table.add_column("Version")
        fw_table.add_column("Size", justify="right")
        for fw in raw_result["firmware_files"]:
            version = fw.get("version", "unknown")
            if latest and version == latest:
                version_style = f"[green]{version} (latest)[/green]"
            elif running and version == running:
                version_style = f"[yellow]{version} (running)[/yellow]"
            else:
                version_style = version
            fw_table.add_row(fw.get("filename", ""), version_style, str(fw.get("size", "")))
        console.print(fw_table)


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)
    ip = args.ip

    if dry_run:
        row = _diff_row(
            ip=ip,
            success=True,
            diff_state=DIFF_STATE_DRY_RUN_READY,
            proof_scope=DIFF_PROOF_NOT_TARGET_CONTACTED,
            running=None,
            latest=None,
            latest_source=LATEST_SOURCE_UNAVAILABLE,
            latest_proof_scope=LATEST_PROOF_LOCAL_REFERENCE_MISSING,
            latest_source_detail="",
            changelog_entries_count=0,
            firmware_files_count=0,
            detail=(
                f"Plan only; would read running version from {ip} and resolve "
                "latest from manual / manifest / GitHub. No device contact, no "
                f"network calls. Caveat on execute: {DIFF_OBSERVATION_CAVEAT}."
            ),
        )
        _print_envelope(console, fmt=fmt, row=row)
        return

    raw = asyncio.run(_diff_async(
        ip=ip,
        manual_latest=args.latest,
        firmware_dir=args.firmware_dir,
        changelog_path=args.changelog_path,
        channel=getattr(args, "channel", "stable"),
    ))

    running = raw.get("running")
    latest = raw.get("latest")
    raw_source = raw.get("latest_source") or ""
    raw_status = raw.get("status") or DIFF_STATE_UNKNOWN
    latest_source, latest_proof_scope = _classify_latest_source(raw_source, latest)

    target_proof_scope = (
        DIFF_PROOF_TARGET_OBSERVED if running else DIFF_PROOF_TARGET_UNREACHABLE
    )
    if not running:
        diff_state = DIFF_STATE_UNREACHABLE
        success = False
        detail = raw.get("error") or f"Could not read running version from {ip}"
    elif not latest:
        diff_state = DIFF_STATE_COMPARISON_UNAVAILABLE
        success = True
        detail = (
            f"Read running={running} but could not determine latest. "
            f"Caveat: {DIFF_OBSERVATION_CAVEAT}."
        )
    elif raw_status in (DIFF_STATE_UP_TO_DATE, DIFF_STATE_UPDATE_AVAILABLE, DIFF_STATE_AHEAD):
        diff_state = raw_status
        success = True
        caveats = [DIFF_OBSERVATION_CAVEAT]
        if latest_proof_scope == LATEST_PROOF_LOCAL_ARTIFACT_ONLY:
            caveats.append(LATEST_LOCAL_CAVEAT)
        detail = (
            f"running={running}, latest={latest} ({latest_source}). "
            f"Caveat: {'; '.join(caveats)}."
        )
    else:
        diff_state = DIFF_STATE_UNKNOWN
        success = False
        detail = "Unable to compare versions"

    row = _diff_row(
        ip=ip,
        success=success,
        diff_state=diff_state,
        proof_scope=target_proof_scope,
        running=running,
        latest=latest,
        latest_source=latest_source,
        latest_proof_scope=latest_proof_scope,
        latest_source_detail=raw_source,
        changelog_entries_count=len(raw.get("changelog", []) or []),
        firmware_files_count=len(raw.get("firmware_files", []) or []),
        detail=detail,
    )
    _print_envelope(console, fmt=fmt, row=row, raw_result=raw)


async def _diff_async(
    ip: str,
    manual_latest: str | None = None,
    firmware_dir: str | None = None,
    changelog_path: str | None = None,
    channel: str = "stable",
) -> dict:
    """Gather version info and build comparison result (preserved shape)."""
    result: dict = {
        "ip": ip,
        "running": None,
        "latest": None,
        "latest_source": None,
        "status": "unknown",
        "firmware_files": [],
        "changelog": [],
    }

    running = await get_device_version(ip)
    result["running"] = running

    if running is None:
        result["status"] = "unreachable"
        result["error"] = f"Could not connect to device at {ip}"

    latest, source = await get_latest_version(manual_version=manual_latest, channel=channel)
    result["latest"] = latest
    result["latest_source"] = source

    if running and latest:
        try:
            cmp = compare_versions(running, latest)
        except ValueError as exc:
            result["status"] = "unknown"
            result["error"] = f"Could not compare running={running!r} with latest={latest!r}: {exc}"
            cmp = None
        if cmp is None:
            pass
        elif cmp == 0:
            result["status"] = "up_to_date"
        elif cmp < 0:
            result["status"] = "update_available"
        else:
            result["status"] = "ahead"

        if cmp is not None and cmp < 0:
            entries = []
            if changelog_path:
                entries = parse_changelog(changelog_path)
            if not entries:
                try:
                    entries = await get_github_release_notes()
                except Exception:
                    entries = []
            relevant = []
            for entry in entries:
                try:
                    if (
                        compare_versions(entry.version, running) > 0
                        and compare_versions(entry.version, latest) <= 0
                    ):
                        relevant.append(entry.to_dict())
                except ValueError:
                    continue
            result["changelog"] = relevant
    elif not running:
        result["status"] = "unreachable"

    if firmware_dir:
        try:
            result["firmware_files"] = scan_firmware_dir(firmware_dir)
        except Exception:
            result["firmware_files"] = []

    return result


# ---------------------------------------------------------------------------
# `dcent diff fleet` — fleet-wide tamper detection against a baseline manifest
# ---------------------------------------------------------------------------


_FLEET_FIELDNAMES = (
    "baseline_path",
    "target_spec",
    "success",
    "fleet_state",
    "proof_scope",
    "hosts",
    "reachable",
    "unreachable",
    "clean",
    "drifted",
    "detail",
)


FLEET_STATE_CLEAN = "fleet_clean"
FLEET_STATE_DRIFTED = "fleet_drifted"
FLEET_STATE_PARTIAL = "fleet_partial"
FLEET_STATE_UNREACHABLE = "fleet_unreachable"
FLEET_STATE_FAILED = "fleet_failed"
FLEET_STATE_BASELINE_MISSING = "baseline_missing"

FLEET_PROOF_SSH_OBSERVED = "ssh_baseline_observed"
FLEET_PROOF_BASELINE_UNREADABLE = "baseline_unreadable"
FLEET_PROOF_NO_HOSTS = "no_hosts_resolved"
FLEET_PROOF_ALL_UNREACHABLE = "all_hosts_unreachable"


def _fleet_state_for(drift) -> tuple[str, str]:
    """Classify a FleetDrift result into ``(fleet_state, proof_scope)``."""
    if not drift.hosts:
        return FLEET_STATE_FAILED, FLEET_PROOF_NO_HOSTS
    reachable = drift.reachable_count()
    if reachable == 0:
        return FLEET_STATE_UNREACHABLE, FLEET_PROOF_ALL_UNREACHABLE
    drifted = drift.drift_count()
    unreachable = drift.unreachable_count()
    if drifted == 0 and unreachable == 0:
        return FLEET_STATE_CLEAN, FLEET_PROOF_SSH_OBSERVED
    if drifted == 0 and unreachable > 0:
        # Reachable hosts all clean, but some hosts didn't answer.
        return FLEET_STATE_PARTIAL, FLEET_PROOF_SSH_OBSERVED
    return FLEET_STATE_DRIFTED, FLEET_PROOF_SSH_OBSERVED


def run_fleet(args: argparse.Namespace) -> None:
    """Handle ``dcent diff fleet <baseline.json> <target>``."""
    # Local imports keep top-of-module clean; the diff engine is a
    # large module and the legacy ``version`` path doesn't need it.
    from dcent_toolbox.core.diff_engine import (
        compute_fleet_drift,
        render_fleet_drift_json,
        render_fleet_drift_md,
        render_fleet_drift_tree,
    )

    console = Console()
    fmt = getattr(args, "output_format", "table")
    fleet_fmt = getattr(args, "fleet_format", "tree")
    baseline_path = args.baseline
    target_spec = args.target
    concurrency = max(1, int(getattr(args, "concurrency", 8)))
    timeout = float(getattr(args, "timeout", 10.0))

    try:
        drift = asyncio.run(compute_fleet_drift(
            baseline_path,
            target_spec,
            concurrency=concurrency,
            timeout=timeout,
        ))
    except FileNotFoundError as e:
        row = {
            "baseline_path": baseline_path,
            "target_spec": target_spec,
            "success": False,
            "fleet_state": FLEET_STATE_BASELINE_MISSING,
            "proof_scope": FLEET_PROOF_BASELINE_UNREADABLE,
            "hosts": 0,
            "reachable": 0,
            "unreachable": 0,
            "clean": 0,
            "drifted": 0,
            "detail": str(e),
        }
        _print_fleet_envelope(console, fmt=fmt, row=row, drift=None, fleet_fmt=fleet_fmt)
        return
    except ValueError as e:
        row = {
            "baseline_path": baseline_path,
            "target_spec": target_spec,
            "success": False,
            "fleet_state": FLEET_STATE_BASELINE_MISSING,
            "proof_scope": FLEET_PROOF_BASELINE_UNREADABLE,
            "hosts": 0,
            "reachable": 0,
            "unreachable": 0,
            "clean": 0,
            "drifted": 0,
            "detail": f"Baseline manifest invalid: {e}",
        }
        _print_fleet_envelope(console, fmt=fmt, row=row, drift=None, fleet_fmt=fleet_fmt)
        return
    except Exception as e:
        row = {
            "baseline_path": baseline_path,
            "target_spec": target_spec,
            "success": False,
            "fleet_state": FLEET_STATE_FAILED,
            "proof_scope": FLEET_PROOF_BASELINE_UNREADABLE,
            "hosts": 0,
            "reachable": 0,
            "unreachable": 0,
            "clean": 0,
            "drifted": 0,
            "detail": f"Fleet probe failed: {e}",
        }
        _print_fleet_envelope(console, fmt=fmt, row=row, drift=None, fleet_fmt=fleet_fmt)
        return

    state, proof_scope = _fleet_state_for(drift)
    success = state in (FLEET_STATE_CLEAN, FLEET_STATE_DRIFTED, FLEET_STATE_PARTIAL)
    row = {
        "baseline_path": baseline_path,
        "target_spec": target_spec,
        "success": success,
        "fleet_state": state,
        "proof_scope": proof_scope,
        "hosts": len(drift.hosts),
        "reachable": drift.reachable_count(),
        "unreachable": drift.unreachable_count(),
        "clean": drift.clean_count(),
        "drifted": drift.drift_count(),
        "detail": (
            f"hosts={len(drift.hosts)} reachable={drift.reachable_count()} "
            f"clean={drift.clean_count()} drift={drift.drift_count()} "
            f"unreachable={drift.unreachable_count()}."
        ),
    }
    _print_fleet_envelope(console, fmt=fmt, row=row, drift=drift, fleet_fmt=fleet_fmt)


def _print_fleet_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict,
    drift,
    fleet_fmt: str,
) -> None:
    """Print the fleet-drift envelope in the requested format."""
    from dcent_toolbox.core.diff_engine import (
        render_fleet_drift_json,
        render_fleet_drift_md,
        render_fleet_drift_tree,
    )

    if fmt == "json":
        envelope = {"result": dict(row)}
        if drift is not None:
            envelope["result"]["drift"] = drift.to_dict()
            if fleet_fmt == "tree":
                envelope["result"]["drift_tree"] = render_fleet_drift_tree(drift)
            elif fleet_fmt == "md":
                envelope["result"]["drift_md"] = render_fleet_drift_md(drift)
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FLEET_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    # table mode → render the chosen drift format directly.
    if drift is None:
        console.print(f"[red]{row['detail']}[/red]")
        return
    if fleet_fmt == "json":
        print(render_fleet_drift_json(drift))
        return
    if fleet_fmt == "md":
        print(render_fleet_drift_md(drift))
        return
    print(render_fleet_drift_tree(drift))
