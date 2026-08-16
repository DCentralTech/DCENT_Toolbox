# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""fingerprint command - identify control board type and map applicable exploits.

Read-only board identification: probes /proc/cpuinfo, /proc/mtd, and other
sysfs paths to recognize Zynq / BBB / Amlogic / CVitek control boards and
map known exploits. Reports a per-target proof scope:

- target_observed_identified — board fingerprint completed; board_type
  was recognized (one of zynq, bbb, amlogic, cvitek).
- target_observed_unidentified — fingerprint completed but the board did
  not match any known signature (board_type=unknown).
- target_unreachable — fingerprint did not complete (exception in op).
- not_target_contacted — `--dry-run/--plan` only.

Note: `target_observed_identified` describes board recognition, not
exploit success. The applicable exploit list represents reference
exploits known to work on the board type — actual exploitability on this
specific unit still requires running the exploit.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from dcent_toolbox.cli.common import get_targets, print_doctor_next_step
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.exploits.board_fingerprint import fingerprint_board, ExploitFeasibility


FEASIBILITY_COLORS = {
    "easy": "bold green",
    "moderate": "yellow",
    "hard": "red",
    "blocked": "bold red",
}


FINGERPRINT_STATE_DRY_RUN_READY = "dry_run_ready"
FINGERPRINT_STATE_IDENTIFIED = "identified"
FINGERPRINT_STATE_UNIDENTIFIED = "unidentified"
FINGERPRINT_STATE_FAILED = "failed"

FINGERPRINT_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
FINGERPRINT_PROOF_TARGET_OBSERVED_IDENTIFIED = "target_observed_identified"
FINGERPRINT_PROOF_TARGET_OBSERVED_UNIDENTIFIED = "target_observed_unidentified"
FINGERPRINT_PROOF_TARGET_UNREACHABLE = "target_unreachable"

FINGERPRINT_OBSERVATION_CAVEAT = (
    "applicable exploit list is reference data for the board type, not proof "
    "the exploit will succeed on this unit"
)

_FIELDNAMES = (
    "ip",
    "success",
    "fingerprint_state",
    "proof_ladder_state",
    "proof_scope",
    "board_type",
    "board_variant",
    "soc",
    "architecture",
    "miner_model",
    "overall_feasibility",
    "exploits_count",
    "detail",
)


# Runnable-command mapping. Keys MUST match `ApplicableExploit.name` values
# produced by `exploits.board_fingerprint` (case-sensitive). The placeholder
# `{ip}` is interpolated at render time. ``destructive=True`` means the
# rendered line is prefixed with the ``# DESTRUCTIVE — confirm before
# running:`` comment marker so a copy-paste lands as a comment first; the
# operator must un-comment before executing.
#
# DO NOT auto-execute any entry here — this table is a copy-paste helper
# only. Read-only weapons (probe / audit / fingerprint / fan get / tune
# get / backup save / etc.) stay un-prefixed for ergonomics.
_RUNNABLE_EXPLOITS: dict[str, dict[str, object]] = {
    # ----- Zynq -----
    "SD Card Boot": {
        "command": "dcent sdcard matrix",
        "destructive": False,
    },
    "Signature Bypass (CGI overwrite)": {
        "command": "dcent unlock {ip} --method signature-bypass",
        "destructive": True,
    },
    "Signature Bypass (runme.sh)": {
        "command": "dcent unlock {ip} --method runme",
        "destructive": True,
    },
    "Hostname Injection (CVE-2018-11220)": {
        "command": "dcent unlock {ip} --method hostname-injection",
        "destructive": True,
    },
    "EEPROM Read": {
        "command": "dcent eeprom {ip} --board 0",
        "destructive": False,
    },
    # ----- BBB -----
    "NAND Write": {
        "command": "dcent backup nand {ip} --plan",
        "destructive": True,
    },
    "U-Boot Serial Console": {
        "command": "# physical UART access only — no dcent subcommand",
        "destructive": False,
        "no_runnable": True,
    },
    "SYSBOOT Pin Strapping": {
        "command": "# physical pin-strap only — no dcent subcommand",
        "destructive": False,
        "no_runnable": True,
    },
    # ----- Amlogic -----
    "USB OTG Unlock": {
        "command": "# physical USB-A↔USB-A cable + 3rd-party tool — no dcent subcommand",
        "destructive": False,
        "no_runnable": True,
    },
    "JP1 Jumper Recovery": {
        "command": "# physical JP1 + USB recovery mode — no dcent subcommand",
        "destructive": False,
        "no_runnable": True,
    },
    "Amlogic Recovery Research": {
        "command": "# research-grade only — no DCENT_OS flash route",
        "destructive": False,
        "no_runnable": True,
    },
    "Board Replacement": {
        "command": "# physical control-board swap — no dcent subcommand",
        "destructive": False,
        "no_runnable": True,
    },
    # ----- CVitek -----
    "SD Card Boot (non-persistent)": {
        "command": "dcent sdcard matrix",
        "destructive": False,
    },
    "Network Re-injection": {
        "command": "# 3rd-party workflow context — not a DCENT_OS supported path",
        "destructive": False,
        "no_runnable": True,
    },
    "U-Boot Env Modification": {
        "command": "# experimental — requires live eMMC map + restore-to-stock proof",
        "destructive": True,
        "no_runnable": True,
    },
    "LuxOS Persistent Install": {
        "command": "# external vendor context — not DCENT_OS flash readiness",
        "destructive": False,
        "no_runnable": True,
    },
    # ----- Universal -----
    "Password Recovery": {
        "command": "dcent password {ip}",
        "destructive": False,
    },
    "VNish Security Audit": {
        "command": "dcent audit {ip}",
        "destructive": False,
    },
    "Config Backup/Restore": {
        "command": "dcent backup save {ip}",
        "destructive": False,
    },
}


_DESTRUCTIVE_PREFIX = "# DESTRUCTIVE — confirm before running:"


def _runnable_command_for(exploit_name: str, ip: str) -> tuple[str, bool, bool]:
    """Return (rendered_command, destructive, has_real_subcommand).

    ``rendered_command`` is the final, copy-pasteable string (with the
    destructive prefix line baked in when applicable).
    ``destructive`` mirrors the registry classification.
    ``has_real_subcommand`` is False when the entry is a placeholder
    comment (physical / 3rd-party / research-only).
    """
    entry = _RUNNABLE_EXPLOITS.get(exploit_name)
    if entry is None:
        return (
            f"# no canonical dcent subcommand mapped for: {exploit_name}",
            False,
            False,
        )
    template = str(entry["command"])
    destructive = bool(entry.get("destructive", False))
    has_real = not bool(entry.get("no_runnable", False))
    cmd = template.format(ip=ip)
    if destructive and has_real:
        cmd = f"{_DESTRUCTIVE_PREFIX}\n# {cmd}"
    return cmd, destructive, has_real


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "fingerprint",
        help="Identify control board and list applicable exploits",
        description=(
            "Read-only board identification. Reports a per-target proof "
            "scope: target_observed_identified (board recognized), "
            "target_observed_unidentified (completed but unknown), "
            "target_unreachable (op failed), or not_target_contacted "
            "(--dry-run only). Identification IS proof of board type — but "
            "the listed applicable exploits are reference data, not proof "
            "any exploit will succeed on this specific unit."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show fingerprint plan only; do not contact miners",
    )
    p.add_argument(
        "--runnable-exploits",
        action="store_true",
        default=False,
        help=(
            "Also emit a copy-pasteable `dcent <subcommand> <ip> ...` line per "
            "applicable exploit. Destructive runnables are prefixed with a "
            "`# DESTRUCTIVE` comment line so a copy-paste lands as a comment "
            "first. Does NOT auto-execute anything."
        ),
    )
    p.set_defaults(func=run)


def _fingerprint_state_from_report(fp) -> str:
    if fp is None:
        return FINGERPRINT_STATE_FAILED
    if getattr(fp, "board_type", None) is None:
        return FINGERPRINT_STATE_UNIDENTIFIED
    if fp.board_type.value == "unknown":
        return FINGERPRINT_STATE_UNIDENTIFIED
    return FINGERPRINT_STATE_IDENTIFIED


def _proof_scope_from_report(fp) -> str:
    if fp is None:
        return FINGERPRINT_PROOF_TARGET_UNREACHABLE
    if getattr(fp, "board_type", None) is None:
        return FINGERPRINT_PROOF_TARGET_OBSERVED_UNIDENTIFIED
    if fp.board_type.value == "unknown":
        return FINGERPRINT_PROOF_TARGET_OBSERVED_UNIDENTIFIED
    return FINGERPRINT_PROOF_TARGET_OBSERVED_IDENTIFIED


def _fingerprint_row(
    *,
    ip: str,
    success: bool,
    fingerprint_state: str,
    proof_scope: str,
    board_type: str,
    board_variant: str,
    soc: str,
    architecture: str,
    miner_model: str,
    overall_feasibility: str,
    exploits_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "fingerprint_state": fingerprint_state,
        "proof_ladder_state": fingerprint_state,
        "proof_scope": proof_scope,
        "board_type": board_type,
        "board_variant": board_variant,
        "soc": soc,
        "architecture": architecture,
        "miner_model": miner_model,
        "overall_feasibility": overall_feasibility,
        "exploits_count": exploits_count,
        "detail": detail,
    }


def _exploits_payload(fp, *, with_runnables: bool) -> list[dict[str, object]]:
    """Serialize the per-exploit list for JSON envelopes.

    When ``with_runnables`` is True each exploit dict carries a
    ``runnable_command`` (copy-pasteable, prefixed with the destructive
    comment marker when applicable) and a ``destructive`` boolean.
    """
    payload: list[dict[str, object]] = []
    for exploit in getattr(fp, "exploits", []) or []:
        entry: dict[str, object] = {
            "name": exploit.name,
            "feasibility": exploit.feasibility.value,
            "method": exploit.method,
            "notes": getattr(exploit, "notes", "") or "",
        }
        if with_runnables:
            cmd, destructive, has_real = _runnable_command_for(exploit.name, fp.ip)
            entry["runnable_command"] = cmd
            entry["destructive"] = destructive
            entry["has_dcent_subcommand"] = has_real
        payload.append(entry)
    return payload


def _print_fingerprint_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
    with_runnables: bool = False,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None:
                payload["report"] = result.data.to_dict()
                payload["exploits"] = _exploits_payload(
                    result.data, with_runnables=with_runnables
                )
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        if with_runnables:
            # Wide CSV: one row per (target × exploit), runnable_command column
            # appended. Targets with zero exploits still emit a single summary
            # row so the per-target proof_scope is preserved.
            wide_fields = _FIELDNAMES + (
                "exploit_name",
                "exploit_feasibility",
                "exploit_method",
                "destructive",
                "has_dcent_subcommand",
                "runnable_command",
            )
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=wide_fields)
            writer.writeheader()
            for result, row in zip(results, rows):
                fp = result.data
                exploits = getattr(fp, "exploits", None) if fp is not None else None
                if not exploits:
                    writer.writerow({**row,
                                     "exploit_name": "",
                                     "exploit_feasibility": "",
                                     "exploit_method": "",
                                     "destructive": "",
                                     "has_dcent_subcommand": "",
                                     "runnable_command": ""})
                    continue
                for exploit in exploits:
                    cmd, destructive, has_real = _runnable_command_for(
                        exploit.name, fp.ip
                    )
                    writer.writerow({**row,
                                     "exploit_name": exploit.name,
                                     "exploit_feasibility": exploit.feasibility.value,
                                     "exploit_method": exploit.method,
                                     "destructive": destructive,
                                     "has_dcent_subcommand": has_real,
                                     "runnable_command": cmd})
            print(out.getvalue().rstrip())
            return
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        if not r.data:
            console.print(f"  [red]{r.miner.ip}: {row.get('detail', 'Fingerprint failed')}[/red]")
            continue
        fp = r.data
        feas_style = FEASIBILITY_COLORS.get(fp.feasibility.value, "")
        console.print(Panel(
            f"[bold]{fp.ip}[/bold] (proof_scope: {row['proof_scope']})\n"
            f"  Board: [cyan]{fp.board_variant}[/cyan] ({fp.board_type.value})\n"
            f"  SoC: {fp.soc or 'unknown'} | Arch: {fp.architecture or 'unknown'}\n"
            f"  Kernel: {fp.kernel or 'unknown'} | RAM: {fp.memory_mb or '?'}MB\n"
            f"  Storage: {fp.storage_type or 'unknown'} | Boot: {fp.boot_source or 'unknown'}\n"
            f"  eFuse: {fp.efuse_status or 'unknown'} | Model: {fp.miner_model or 'unknown'}\n"
            f"  Overall hackability: [{feas_style}]{fp.feasibility.value.upper()}[/{feas_style}]",
            title="[bold]Control Board Fingerprint[/bold]",
        ))
        if fp.exploits:
            table = Table(show_header=True, title="Applicable Exploits")
            table.add_column("Exploit", width=30)
            table.add_column("Feasibility", width=12)
            if with_runnables:
                table.add_column("Method", width=40)
                table.add_column("Runnable command", overflow="fold")
            else:
                table.add_column("Method")
            for exploit in fp.exploits:
                f_style = FEASIBILITY_COLORS.get(exploit.feasibility.value, "")
                method_cell = (
                    exploit.method[:70] + "..." if len(exploit.method) > 70 else exploit.method
                )
                feas_cell = f"[{f_style}]{exploit.feasibility.value}[/{f_style}]"
                if with_runnables:
                    cmd, destructive, has_real = _runnable_command_for(
                        exploit.name, fp.ip
                    )
                    if destructive and has_real:
                        feas_cell = (
                            f"[{f_style}]{exploit.feasibility.value}[/{f_style}] "
                            f"[bold red]DESTRUCTIVE[/bold red]"
                        )
                        runnable_cell = f"[red]{cmd}[/red]"
                    elif not has_real:
                        runnable_cell = f"[dim]{cmd}[/dim]"
                    else:
                        runnable_cell = f"[green]{cmd}[/green]"
                    table.add_row(
                        exploit.name,
                        feas_cell,
                        method_cell,
                        runnable_cell,
                    )
                else:
                    table.add_row(
                        exploit.name,
                        feas_cell,
                        method_cell,
                    )
            console.print(table)
            if with_runnables:
                console.print(
                    "  [dim]Destructive runnables are prefixed with "
                    "`# DESTRUCTIVE — confirm before running:` — un-comment "
                    "manually before executing. `dcent fingerprint` never "
                    "auto-executes any exploit.[/dim]"
                )
        console.print()
    fingerprinted = [r.miner.ip for r in results if r.data]
    if fingerprinted:
        print_doctor_next_step(console, fingerprinted)


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run(args: argparse.Namespace) -> int:
    """Fingerprint the control board of each target.

    REL-10 exit contract (process exit code, envelope contents unchanged):
    - 0 — at least one target was reached (board identified OR reachable
      but unidentified), OR a ``--dry-run/--plan`` path.
    - 1 — every target was unreachable (the fingerprint op raised), or no
      targets resolved. A mixed batch exits 0.
    """
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return 1
        console.print("[red]No targets specified[/red]")
        return 1

    if dry_run:
        rows = [
            _fingerprint_row(
                ip=miner.ip,
                success=True,
                fingerprint_state=FINGERPRINT_STATE_DRY_RUN_READY,
                proof_scope=FINGERPRINT_PROOF_NOT_TARGET_CONTACTED,
                board_type="",
                board_variant="",
                soc="",
                architecture="",
                miner_model="",
                overall_feasibility="",
                exploits_count=0,
                detail=(
                    "Plan only; would probe /proc/cpuinfo, /proc/mtd, and sysfs paths "
                    "to identify board type and map applicable exploits. "
                    "No miner contact, no SSH commands. "
                    f"Caveat on execute: {FINGERPRINT_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return 0
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return 0
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['fingerprint_state']}[/yellow] - {row['detail']}")
        return 0

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def fingerprint_op(miner):
        try:
            await detect_firmware(miner, password=password)
            fp = await fingerprint_board(miner, password=password)
            return BatchResult(miner=miner, success=True, data=fp)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, fingerprint_op, concurrency=concurrency, label="Fingerprinting boards",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        fp = r.data
        fingerprint_state = _fingerprint_state_from_report(fp)
        proof_scope = _proof_scope_from_report(fp)
        if fp is None:
            rows.append(_fingerprint_row(
                ip=r.miner.ip,
                success=False,
                fingerprint_state=fingerprint_state,
                proof_scope=proof_scope,
                board_type="",
                board_variant="",
                soc="",
                architecture="",
                miner_model="",
                overall_feasibility="",
                exploits_count=0,
                detail=r.error or "Fingerprint failed",
            ))
            continue
        rows.append(_fingerprint_row(
            ip=r.miner.ip,
            success=True,
            fingerprint_state=fingerprint_state,
            proof_scope=proof_scope,
            board_type=fp.board_type.value,
            board_variant=fp.board_variant or "",
            soc=fp.soc or "",
            architecture=fp.architecture or "",
            miner_model=fp.miner_model or "",
            overall_feasibility=fp.feasibility.value,
            exploits_count=len(fp.exploits),
            detail=(
                f"Identified as {fp.board_variant or fp.board_type.value} "
                f"({len(fp.exploits)} reference exploit(s) listed). "
                f"Caveat: {FINGERPRINT_OBSERVATION_CAVEAT}."
                if fingerprint_state == FINGERPRINT_STATE_IDENTIFIED
                else "Board type not recognized; no signatures matched."
            ),
        ))

    with_runnables = bool(getattr(args, "runnable_exploits", False))
    _print_fingerprint_rows(
        console, results, rows, fmt=fmt, with_runnables=with_runnables
    )

    # REL-10 exit code: 0 iff at least one target was reached — board
    # identified OR reachable-but-unidentified. Only a fingerprint op that
    # raised (state=failed / target_unreachable) is a hard failure.
    # All-failed → 1; mixed → 0.
    reached_any = any(
        row["fingerprint_state"] in (
            FINGERPRINT_STATE_IDENTIFIED,
            FINGERPRINT_STATE_UNIDENTIFIED,
        )
        for row in rows
    )
    return 0 if reached_any else 1
