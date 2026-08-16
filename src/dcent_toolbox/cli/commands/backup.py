# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""backup command — backup and restore miner configuration.

Supports two modes:
  - **SSH-based** (Antminer/BraiinsOS/VNish) — existing config file backup
  - **HTTP-based** (BitAxe/AxeOS) — NVS config via REST API, auto-detected
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.preflight import detect_board_family, gather_miner_state
from dcent_toolbox.exploits.config_backup import backup_config, restore_config, ConfigBackup
from dcent_toolbox.exploits.firmware_backup import (
    capture_am2_full_nand_backup,
    capture_am2_lab_evidence,
    capture_am2_restore_action_proof,
    backup_amlogic_rootfs_window,
    backup_full_config,
    inspect_am2_artifact_state,
    inspect_amlogic_artifact_state,
    list_mtd_partitions,
    readback_amlogic_rootfs_window,
    restore_amlogic_rootfs_window,
    write_amlogic_rootfs_window,
)
from dcent_toolbox.transport.http import http_get_json


def _recovery_first_steps(board_family: str = "") -> list[str]:
    family = (board_family or "").lower()
    if family == "amlogic":
        return [
            "1. Capture the exact-target backup: dcent backup amlogic-backup <ip> --output-dir <dir>",
            "2. Prove restore before any write: dcent backup amlogic-restore <ip> --artifact-dir <dir> --lab-only --i-have-recovery -y",
            "3. Only after artifact_state=restore_verified, rerun install --dry-run with the same --artifact-dir.",
        ]
    if family == "am2":
        return [
            "1. Capture baseline + full-NAND readback: dcent backup prepare-am2-persistent-lab <ip> --artifact-dir <dir>",
            "2. Capture rollback evidence after the recovery drill: dcent backup rollback <ip> --artifact-dir <dir>",
            "3. Capture restore snapshot evidence: dcent backup restore-verify <ip> --artifact-dir <dir>",
            "4. Persistent lab install still requires a separate verified restore-action proof before install can unlock.",
        ]
    return [
        "1. Run dcent doctor <ip> and dcent fingerprint <ip> to identify the board family.",
        "2. Run dcent backup prepare-lab <ip> --artifact-dir <dir> before install dry-runs.",
    ]


def _print_recovery_first_steps(console: Console, board_family: str = "") -> None:
    console.print("  Recovery first steps:")
    for line in _recovery_first_steps(board_family):
        console.print(f"    {line}")


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("backup", help="Backup or restore miner configuration")
    sub = p.add_subparsers(dest="backup_action")

    # backup save
    p_save = sub.add_parser("save", help="Save miner config to file")
    p_save.add_argument("targets", nargs="+", help="Target IPs")
    p_save.add_argument("--output-dir", "-o", default="backups", help="Output directory")
    p_save.add_argument(
        "--output", dest="output_file", default=None,
        help="Output file path (single target only, overrides --output-dir)",
    )
    p_save.add_argument(
        "--dry-run",
        "--plan",
        action="store_true",
        help="Show backup save plan only; do not contact miners or write files",
    )

    # backup restore
    p_restore = sub.add_parser("restore", help="Restore miner config from file")
    p_restore.add_argument("targets", nargs="+", help="Target IPs")
    p_restore.add_argument("--file", "-f", "--input", required=True, help="Backup JSON file")
    p_restore.add_argument(
        "--dry-run", action="store_true",
        help="Show what would be changed without applying",
    )

    # backup nand
    p_nand = sub.add_parser("nand", help="List NAND partitions")
    p_nand.add_argument("targets", nargs="+", help="Target IPs")
    p_nand.add_argument(
        "--dry-run",
        "--plan",
        action="store_true",
        help="Show backup nand plan only; do not contact miners or read MTD",
    )

    # backup amlogic-backup
    p_ab = sub.add_parser("amlogic-backup", help="Lab-only backup of Amlogic rootfs window")
    p_ab.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_ab.add_argument("--output-dir", "-o", required=True, help="Artifact directory")

    # backup amlogic-readback
    p_ar = sub.add_parser("amlogic-readback", help="Lab-only readback compare for Amlogic rootfs window")
    p_ar.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_ar.add_argument("--image", "-f", required=True, help="Candidate image to compare against flashed window")
    p_ar.add_argument("--output-dir", "-o", required=True, help="Artifact directory")

    # backup amlogic-restore
    p_restore_amlogic = sub.add_parser("amlogic-restore", help="Guarded persistent lab rollback of a saved Amlogic backup")
    p_restore_amlogic.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_restore_amlogic.add_argument("--artifact-dir", required=True, help="Artifact directory containing backup.uimage")
    p_restore_amlogic.add_argument("--lab-only", action="store_true", help="Required acknowledgement flag")
    p_restore_amlogic.add_argument("--i-have-recovery", action="store_true", help="Required acknowledgement flag")
    p_restore_amlogic.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")

    # backup amlogic-write
    p_write_amlogic = sub.add_parser("amlogic-write", help="Guarded persistent lab NAND write of an Amlogic candidate; requires restore_verified state and mandatory readback")
    p_write_amlogic.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_write_amlogic.add_argument("--image", "-f", required=True, help="Candidate image to flash into the rootfs window")
    p_write_amlogic.add_argument("--artifact-dir", required=True, help="Artifact directory containing backup.uimage and manifest.json")
    p_write_amlogic.add_argument("--lab-only", action="store_true", help="Required acknowledgement flag")
    p_write_amlogic.add_argument("--i-have-recovery", action="store_true", help="Required acknowledgement flag")
    p_write_amlogic.add_argument("--persistent-lab", action="store_true", help="Required acknowledgement flag for guarded persistent-lab writes")

    # backup baseline / rollback
    p_baseline = sub.add_parser("baseline", help="Capture AM2 lab baseline evidence")
    p_baseline.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_baseline.add_argument("--artifact-dir", help="Artifact directory")

    p_rollback = sub.add_parser("rollback", help="Capture AM2 lab rollback evidence")
    p_rollback.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_rollback.add_argument("--artifact-dir", help="Artifact directory")
    # AM2 restore snapshot capture is read-only. Persistent lab install also
    # requires a verified restore-action proof before restore_verified unlocks.

    # Legacy context: this used to be treated as the restore_verified producer,
    # but it is now only snapshot evidence.
    # Run AFTER the reversible DCENT_OS round-trip + restore-to-stock, into
    # the SAME --artifact-dir as baseline (+rollback). Writes
    # restore_manifest.json with `match:true` iff the unit is verifiably
    # back to its known-good baseline. Read-only snapshot; no flash.
    p_restore_verify = sub.add_parser(
        "restore-verify",
        help="Capture AM2 restore snapshot evidence (post round-trip "
        "restore-to-stock; snapshot evidence only)",
    )
    p_restore_verify.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_restore_verify.add_argument("--artifact-dir", help="Artifact directory (SAME dir as baseline/rollback)")
    for action in getattr(sub, "_choices_actions", []):
        if getattr(action, "dest", "") == "restore-verify":
            action.help = (
                "Capture AM2 restore snapshot evidence (read-only; not a "
                "persistent-install unlock by itself)"
            )
            break

    p_prepare = sub.add_parser("prepare-lab", help="Capture the minimum lab artifacts required before AM2/Amlogic runtime validation and print the next non-destructive command. Does not authorize persistent NAND writes.")
    p_prepare.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_prepare.add_argument("--artifact-dir", help="Artifact directory")

    p_am2_full_nand = sub.add_parser(
        "am2-full-nand",
        help="Read-only AM2 full-NAND backup/readback evidence producer "
        "(mtd4 + both firmware slots required for persistent lab gate)",
    )
    p_am2_full_nand.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_am2_full_nand.add_argument("--artifact-dir", help="Artifact directory")

    p_am2_restore_action = sub.add_parser(
        "am2-restore-action",
        help="Guarded AM2 restore-action proof producer: writes signed "
        "sysupgrade to inactive slot, verifies the writer, restores the "
        "boot selector, and records restore_action_proof.",
    )
    p_am2_restore_action.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_am2_restore_action.add_argument("--artifact-dir", required=True, help="Artifact directory containing baseline/rollback/restore evidence")
    p_am2_restore_action.add_argument("--image", "-f", required=True, help="Signed target sysupgrade tar to prove")
    p_am2_restore_action.add_argument(
        "--accept-am2-persistent-lab",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help="Required acknowledgement flag for guarded AM2 persistent lab proof",
    )
    p_am2_restore_action.add_argument(
        "--accept-am2-persistent-beta",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help=argparse.SUPPRESS,
    )
    p_am2_restore_action.add_argument("--i-have-recovery", action="store_true", help="Required acknowledgement flag")
    p_am2_restore_action.add_argument("--accept-unsigned-package-lab-only", action="store_true", help="Explicit lab-only override for unsigned package proof drills")
    p_am2_restore_action.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")

    p_am2_lab = sub.add_parser(
        "prepare-am2-persistent-lab",
        help="Guided read-only AM2 persistent-lab preparation: baseline "
        "evidence plus full-NAND backup/readback manifest. Does not flash.",
    )
    p_am2_lab.add_argument("targets", nargs="+", help="Target IPs (single target only)")
    p_am2_lab.add_argument("--artifact-dir", help="Artifact directory")

    # argparse has no public way to hide a subparser alias: aliases= would
    # advertise the deprecated beta spelling in `backup --help`. Map the
    # compatibility token to the canonical parser, then render only canonical
    # choices in the help metavar.
    compatibility_alias = "prepare-am2-persistent-beta"
    sub.choices[compatibility_alias] = p_am2_lab
    sub.metavar = "{" + ",".join(
        name for name in sub.choices if name != compatibility_alias
    ) + "}"

    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()

    action = getattr(args, "backup_action", None)
    if not action:
        # Standardized group-command contract: no subcommand -> print the
        # group help/usage and exit 2 (usage error), matching `dcent asic`.
        console.print("[yellow]Usage: dcent backup save|restore|nand <targets>[/yellow]")
        sys.exit(2)

    if action == "save":
        _run_save(args, console)
    elif action == "restore":
        _run_restore(args, console)
    elif action == "nand":
        _run_nand(args, console)
    elif action == "amlogic-backup":
        _run_amlogic_backup(args, console)
    elif action == "amlogic-readback":
        _run_amlogic_readback(args, console)
    elif action == "amlogic-restore":
        _run_amlogic_restore(args, console)
    elif action == "amlogic-write":
        _run_amlogic_write(args, console)
    elif action == "baseline":
        _run_am2_capture(args, console, "baseline")
    elif action == "rollback":
        _run_am2_capture(args, console, "rollback")
    elif action == "restore-verify":
        _run_am2_capture(args, console, "restore")
    elif action == "prepare-lab":
        _run_prepare_lab(args, console)
    elif action == "am2-full-nand":
        _run_am2_full_nand(args, console)
    elif action == "am2-restore-action":
        _run_am2_restore_action(args, console)
    elif action in {"prepare-am2-persistent-lab", "prepare-am2-persistent-beta"}:
        _run_prepare_am2_persistent_beta(args, console)


# ---------------------------------------------------------------------------
# BitAxe detection helper
# ---------------------------------------------------------------------------

async def _is_bitaxe(ip: str) -> bool:
    """Quick probe: try /api/system/info — responds AND contains ASICModel key → treat as BitAxe (AxeOS device)."""
    data = await http_get_json(f"http://{ip}/api/system/info", timeout=3.0)
    return data is not None and "ASICModel" in data


# ---------------------------------------------------------------------------
# SAVE
# ---------------------------------------------------------------------------

def _run_save(args: argparse.Namespace, console: Console) -> None:
    miners = get_targets(args)
    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    if getattr(args, "dry_run", False):
        rows = [
            {
                "ip": miner.ip,
                "success": True,
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
                "detail": (
                    "backup save --plan: would snapshot miner config "
                    "(no SSH/HTTP, no files written)"
                ),
            }
            for miner in miners
        ]
        fmt = getattr(args, "output_format", "table")
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
        else:
            console.print(
                "[yellow]backup save --plan: config snapshot only. "
                "No SSH, no HTTP, no files written.[/yellow]"
            )
            for miner in miners:
                console.print(
                    f"  {miner.ip}: would save config snapshot. "
                    "Re-run without --plan to execute."
                )
        return

    password = getattr(args, "password", None)
    output_file = getattr(args, "output_file", None)
    output_dir = Path(getattr(args, "output_dir", "backups"))
    output_dir.mkdir(parents=True, exist_ok=True)

    async def save_op(miner: Miner) -> BatchResult:
        # Auto-detect BitAxe
        if await _is_bitaxe(miner.ip):
            return await _save_bitaxe(miner, output_dir, output_file)
        else:
            return await _save_ssh(miner, password, output_dir)

    results = asyncio.run(run_batch(miners, save_op, label="Backing up"))

    console.print()
    for r in results:
        if r.success:
            console.print(f"  [green]{r.miner.ip}: {r.message}[/green]")
        else:
            console.print(f"  [red]{r.miner.ip}: {r.error}[/red]")
    if results and all(not r.success for r in results):
        hint = next_step_hint("backup", error_kind="auth_failed")
        if hint:
            console.print(f"[dim]hint:[/dim] {hint}")


async def _save_bitaxe(
    miner: Miner, output_dir: Path, output_file: str | None,
) -> BatchResult:
    """Save BitAxe config via HTTP API."""
    from dcent_toolbox.backends.bitaxe import BitAxeBackend

    backend = BitAxeBackend()
    config = await backend.get_full_config(miner)
    if not config or len(config) <= 1:  # only _backup_meta
        return BatchResult(miner=miner, success=False, error="No config retrieved from BitAxe")

    # Determine output path
    hostname = config.get("hostname", miner.ip.replace(".", "_"))
    datestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if output_file:
        out_path = Path(output_file)
    else:
        out_path = output_dir / f"backup_{hostname}_{datestamp}.json"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(config, indent=2, default=str), encoding="utf-8",
    )

    # Count meaningful fields (exclude meta)
    field_count = sum(1 for k in config if k != "_backup_meta")

    return BatchResult(
        miner=miner,
        success=True,
        message=f"BitAxe config saved to {out_path} ({field_count} fields)",
        data=config,
    )


async def _save_ssh(
    miner: Miner, password: str | None, output_dir: Path,
) -> BatchResult:
    """Save Antminer config via SSH (original behavior)."""
    await detect_firmware(miner, password=password)
    backup = await backup_config(miner, password=password)
    if backup:
        out_file = output_dir / f"backup_{miner.ip.replace('.', '_')}.json"
        out_file.write_text(backup.to_json(), encoding="utf-8")
        return BatchResult(
            miner=miner, success=True,
            message=f"Saved to {out_file} ({len(backup.files)} files)",
        )
    return BatchResult(miner=miner, success=False, error="Backup failed (no SSH?)")


# ---------------------------------------------------------------------------
# RESTORE
# ---------------------------------------------------------------------------

def _run_restore(args: argparse.Namespace, console: Console) -> None:
    miners = get_targets(args)
    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    backup_file = Path(args.file)
    if not backup_file.exists():
        console.print(f"[red]Backup file not found: {args.file}[/red]")
        return

    raw_text = backup_file.read_text(encoding="utf-8")
    dry_run = getattr(args, "dry_run", False)
    yes = getattr(args, "yes", False)
    password = getattr(args, "password", None)

    # Detect backup type: BitAxe JSON has _backup_meta.type == "bitaxe"
    try:
        raw_data = json.loads(raw_text)
    except json.JSONDecodeError:
        raw_data = None

    is_bitaxe_backup = (
        isinstance(raw_data, dict)
        and raw_data.get("_backup_meta", {}).get("type") == "bitaxe"
    )

    if is_bitaxe_backup:
        _run_restore_bitaxe(miners, raw_data, dry_run, yes, console)
    else:
        _run_restore_ssh(miners, raw_text, password, yes, console)


def _run_restore_bitaxe(
    miners: list[Miner],
    config: dict,
    dry_run: bool,
    yes: bool,
    console: Console,
) -> None:
    """Restore BitAxe config via HTTP API."""
    from dcent_toolbox.backends.bitaxe import BitAxeBackend, BITAXE_READONLY_FIELDS

    # Show what will be restored
    writable = {k: v for k, v in config.items() if k not in BITAXE_READONLY_FIELDS}
    readonly = {k: v for k, v in config.items() if k in BITAXE_READONLY_FIELDS and k != "_backup_meta"}
    meta = config.get("_backup_meta", {})

    console.print("\n[bold]BitAxe Config Restore[/bold]")
    if meta:
        console.print(
            f"  Backup from: [cyan]{meta.get('ip', '?')}[/cyan] "
            f"at [dim]{meta.get('timestamp', '?')}[/dim]"
        )

    # Summary table of what will be applied
    table = Table(title="Settings to Apply")
    table.add_column("Setting", style="cyan")
    table.add_column("Value")
    table.add_column("Status", style="green")
    for key, value in writable.items():
        table.add_row(key, str(value), "APPLY")
    for key, value in readonly.items():
        table.add_row(key, str(value), "[dim]SKIP (read-only)[/dim]")
    console.print(table)

    if dry_run:
        console.print("\n[yellow]Dry run — no changes applied[/yellow]")
        return

    target_ips = ", ".join(m.ip for m in miners)
    console.print(f"\n  Targets: [cyan]{target_ips}[/cyan]")
    console.print(f"  Fields to write: [bold]{len(writable)}[/bold]")

    if not yes:
        confirm = input("\nApply these settings? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def restore_op(miner: Miner) -> BatchResult:
        backend = BitAxeBackend()

        # Get current config for before/after comparison
        current = await backend.get_full_config(miner)

        success, applied_keys = await backend.restore_config(miner, config)

        if success and current:
            # Show before/after for changed values
            changes = []
            for key in applied_keys:
                old_val = current.get(key, "<not set>")
                new_val = config.get(key, "<not set>")
                if str(old_val) != str(new_val):
                    changes.append(f"{key}: {old_val} -> {new_val}")
            change_summary = f"{len(applied_keys)} applied, {len(changes)} changed"
            return BatchResult(
                miner=miner, success=True,
                message=change_summary,
                data={"applied": applied_keys, "changes": changes},
            )
        elif success:
            return BatchResult(
                miner=miner, success=True,
                message=f"{len(applied_keys)} settings applied",
            )
        else:
            return BatchResult(
                miner=miner, success=False,
                error="POST /api/system failed",
            )

    results = asyncio.run(run_batch(miners, restore_op, label="Restoring"))

    console.print()
    for r in results:
        if r.success:
            console.print(f"  [green]{r.miner.ip}: {r.message}[/green]")
            if r.data and r.data.get("changes"):
                for change in r.data["changes"]:
                    console.print(f"    [dim]{change}[/dim]")
        else:
            console.print(f"  [red]{r.miner.ip}: {r.error}[/red]")


def _run_restore_ssh(
    miners: list[Miner],
    raw_text: str,
    password: str | None,
    yes: bool,
    console: Console,
) -> None:
    """Restore Antminer config via SSH (original behavior)."""
    backup = ConfigBackup.from_json(raw_text)

    console.print(f"\n[bold]Restoring {len(backup.files)} files from {backup.timestamp}[/bold]")
    for path in backup.files:
        console.print(f"  {path}")

    if not yes:
        confirm = input("\nContinue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def restore_op(miner: Miner) -> BatchResult:
        await detect_firmware(miner, password=password)
        success = await restore_config(miner, backup, password=password)
        return BatchResult(
            miner=miner, success=success,
            message="Config restored" if success else "Restore failed",
        )

    results = asyncio.run(run_batch(miners, restore_op, label="Restoring"))

    for r in results:
        status = "[green]OK[/green]" if r.success else "[red]FAIL[/red]"
        console.print(f"  {r.miner.ip}: {status}")


# ---------------------------------------------------------------------------
# NAND (/proc/mtd listing; --plan does not SSH)
# ---------------------------------------------------------------------------

def _run_nand(args: argparse.Namespace, console: Console) -> None:
    miners = get_targets(args)
    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    if getattr(args, "dry_run", False):
        rows = [
            {
                "ip": miner.ip,
                "success": True,
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
                "detail": (
                    "backup nand --plan: would SSH-read /proc/mtd "
                    "(no NAND write)"
                ),
            }
            for miner in miners
        ]
        fmt = getattr(args, "output_format", "table")
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
        else:
            console.print(
                "[yellow]backup nand --plan: partition-map inventory only. "
                "No SSH, no NAND write.[/yellow]"
            )
            for miner in miners:
                console.print(
                    f"  {miner.ip}: would SSH-read /proc/mtd (no NAND write). "
                    "Re-run without --plan to execute the listing."
                )
        return

    password = getattr(args, "password", None)

    async def nand_op(miner: Miner) -> BatchResult:
        await detect_firmware(miner, password=password)
        partitions = await list_mtd_partitions(miner, password=password)
        return BatchResult(miner=miner, success=bool(partitions), data=partitions)

    results = asyncio.run(run_batch(miners, nand_op, label="Reading NAND"))

    for r in results:
        if r.success and r.data:
            table = Table(title=f"NAND Partitions - {r.miner.ip}")
            table.add_column("Device", style="cyan")
            table.add_column("Name")
            table.add_column("Size", justify="right")
            for p in r.data:
                size_mb = p["size"] / (1024 * 1024)
                table.add_row(p["dev"], p["name"], f"{size_mb:.1f} MB")
            console.print(table)
        else:
            console.print(f"  [red]{r.miner.ip}: No MTD partitions found[/red]")


def _single_target(args: argparse.Namespace, console: Console) -> Miner | None:
    miners = get_targets(args)
    if not miners:
        console.print("[red]No targets specified[/red]")
        _print_recovery_first_steps(console)
        return None
    if len(miners) != 1:
        console.print("[red]This command requires exactly one target[/red]")
        console.print("  Use one exact miner so artifact identity, MAC, and restore proof stay unambiguous.")
        return None
    return miners[0]


def _run_amlogic_backup(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return
    password = getattr(args, "password", None)
    output_dir = Path(args.output_dir)

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await backup_amlogic_rootfs_window(miner, output_dir, password=password)

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: Amlogic backup failed[/red]")
        return
    console.print(f"[green]{miner.ip}: backup saved to {result['backup_path']}[/green]")
    console.print(f"  SHA256: {result['sha256']}")
    console.print(f"  Manifest: {result['manifest_path']}")
    console.print("  Level: Persistent-lab-candidate")
    console.print("  Meaning: Matching backup captured for this exact miner. Restore is not yet proven.")


def _run_amlogic_readback(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return
    password = getattr(args, "password", None)
    output_dir = Path(args.output_dir)
    image_path = Path(args.image)

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await readback_amlogic_rootfs_window(miner, image_path, output_dir, password=password)

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: Amlogic readback failed[/red]")
        return
    if not result["match"]:
        console.print(f"[red]{miner.ip}: readback SHA mismatch[/red]")
        console.print(f"  expected: {result['expected_sha256']}")
        console.print(f"  actual:   {result['actual_sha256']}")
        return
    console.print(f"[green]{miner.ip}: readback verified[/green]")
    console.print(f"  SHA256: {result['actual_sha256']}")
    console.print(f"  Image:  {result['readback_path']}")
    console.print("  Level: Persistent-lab-candidate")
    console.print("  Meaning: Candidate write matched NAND readback. Restore is still not proven.")


def _run_amlogic_restore(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return
    if not args.lab_only or not args.i_have_recovery:
        console.print("[red]amlogic-restore requires --lab-only and --i-have-recovery[/red]")
        _print_recovery_first_steps(console, "amlogic")
        return
    if not args.yes:
        confirm = input("This will write the saved Amlogic backup back to NAND. Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    password = getattr(args, "password", None)
    artifact_dir = Path(args.artifact_dir)

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await restore_amlogic_rootfs_window(miner, artifact_dir, password=password)

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: Amlogic restore failed[/red]")
        return
    if not result["match"]:
        console.print(f"[red]{miner.ip}: restore readback SHA mismatch[/red]")
        console.print(f"  expected: {result['expected_sha256']}")
        console.print(f"  actual:   {result['actual_sha256']}")
        return
    console.print(f"[green]{miner.ip}: restore verified[/green]")
    console.print(f"  SHA256: {result['actual_sha256']}")
    console.print(f"  Readback: {result['readback_path']}")
    console.print(f"  Manifest: {result['manifest_path']}")
    console.print("  Level: Persistent-lab-candidate")
    console.print("  Meaning: Restore has been verified for this exact miner. This is the strongest lab evidence level, but persistent install is still not generally supported.")
    console.print("  Next: rerun install --dry-run with this same --artifact-dir; execute only after recovery media is ready.")


def _run_amlogic_write(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return
    if not args.lab_only or not args.i_have_recovery or not args.persistent_lab:
        console.print("[red]amlogic-write requires --lab-only, --i-have-recovery, and --persistent-lab[/red]")
        _print_recovery_first_steps(console, "amlogic")
        return

    image_path = Path(args.image)
    artifact_dir = Path(args.artifact_dir)
    password = getattr(args, "password", None)

    async def inspect() -> tuple[str, str]:
        await detect_firmware(miner, password=password)
        return inspect_amlogic_artifact_state(miner, artifact_dir)

    try:
        artifact_state, artifact_guidance = asyncio.run(inspect())
    except Exception as e:
        console.print(f"[red]{miner.ip}: failed to inspect Amlogic artifact state: {e}[/red]")
        return

    if artifact_state != "restore_verified":
        console.print(f"[red]{miner.ip}: {artifact_guidance}[/red]")
        console.print(
            f"[yellow]Guarded persistent lab write stays locked until restore is verified. Run: dcent backup amlogic-restore {miner.ip} --artifact-dir {artifact_dir} --lab-only --i-have-recovery -y[/yellow]"
        )
        _print_recovery_first_steps(console, "amlogic")
        return

    try:
        import hashlib
        import json

        image_sha = hashlib.sha256(image_path.read_bytes()).hexdigest()
        backup_manifest = json.loads((artifact_dir / "manifest.json").read_text(encoding="utf-8"))
        restore_manifest = json.loads((artifact_dir / "restore_manifest.json").read_text(encoding="utf-8"))
    except Exception as e:
        console.print(f"[red]{miner.ip}: failed to read artifact metadata: {e}[/red]")
        return

    console.print(f"[yellow]{miner.ip}: guarded persistent lab action[/yellow]")
    console.print(f"  Board target: {backup_manifest.get('board_target', 'amlogic')}")
    console.print(f"  MAC:         {backup_manifest.get('mac') or miner.mac or 'unknown'}")
    console.print(f"  State:       {artifact_state}")
    console.print(f"  Backup SHA:  {backup_manifest.get('backup_sha256', 'unknown')}")
    console.print(f"  Restore SHA: {restore_manifest.get('actual_sha256', 'unknown')}")
    console.print(f"  Image SHA:   {image_sha}")
    console.print("  NAND target: /dev/mtd5 @ 0x05100000 window 0x2800000")
    console.print("  No reboot will be sent by this command.")
    console.print("  Artifact guidance: backup.uimage, manifest.json, and restore_manifest.json must stay together for this exact miner.")

    typed = input(f"Type FLASH-AMLOGIC-LAB {miner.ip} to continue: ")
    if typed.strip() != f"FLASH-AMLOGIC-LAB {miner.ip}":
        console.print("[yellow]Cancelled[/yellow]")
        return

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await write_amlogic_rootfs_window(miner, image_path, artifact_dir, password=password)

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: Amlogic write failed[/red]")
        console.print("[yellow]Do not reboot. Consider restoring the saved backup.[/yellow]")
        console.print(f"[yellow]Restore command: dcent backup amlogic-restore {miner.ip} --artifact-dir {artifact_dir} --lab-only --i-have-recovery[/yellow]")
        return
    if not result["match"]:
        console.print(f"[red]{miner.ip}: write completed but readback mismatched[/red]")
        console.print(f"  expected: {result['expected_sha256']}")
        console.print(f"  actual:   {result['actual_sha256']}")
        console.print("[red]DO NOT REBOOT THIS UNIT.[/red]")
        console.print(
            f"[yellow]Restore with: dcent backup amlogic-restore {miner.ip} --artifact-dir {artifact_dir} --lab-only --i-have-recovery[/yellow]"
        )
        return
    console.print(f"[green]{miner.ip}: Amlogic write complete and readback verified[/green]")
    console.print("  Action class: Guarded persistent lab action")
    console.print(f"  SHA256:   {result['actual_sha256']}")
    console.print(f"  Readback: {result['readback_path']}")
    console.print(f"  Manifest: {result['manifest_path']}")
    console.print("[yellow]No reboot was sent. Reboot only after reviewing the verified readback artifact.[/yellow]")


def _run_am2_capture(args: argparse.Namespace, console: Console, phase: str) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return

    artifact_dir_arg = getattr(args, "artifact_dir", None)
    if artifact_dir_arg:
        artifact_dir = Path(artifact_dir_arg)
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        artifact_dir = Path("artifacts") / f"am2-{phase}-{miner.ip.replace('.', '_')}-{ts}"

    password = getattr(args, "password", None)

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await capture_am2_lab_evidence(miner, artifact_dir, password=password, phase=phase)

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: AM2 {phase} evidence capture failed[/red]")
        return

    status = "[green]ok[/green]" if result["api_status_ok"] else "[yellow]missing[/yellow]"
    system = "[green]ok[/green]" if result["api_system_info_ok"] else "[yellow]missing[/yellow]"
    console.print(f"[green]{miner.ip}: {phase} evidence captured[/green]")
    console.print(f"  Artifacts: {result['artifact_dir']}")
    console.print(f"  Manifest:  {result['manifest_path']}")
    console.print(f"  API status: {status}")
    console.print(f"  API system info: {system}")
    artifact_state, artifact_guidance = inspect_am2_artifact_state(miner, artifact_dir)
    console.print(f"  State: {artifact_state}")
    console.print(f"  Guidance: {artifact_guidance}")


def _am2_artifact_dir(args: argparse.Namespace, miner: Miner, prefix: str) -> Path:
    artifact_dir_arg = getattr(args, "artifact_dir", None)
    if artifact_dir_arg:
        return Path(artifact_dir_arg)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path("artifacts") / f"{prefix}-{miner.ip.replace('.', '_')}-{ts}"


def _run_am2_full_nand(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return

    artifact_dir = _am2_artifact_dir(args, miner, "am2-full-nand")
    password = getattr(args, "password", None)

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await capture_am2_full_nand_backup(
            miner, artifact_dir, password=password
        )

    result = asyncio.run(op())
    if not result:
        console.print(f"[red]{miner.ip}: AM2 full-NAND backup failed[/red]")
        return

    ok = bool(result.get("readback_verified"))
    style = "green" if ok else "red"
    console.print(f"[{style}]{miner.ip}: AM2 full-NAND backup {'verified' if ok else 'proof pending'}[/{style}]")
    console.print(f"  Artifacts: {result['artifact_dir']}")
    console.print(f"  Manifest:  {result['manifest_path']}")
    console.print(f"  Required mtd4/mtd7/mtd8 present: {result.get('required_partitions_present')}")
    console.print(f"  Partitions captured: {len(result.get('partitions') or [])}")
    if not ok:
        console.print("[red]Persistent lab install remains locked until the full-NAND manifest is verified.[/red]")


def _run_am2_restore_action(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return
    if not args.accept_am2_persistent_beta or not args.i_have_recovery:
        console.print(
            "[red]am2-restore-action requires --accept-am2-persistent-lab "
            "and --i-have-recovery[/red]"
        )
        _print_recovery_first_steps(console, "am2")
        return

    image_path = Path(args.image)
    artifact_dir = Path(args.artifact_dir)
    password = getattr(args, "password", None)

    console.print(f"[yellow]{miner.ip}: guarded AM2 restore-action proof[/yellow]")
    console.print("  This writes the selected sysupgrade tar to the inactive slot using the proven writer.")
    console.print("  The command restores firmware/upgrade_stage to the pre-action values after the writer proof.")
    console.print("  No reboot is sent and no auto-revert is promised; serial/SD recovery must be staged.")
    console.print(f"  Image:     {image_path}")
    console.print(f"  Artifacts: {artifact_dir}")
    if not args.yes:
        typed = input(f"Type PROVE-AM2-RESTORE-ACTION {miner.ip} to continue: ")
        if typed.strip() != f"PROVE-AM2-RESTORE-ACTION {miner.ip}":
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def op() -> dict | None:
        await detect_firmware(miner, password=password)
        return await capture_am2_restore_action_proof(
            miner,
            artifact_dir,
            image_path,
            password=password,
            allow_unsigned_lab=bool(args.accept_unsigned_package_lab_only),
        )

    try:
        result = asyncio.run(op())
    except FileNotFoundError as exc:
        console.print(f"[red]{miner.ip}: image not found: {exc}[/red]")
        return
    if not result:
        console.print(f"[red]{miner.ip}: AM2 restore-action proof failed[/red]")
        return

    proof = result.get("restore_action_proof") or {}
    if proof.get("verified") is True:
        console.print(f"[green]{miner.ip}: AM2 restore-action proof verified[/green]")
        console.print(f"  Manifest: {result['manifest_path']}")
        console.print(f"  Package SHA256: {proof.get('package_sha256')}")
        console.print(
            "  Slot transition: "
            f"{proof.get('slot_transition', {}).get('from_firmware')} -> "
            f"{proof.get('slot_transition', {}).get('to_firmware')}"
        )
        console.print("  Boot selector restored to the pre-action values.")
    else:
        console.print(f"[red]{miner.ip}: AM2 restore-action proof did not verify[/red]")
        console.print(f"  Reason: {proof.get('reason') or 'unknown'}")
        console.print(f"  Manifest: {result['manifest_path']}")
        console.print("[red]Persistent lab install remains locked.[/red]")


def _run_prepare_am2_persistent_beta(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return

    artifact_dir = _am2_artifact_dir(args, miner, "am2-persistent-lab")
    password = getattr(args, "password", None)

    async def op() -> tuple[dict | None, dict | None]:
        await detect_firmware(miner, password=password)
        baseline = await capture_am2_lab_evidence(
            miner, artifact_dir, password=password, phase="baseline"
        )
        if not baseline:
            return None, None
        full_nand = await capture_am2_full_nand_backup(
            miner, artifact_dir, password=password
        )
        return baseline, full_nand

    baseline, full_nand = asyncio.run(op())
    if not baseline:
        console.print(f"[red]{miner.ip}: AM2 baseline evidence capture failed[/red]")
        return
    if not full_nand:
        console.print(f"[red]{miner.ip}: AM2 full-NAND backup failed[/red]")
        return

    ok = bool(full_nand.get("readback_verified"))
    console.print(f"[green]{miner.ip}: AM2 persistent-lab preparation captured[/green]")
    console.print("  This command did not flash NAND.")
    console.print(f"  Artifacts: {baseline['artifact_dir']}")
    console.print(f"  Baseline:  {baseline['manifest_path']}")
    console.print(f"  Full NAND: {full_nand['manifest_path']}")
    console.print(f"  Full-NAND verified: {ok}")
    if not ok:
        console.print("[red]Persistent lab install remains locked: full-NAND backup/readback proof is pending.[/red]")
        return
    console.print("  Next evidence steps:")
    console.print(f"    1. dcent backup rollback {miner.ip} --artifact-dir {baseline['artifact_dir']}")
    console.print(f"    2. dcent backup restore-verify {miner.ip} --artifact-dir {baseline['artifact_dir']}")
    console.print(f"    3. dcent backup am2-restore-action {miner.ip} --artifact-dir {baseline['artifact_dir']} --image <signed-sysupgrade.tar> --accept-am2-persistent-lab --i-have-recovery")
    console.print("    4. Only then plan dcent install with --accept-am2-persistent-lab and --i-have-recovery.")
    console.print("  Recovery requirement: serial/SD recovery must be staged before power-cycle; no auto-revert is promised.")


def _run_prepare_lab(args: argparse.Namespace, console: Console) -> None:
    miner = _single_target(args, console)
    if miner is None:
        return

    password = getattr(args, "password", None)
    artifact_dir_arg = getattr(args, "artifact_dir", None)

    async def op() -> tuple[str, dict | None]:
        await detect_firmware(miner, password=password)
        state = await gather_miner_state(miner, password=password)
        if state is None:
            return "unknown", None
        board_family = detect_board_family(state)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        if artifact_dir_arg:
            artifact_dir = Path(artifact_dir_arg)
        else:
            artifact_dir = Path("artifacts") / f"lab-{board_family}-{miner.ip.replace('.', '_')}-{ts}"

        if board_family == "amlogic":
            result = await backup_amlogic_rootfs_window(miner, artifact_dir, password=password)
        else:
            result = await capture_am2_lab_evidence(miner, artifact_dir, password=password, phase="baseline")
        return board_family, result

    board_family, result = asyncio.run(op())
    if not result:
        fmt = getattr(args, "output_format", "table")
        if fmt == "json":
            console.print(json.dumps({"success": False, "ip": miner.ip, "error": "lab preparation failed"}, indent=2))
        else:
            console.print(f"[red]{miner.ip}: lab preparation failed[/red]")
        return

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        payload = {
            "success": True,
            "ip": miner.ip,
            "board_family": board_family,
            "artifact_dir": result["artifact_dir"],
            "manifest_path": result["manifest_path"],
            "recovery_first_steps": _recovery_first_steps(board_family),
            "actions": {
                "runtime": {
                    "kind": "runtime",
                    "state": "available",
                    "guidance": "Runtime validation can be run now.",
                    "command_display": f"dcent install {miner.ip} --runtime-only --runtime-binary <path/to/dcentrald> [--runtime-config <config.toml>] --artifact-dir {result['artifact_dir']}",
                    "argv": ["dcent", "install", miner.ip, "--runtime-only", "--runtime-binary", "<path/to/dcentrald>", "--artifact-dir", result["artifact_dir"]],
                    "guarded": False,
                    "destructive": False,
                    "automation_ready": True,
                },
                "lab": {
                    "kind": "lab",
                    "state": "available",
                    "guidance": "AM2 SD/recovery drill is available." if board_family == "am2" else "Amlogic restore drill must be completed before the guarded persistent write unlocks.",
                    "command_display": f"dcent sdcard am2-drill {miner.ip} --artifact-dir {result['artifact_dir']} [--runtime-config <config.toml>]" if board_family == "am2" else f"dcent backup amlogic-restore {miner.ip} --artifact-dir {result['artifact_dir']} --lab-only --i-have-recovery -y",
                    "argv": ["dcent", "sdcard", "am2-drill", miner.ip, "--artifact-dir", result["artifact_dir"]] if board_family == "am2" else ["dcent", "backup", "amlogic-restore", miner.ip, "--artifact-dir", result["artifact_dir"], "--lab-only", "--i-have-recovery", "-y"],
                    "guarded": True,
                    "destructive": False,
                    "automation_ready": True,
                },
                "persistent": {
                    "kind": "persistent",
                    "state": "locked",
                    "guidance": (
                        "Guarded persistent lab action unlocks only after restore is verified."
                        if board_family == "amlogic"
                        else "AM2 persistent lab install unlocks only after baseline, full-NAND backup/readback, rollback, restore snapshot evidence, and a verified restore-action proof are present."
                    ),
                    "command_display": (
                        ""
                        if board_family == "amlogic"
                        else f"dcent backup prepare-am2-persistent-lab {miner.ip} --artifact-dir {result['artifact_dir']}"
                    ),
                    "argv": (
                        []
                        if board_family == "amlogic"
                        else ["dcent", "backup", "prepare-am2-persistent-lab", miner.ip, "--artifact-dir", result["artifact_dir"]]
                    ),
                    "guarded": True,
                    "destructive": True,
                    "automation_ready": False,
                },
            },
        }
        console.print(json.dumps(payload, indent=2))
        return

    if board_family == "amlogic":
        console.print(f"[green]{miner.ip}: lab prep complete for Amlogic[/green]")
        console.print("  Milestone: Backup captured for this exact miner")
        console.print("  Level:     Persistent-lab-candidate")
        console.print("  Status:    Matching backup captured; runtime validation can start now")
    else:
        console.print(f"[green]{miner.ip}: lab prep complete for AM2[/green]")
        console.print("  Milestone: Baseline recovery evidence captured for this exact miner")
        console.print("  Level:     Runtime-ready")
        console.print("  Status:    Runtime/SD validation can start now; rollback evidence still needs to be captured")
    console.print(f"  Artifacts: {result['artifact_dir']}")
    console.print(f"  Manifest:  {result['manifest_path']}")
    _print_recovery_first_steps(console, board_family)
    if board_family == "amlogic":
        console.print(
            f"  Next runtime action: dcent install {miner.ip} --runtime-only --runtime-binary <path/to/dcentrald> [--runtime-config <config.toml>] --artifact-dir {result['artifact_dir']}"
        )
        console.print(
            f"  Rollback:  dcent backup amlogic-restore {miner.ip} --artifact-dir {result['artifact_dir']} --lab-only --i-have-recovery -y"
        )
        console.print("  Guarded lab action: available via rollback/restore drill")
        console.print("  Guarded persistent action: not available until restore is verified")
    else:
        console.print(
            f"  Next runtime action: dcent install {miner.ip} --runtime-only --runtime-binary <path/to/dcentrald> [--runtime-config <config.toml>] --artifact-dir {result['artifact_dir']}"
        )
        console.print(
            f"  Rollback:  dcent backup rollback {miner.ip} --artifact-dir {result['artifact_dir']}"
        )
        console.print(
            f"  Guarded lab action: dcent sdcard am2-drill {miner.ip} --artifact-dir {result['artifact_dir']} [--runtime-config <config.toml>]"
        )
        console.print(
            f"  Guarded persistent lab prep: dcent backup prepare-am2-persistent-lab {miner.ip} --artifact-dir {result['artifact_dir']}"
        )
