# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""eeprom command - read and decrypt hash board EEPROM data.

Read-only EEPROM probe: scans I2C buses 0-9 (or a specific bus) for
EEPROMs at addresses 0x50/0x51/0x52, dumps 256 bytes via i2cdump, and
attempts XXTEA decryption with known Bitmain keys. Reports a per-target
proof scope distinguishing five observable outcomes:

- target_observed_eeproms_decoded — at least one EEPROM was found on the
  miner AND XXTEA decryption produced a parseable record.
- target_observed_no_eeproms — SSH succeeded but no readable EEPROMs were
  detected on any scanned bus/address.
- target_unreachable_ssh_auth_failed — SSH port reachable but credential
  cycle failed.
- target_unreachable_ssh_unavailable — SSH transport not available on the
  target (e.g., locked stock firmware before unlock).
- target_unreachable — exception during op.
- not_target_contacted — `--dry-run/--plan` only.

Note: decryption uses the documented Bitmain XXTEA key set. A high `score`
indicates the decoded record looks plausible, but does NOT guarantee the
factory data is current — old EEPROMs may decrypt with stale keys to
plausible-but-stale values.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.exploits.eeprom_decrypt import decrypt_eeprom, parse_hex_dump, EEPROMData


EEPROM_STATE_DRY_RUN_READY = "dry_run_ready"
EEPROM_STATE_DECODED = "eeproms_decoded"
EEPROM_STATE_NO_EEPROMS = "no_eeproms_found"
EEPROM_STATE_AUTH_FAILED = "auth_failed"
EEPROM_STATE_SSH_UNAVAILABLE = "ssh_unavailable"
EEPROM_STATE_FAILED = "failed"

EEPROM_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
EEPROM_PROOF_TARGET_OBSERVED_EEPROMS_DECODED = "target_observed_eeproms_decoded"
EEPROM_PROOF_TARGET_OBSERVED_NO_EEPROMS = "target_observed_no_eeproms"
EEPROM_PROOF_TARGET_UNREACHABLE_SSH_AUTH_FAILED = "target_unreachable_ssh_auth_failed"
EEPROM_PROOF_TARGET_UNREACHABLE_SSH_UNAVAILABLE = "target_unreachable_ssh_unavailable"
EEPROM_PROOF_TARGET_UNREACHABLE = "target_unreachable"

EEPROM_OBSERVATION_CAVEAT = (
    "high score indicates the decoded record looks plausible but does not "
    "guarantee the factory data is current"
)

_FIELDNAMES = (
    "ip",
    "success",
    "eeprom_state",
    "proof_ladder_state",
    "proof_scope",
    "eeproms_count",
    "ssh_status",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "eeprom",
        help="Read and decrypt hash board EEPROM",
        description=(
            "Read-only EEPROM probe across I2C buses. Reports a per-target "
            "proof scope: target_observed_eeproms_decoded (at least one EEPROM "
            "decoded), target_observed_no_eeproms (scan completed empty), "
            "target_unreachable_ssh_auth_failed, target_unreachable_ssh_unavailable, "
            "target_unreachable (exception), or not_target_contacted (--dry-run). "
            "A high score does NOT guarantee the factory data is current — old "
            "EEPROMs may decrypt with stale keys to plausible-but-stale values."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs")
    p.add_argument(
        "--all-keys", action="store_true",
        help="Try all 4 decryption keys (slower but more thorough)",
    )
    p.add_argument(
        "--bus", type=int, default=None,
        help="Specific I2C bus number (auto-detect if not specified)",
    )
    p.add_argument(
        "--save", default=None,
        help="Save raw EEPROM dumps to directory",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show eeprom plan only; do not contact miners or read I2C",
    )
    p.set_defaults(func=run)


def _eeprom_row(
    *,
    ip: str,
    success: bool,
    eeprom_state: str,
    proof_scope: str,
    eeproms_count: int,
    ssh_status: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "eeprom_state": eeprom_state,
        "proof_ladder_state": eeprom_state,
        "proof_scope": proof_scope,
        "eeproms_count": eeproms_count,
        "ssh_status": ssh_status,
        "detail": detail,
    }


def _print_eeprom_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if isinstance(result.data, list) and result.data:
                payload["eeproms"] = [
                    {
                        "bus": bus,
                        "addr": f"{addr:#x}",
                        **data.to_dict(),
                    }
                    for bus, addr, data in result.data
                ]
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        if isinstance(r.data, list) and r.data:
            for bus_num, addr, data in r.data:
                _print_eeprom_table(r.miner.ip, bus_num, addr, data, console)
        else:
            console.print(
                f"  [red]{r.miner.ip}: {row.get('detail', 'EEPROM read failed')}[/red]"
            )
    if results and all(not (isinstance(r.data, list) and r.data) for r in results):
        hint = next_step_hint("eeprom", error_kind="decrypt_failed")
        if hint:
            console.print(f"[dim]hint:[/dim] {hint}")


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    password = getattr(args, "password", None)
    all_keys = getattr(args, "all_keys", False)
    bus = getattr(args, "bus", None)
    save_dir = getattr(args, "save", None)

    if dry_run:
        bus_summary = f"bus {bus}" if bus is not None else "buses 0-9"
        rows = [
            _eeprom_row(
                ip=miner.ip,
                success=True,
                eeprom_state=EEPROM_STATE_DRY_RUN_READY,
                proof_scope=EEPROM_PROOF_NOT_TARGET_CONTACTED,
                eeproms_count=0,
                ssh_status="not_attempted",
                detail=(
                    f"Plan only; would scan {bus_summary} for EEPROMs at "
                    "addresses 0x50/0x51/0x52, dump 256 bytes via i2cdump, "
                    f"and try XXTEA decryption ({'all 4 keys' if all_keys else 'fast key set'}). "
                    "No miner contact, no SSH commands. "
                    f"Caveat on execute: {EEPROM_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['eeprom_state']}[/yellow] - {row['detail']}")
        return

    async def eeprom_op(miner):
        try:
            await detect_firmware(miner, password=password)

            if not miner.has_ssh:
                return BatchResult(
                    miner=miner,
                    success=False,
                    error="SSH not available",
                    data={"ssh_status": "unavailable"},
                )

            # Authenticate
            creds = get_credentials(miner.firmware, password=password)
            user, pwd = None, None
            for u, p in creds:
                result = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
                if result and "OK" in result:
                    user, pwd = u, p
                    break
            if not user:
                return BatchResult(
                    miner=miner,
                    success=False,
                    error="SSH auth failed",
                    data={"ssh_status": "auth_failed"},
                )

            # Find I2C buses with EEPROM devices
            eeproms: list[tuple[int, int, EEPROMData]] = []
            buses = [bus] if bus is not None else range(0, 10)

            for b in buses:
                found_on_bus = False
                for addr in [0x50, 0x51, 0x52]:
                    cmd = (
                        f"i2cdump -y -r 0x00-0xFF {b} {addr:#x} b 2>/dev/null | "
                        f"grep -E '^[0-9a-f]' | "
                        f"sed 's/^[0-9a-f]*: //' | sed 's/    .*//' | tr -s ' '"
                    )
                    output = await ssh_command(miner.ip, user, pwd, cmd, timeout=10.0)
                    if not output or len(output.strip()) < 20:
                        continue

                    found_on_bus = True

                    try:
                        raw = parse_hex_dump(output)
                        if len(raw) < 16:
                            continue

                        if save_dir:
                            from pathlib import Path
                            save_path = Path(save_dir)
                            save_path.mkdir(parents=True, exist_ok=True)
                            dump_file = save_path / f"eeprom_{miner.ip}_{b}_{addr:#x}.hex"
                            dump_file.write_text(output)

                        data = decrypt_eeprom(raw, try_all_keys=all_keys)
                        if data:
                            eeproms.append((b, addr, data))
                    except Exception:
                        continue

                # Auto-scan: stop after the first bus that had EEPROMs (the
                # boards live on one bus). Keep scanning past empty buses —
                # EEPROMs commonly sit on bus 1+ (S17/S19), so an empty bus 0
                # must not abort the scan.
                if found_on_bus and bus is None:
                    break

            if eeproms:
                return BatchResult(
                    miner=miner, success=True, data=eeproms,
                )
            return BatchResult(
                miner=miner,
                success=False,
                error="No EEPROM data found",
                data={"ssh_status": "ok"},
            )
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, eeprom_op, concurrency=3, label="Reading EEPROM",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        # The op stores either a list of tuples (success), a dict with
        # ssh_status (auth/SSH issues), or None (exception).
        if isinstance(r.data, list) and r.data:
            rows.append(_eeprom_row(
                ip=r.miner.ip,
                success=True,
                eeprom_state=EEPROM_STATE_DECODED,
                proof_scope=EEPROM_PROOF_TARGET_OBSERVED_EEPROMS_DECODED,
                eeproms_count=len(r.data),
                ssh_status="ok",
                detail=(
                    f"Decoded {len(r.data)} EEPROM(s). "
                    f"Caveat: {EEPROM_OBSERVATION_CAVEAT}."
                ),
            ))
            continue
        ssh_status = ""
        if isinstance(r.data, dict):
            ssh_status = r.data.get("ssh_status", "")
        if ssh_status == "unavailable":
            rows.append(_eeprom_row(
                ip=r.miner.ip,
                success=False,
                eeprom_state=EEPROM_STATE_SSH_UNAVAILABLE,
                proof_scope=EEPROM_PROOF_TARGET_UNREACHABLE_SSH_UNAVAILABLE,
                eeproms_count=0,
                ssh_status="unavailable",
                detail=r.error or "SSH not available",
            ))
            continue
        if ssh_status == "auth_failed":
            rows.append(_eeprom_row(
                ip=r.miner.ip,
                success=False,
                eeprom_state=EEPROM_STATE_AUTH_FAILED,
                proof_scope=EEPROM_PROOF_TARGET_UNREACHABLE_SSH_AUTH_FAILED,
                eeproms_count=0,
                ssh_status="auth_failed",
                detail=r.error or "SSH auth failed",
            ))
            continue
        if ssh_status == "ok":
            rows.append(_eeprom_row(
                ip=r.miner.ip,
                success=False,
                eeprom_state=EEPROM_STATE_NO_EEPROMS,
                proof_scope=EEPROM_PROOF_TARGET_OBSERVED_NO_EEPROMS,
                eeproms_count=0,
                ssh_status="ok",
                detail=r.error or "No EEPROM data found",
            ))
            continue
        # Exception path — no data attached.
        rows.append(_eeprom_row(
            ip=r.miner.ip,
            success=False,
            eeprom_state=EEPROM_STATE_FAILED,
            proof_scope=EEPROM_PROOF_TARGET_UNREACHABLE,
            eeproms_count=0,
            ssh_status="",
            detail=r.error or "EEPROM read failed",
        ))

    _print_eeprom_rows(console, results, rows, fmt=fmt)


def _print_eeprom_table(
    ip: str, bus: int, addr: int, data: EEPROMData, console: Console,
) -> None:
    """Print EEPROM data as a rich table."""
    table = Table(
        title=f"EEPROM - {ip} (i2c-{bus} @ {addr:#x}) [{data.method}, score={data.score}/110]",
    )
    table.add_column("Field", style="bold")
    table.add_column("Value", style="cyan")

    b = data.board
    f = data.factory

    table.add_row("Board Name", b.board_name)
    table.add_row("Board Serial", b.board_serial)
    table.add_row("Chip Die", b.chip_die)
    table.add_row("Chip Marking", b.chip_marking)
    table.add_row("Chip Tech", b.chip_tech)
    table.add_row("PCB Version", str(b.pcb_version))
    table.add_row("BOM Version", str(b.bom_version))
    table.add_row("Factory Job", b.factory_job)
    table.add_row("---", "---")
    table.add_row("Voltage", f"{f.voltage_v:.2f} V ({f.voltage_cv} cV)")
    table.add_row("Frequency", f"{f.frequency_mhz} MHz")
    table.add_row("Nonce Rate", str(f.nonce_rate))
    table.add_row("PCB Temp In", f"{f.pcb_temp_in} C")
    table.add_row("PCB Temp Out", f"{f.pcb_temp_out} C")
    table.add_row("PT1 Result", f"{b.pt1_result} (count: {b.pt1_count})")
    table.add_row("PT2 Result", f"{f.pt2_result} (count: {f.pt2_count})")

    console.print(table)
