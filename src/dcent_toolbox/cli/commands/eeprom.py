# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Observe bounded at24 headers on qualified miners or verify a saved page offline."""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import stat
from pathlib import Path

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.deployed_eeprom_page import (
    PAGE_SIZE,
    DeployedEepromPageError,
    verify_deployed_eeprom_page,
)
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.core.hardware_probe import eeprom_header_command
from dcent_toolbox.core.preflight import observed_eeprom_headers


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
        help="Read hashboard EEPROMs or verify a saved page",
        description=(
            "Verify a saved full page offline or observe up to 32 bytes at each "
            "qualified, driver-bound EEPROM. Live headers do not establish factory settings."
        ),
    )
    inputs = p.add_mutually_exclusive_group(required=True)
    inputs.add_argument("targets", nargs="*", default=[], help="Target IPs")
    inputs.add_argument(
        "--file", type=Path,
        help="Verify one saved raw 256-byte EEPROM page offline",
    )
    p.add_argument(
        "--all-keys", action="store_true",
        help="Legacy decode option. Live reads return headers only.",
    )
    p.add_argument(
        "--bus", type=int, default=None,
        help="Restrict the qualified EEPROM bus",
    )
    p.add_argument(
        "--save", default=None,
        help="Save observed 32-byte headers to directory",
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
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        console.print(f"{row['ip']}: {row['detail']}")
        for item in row.get("eeproms", []):
            console.print(f"  i2c-{item['bus']} {item['addr']}  {item['header']}")


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _verify_saved_page(path: Path, fmt: str) -> None:
    try:
        if not path.is_file():
            raise DeployedEepromPageError("a regular EEPROM dump file is required")
        with open(
            path, "rb",
            opener=lambda name, flags: os.open(name, flags | getattr(os, "O_NONBLOCK", 0)),
        ) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise DeployedEepromPageError("a regular EEPROM dump file is required")
            evidence = verify_deployed_eeprom_page(stream.read(PAGE_SIZE + 1))
    except (OSError, DeployedEepromPageError) as error:
        raise SystemExit(f"EEPROM file verification failed: {error}") from error

    if fmt == "json":
        print(json.dumps(evidence.to_dict(), indent=2))
        return
    summary = {
        "board_name": evidence.board_name,
        "format_version": evidence.format_version,
        "key_index": evidence.key_index,
        "integrity_status": evidence.integrity_status,
        "page_sha256": evidence.page_sha256,
        "authenticated": evidence.authenticated,
    }
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=tuple(summary))
        writer.writeheader()
        writer.writerow(summary)
        print(out.getvalue().rstrip())
        return
    table = Table(title="Saved EEPROM page")
    table.add_column("Field")
    table.add_column("Value")
    for field, value in summary.items():
        table.add_row(field.replace("_", " ").capitalize(), str(value) if value is not None else "—")
    Console().print(table)


def run(args: argparse.Namespace) -> None:
    fmt = getattr(args, "output_format", "table")
    saved_page = getattr(args, "file", None)
    if saved_page is not None:
        if (
            getattr(args, "targets", None) or getattr(args, "target_list", None)
            or getattr(args, "dry_run", False) or getattr(args, "all_keys", False)
            or getattr(args, "bus", None) is not None or getattr(args, "save", None) is not None
        ):
            raise SystemExit("--file must be used without targets, --dry-run, --all-keys, --bus, or --save")
        _verify_saved_page(saved_page, fmt)
        return

    console = Console()
    miners = get_targets(args)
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
        bus_summary = f"bus {bus}" if bus is not None else "the qualified bus"
        rows = [
            _eeprom_row(
                ip=miner.ip,
                success=True,
                eeprom_state=EEPROM_STATE_DRY_RUN_READY,
                proof_scope=EEPROM_PROOF_NOT_TARGET_CONTACTED,
                eeproms_count=0,
                ssh_status="not_attempted",
                detail=(
                    f"Plan only. Match passive identity, then read up to 32 bytes from "
                    f"each bound at24 slot on {bus_summary}. No SSH commands were issued. "
                    + ("Trying all 4 keys requires a full page. " if all_keys else "")
                    + "A header does not guarantee the factory data is current."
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

            receipt = await ssh_command(miner.ip, user, pwd, eeprom_header_command(bus), timeout=15.0)
            observations, notes = observed_eeprom_headers(receipt)
            headers = []
            for (bus_id, addr), header in observations.items():
                headers.append({"bus": bus_id, "addr": addr, "header": header})
                if save_dir:
                    directory = Path(save_dir)
                    directory.mkdir(parents=True, exist_ok=True)
                    (directory / f"eeprom_header_{miner.ip}_{bus_id}_{addr}.hex").write_text(header + "\n")
            return BatchResult(miner=miner, success=bool(headers), data={
                "ssh_status": "ok", "headers": headers, "observations": notes,
            })
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, eeprom_op, concurrency=3, label="Reading EEPROM",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        ssh_status = r.data.get("ssh_status", "") if isinstance(r.data, dict) else ""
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
            headers = r.data["headers"]
            detail = " ".join(r.data["observations"])
            row = _eeprom_row(
                ip=r.miner.ip, success=bool(headers),
                eeprom_state="headers_observed" if headers else "headers_unavailable",
                proof_scope="target_observed_eeprom_headers" if headers else "target_header_checks_omitted",
                eeproms_count=len(headers), ssh_status="ok",
                detail=detail + " A header does not guarantee the factory data is current.",
            )
            row["eeproms"] = headers
            rows.append(row)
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

    _print_eeprom_rows(console, rows, fmt=fmt)
