# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""detect command - identify firmware type on miners.

Read-only firmware fingerprinting via HTTP + SSH probes. Reports a
per-target proof scope:

- target_observed_firmware_detected — fingerprinting recognized the
  firmware (firmware != UNKNOWN).
- target_observed_firmware_unknown — fingerprinting completed but no
  signature matched (target was reachable but firmware is not in the
  documented list).
- target_unreachable — fingerprinting raised an exception.
- not_target_contacted — `--dry-run/--plan` only.

Note: detected firmware reflects HTTP/SSH fingerprint at the moment of
read. A miner can change firmware (install / unlock / revert), so a
re-detect may differ from a previous result.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.cli.common import get_targets, print_doctor_next_step
from dcent_toolbox.cli.output import format_detect_csv, format_detect_table
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.miner import FirmwareType


DETECT_STATE_DRY_RUN_READY = "dry_run_ready"
DETECT_STATE_FIRMWARE_DETECTED = "firmware_detected"
DETECT_STATE_FIRMWARE_UNKNOWN = "firmware_unknown"
DETECT_STATE_FAILED = "failed"

DETECT_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_DETECTED = "target_observed_firmware_detected"
DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_UNKNOWN = "target_observed_firmware_unknown"
DETECT_PROOF_TARGET_UNREACHABLE = "target_unreachable"

DETECT_OBSERVATION_CAVEAT = (
    "detected firmware reflects HTTP/SSH fingerprint at the moment of read; "
    "a re-detect after install/unlock/revert may return a different result"
)

_FIELDNAMES = (
    "ip",
    "success",
    "detect_state",
    "proof_ladder_state",
    "proof_scope",
    "make",
    "model",
    "firmware",
    "firmware_version",
    "detection_confidence",
    "board_family",
    "board_target",
    "ports_open",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "detect",
        help="Identify firmware type on miners",
        description=(
            "Read-only firmware fingerprinting. Reports a per-target proof "
            "scope: target_observed_firmware_detected (signature matched), "
            "target_observed_firmware_unknown (probe completed but no match), "
            "target_unreachable (probe raised), or not_target_contacted "
            "(--dry-run only). Detected firmware can change after install / "
            "unlock / revert — re-detect may differ."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show detect plan only; do not contact miners",
    )
    p.add_argument(
        "--capabilities",
        action="store_true",
        help=(
            "Attach a capability profile (control-board candidates, install "
            "status, access preparation, next action) to JSON output. Never "
            "guesses a board from an ambiguous model name."
        ),
    )
    p.set_defaults(func=run)


def _detect_row(
    *,
    miner,
    success: bool,
    detect_state: str,
    proof_scope: str,
    detail: str,
) -> dict[str, object]:
    platform = miner.platform
    return {
        "ip": miner.ip,
        "success": success,
        "detect_state": detect_state,
        "proof_ladder_state": detect_state,
        "proof_scope": proof_scope,
        "make": miner.make.value if miner.make else "",
        "model": miner.model or "",
        "firmware": miner.firmware.value if miner.firmware else "",
        "firmware_version": miner.firmware_version or "",
        "detection_confidence": getattr(platform, "detection_confidence", "") or "",
        "board_family": getattr(platform, "board_family", "") or "",
        "board_target": getattr(platform, "board_target", "") or "",
        "ports_open": ";".join(str(p) for p in miner.ports_open),
        "detail": detail,
    }


def _capability_payload(miner) -> dict:
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_miner,
    )

    return build_capability_profile(observations_from_miner(miner)).to_dict()


def _print_detect_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
    include_capabilities: bool = False,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            # Attach the full miner payload only when detection completed (even
            # with firmware_unknown, the platform metadata is still meaningful);
            # do NOT attach it for plain failures so partial / stale state isn't
            # mistaken for live data.
            if row["detect_state"] in (
                DETECT_STATE_FIRMWARE_DETECTED,
                DETECT_STATE_FIRMWARE_UNKNOWN,
            ):
                payload["miner"] = result.miner.to_dict()
                if include_capabilities:
                    payload["capability"] = _capability_payload(result.miner)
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
    successful = [
        r.miner for r, row in zip(results, rows)
        if row["detect_state"] in (DETECT_STATE_FIRMWARE_DETECTED, DETECT_STATE_FIRMWARE_UNKNOWN)
    ]
    if successful:
        format_detect_table(successful, console)
    for r, row in zip(results, rows):
        if row["detect_state"] == DETECT_STATE_FAILED:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
    if successful:
        print_doctor_next_step(console, [m.ip for m in successful])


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
    """Fingerprint firmware for each target.

    REL-10 exit contract (process exit code, envelope contents unchanged):
    - 0 — at least one target was reached (firmware_detected OR
      firmware_unknown — a reachable host running unrecognized firmware is
      NOT a failure), OR a ``--dry-run/--plan`` path.
    - 1 — every target was unreachable (the probe raised), or no targets
      resolved. A mixed batch exits 0.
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
        include_capabilities = bool(getattr(args, "capabilities", False))
        rows = [
            _detect_row(
                miner=miner,
                success=True,
                detect_state=DETECT_STATE_DRY_RUN_READY,
                proof_scope=DETECT_PROOF_NOT_TARGET_CONTACTED,
                detail=(
                    "Plan only; would probe HTTP and SSH endpoints to identify "
                    "firmware via documented fingerprints. No miner contact, no "
                    "auth probe. "
                    f"Caveat on execute: {DETECT_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            if include_capabilities:
                for miner, row in zip(miners, rows):
                    row["capability"] = _capability_payload(miner)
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
            console.print(f"  {row['ip']}: [yellow]{row['detect_state']}[/yellow] - {row['detail']}")
        return 0

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 10)

    async def detect_op(miner):
        try:
            await detect_firmware(miner, password=password)
            return BatchResult(miner=miner, success=True, message=miner.firmware.value)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, detect_op, concurrency=concurrency, label="Detecting firmware",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if not r.success:
            rows.append(_detect_row(
                miner=r.miner,
                success=False,
                detect_state=DETECT_STATE_FAILED,
                proof_scope=DETECT_PROOF_TARGET_UNREACHABLE,
                detail=r.error or "Detection failed",
            ))
            continue
        if r.miner.firmware == FirmwareType.UNKNOWN:
            rows.append(_detect_row(
                miner=r.miner,
                success=False,
                detect_state=DETECT_STATE_FIRMWARE_UNKNOWN,
                proof_scope=DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_UNKNOWN,
                detail=(
                    "Probe completed but no firmware signature matched. "
                    f"Caveat: {DETECT_OBSERVATION_CAVEAT}."
                ),
            ))
            continue
        rows.append(_detect_row(
            miner=r.miner,
            success=True,
            detect_state=DETECT_STATE_FIRMWARE_DETECTED,
            proof_scope=DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_DETECTED,
            detail=(
                f"Firmware identified as {r.miner.firmware.value}. "
                f"Caveat: {DETECT_OBSERVATION_CAVEAT}."
            ),
        ))

    _print_detect_rows(
        console,
        results,
        rows,
        fmt=fmt,
        include_capabilities=bool(getattr(args, "capabilities", False)),
    )

    # REL-10 exit code: 0 iff at least one target was reached — a matched
    # signature (firmware_detected) OR a reachable host whose firmware
    # simply isn't in the documented list (firmware_unknown). Only
    # target_unreachable (the probe raised) is a hard failure. All-failed →
    # 1; mixed → 0. Note the row `success` field is a per-row proof flag
    # (False for firmware_unknown), NOT the operation-level exit signal.
    reached_any = any(
        row["detect_state"] in (
            DETECT_STATE_FIRMWARE_DETECTED,
            DETECT_STATE_FIRMWARE_UNKNOWN,
        )
        for row in rows
    )
    return 0 if reached_any else 1
