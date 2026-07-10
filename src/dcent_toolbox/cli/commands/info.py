# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""info command - get full miner status.

Read-only fleet status: detects firmware then queries the backend for
info, status, and pools. Reports a per-target proof scope:

- target_observed_info_collected — backend returned info AND status AND
  pools without raising.
- target_unreachable — at least one backend call raised an exception
  (the partial miner data may still be present but is unreliable).
- not_target_contacted — `--dry-run/--plan` only.

Note: `target_observed_info_collected` describes a successful read of
live data; subsequent reads of the same fields may return different
values (hashrate, temps, etc. are stateful).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.cli.common import get_targets, print_doctor_next_step
from dcent_toolbox.cli.output import (
    format_miners_table, format_status_table, format_pools_table,
)
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.backends import get_backend


INFO_STATE_DRY_RUN_READY = "dry_run_ready"
INFO_STATE_COLLECTED = "info_collected"
INFO_STATE_FAILED = "failed"

INFO_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
INFO_PROOF_TARGET_OBSERVED_INFO_COLLECTED = "target_observed_info_collected"
INFO_PROOF_TARGET_UNREACHABLE = "target_unreachable"

INFO_OBSERVATION_CAVEAT = (
    "info reflects the moment of read; hashrate, temps, and pool stats are "
    "stateful and may differ on next read"
)

_FIELDNAMES = (
    "ip",
    "success",
    "info_state",
    "proof_ladder_state",
    "proof_scope",
    "make",
    "model",
    "firmware",
    "firmware_version",
    "hostname",
    "mac",
    "ports_open",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "info",
        help="Get full miner status and info",
        description=(
            "Read-only fleet status. Reports a per-target proof scope: "
            "target_observed_info_collected (info+status+pools all read), "
            "target_unreachable (at least one read raised), or "
            "not_target_contacted (--dry-run only). The collected data "
            "reflects the moment of read — re-reads may differ."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show info plan only; do not contact miners",
    )
    p.set_defaults(func=run)


INFO_UNREACHABLE_DETAIL = (
    "backend reads returned no positive evidence (firmware unknown, no open "
    "ports, empty status/pools/boards) — target likely unreachable"
)


def _status_has_signal(status) -> bool:
    """True when a MinerStatus carries any real (non-default) reading."""
    if status is None:
        return False
    return bool(
        getattr(status, "hashrate_ghs", 0)
        or getattr(status, "accepted", 0)
        or getattr(status, "rejected", 0)
        or getattr(status, "hw_errors", 0)
        or getattr(status, "uptime", 0)
        or getattr(status, "temps", None)
        or getattr(status, "fan_speeds", None)
        or getattr(status, "power_w", 0)
    )


def _has_positive_evidence(miner) -> bool:
    """True when a backend read actually observed *something* on the miner.

    The stock/BraiinsOS/VNish/BitAxe backends swallow connection failures
    and return empty defaults, so ``info_op`` returning without raising is
    NOT proof the host was reached. Require at least one positive signal —
    identified firmware, an open port, a populated identity/telemetry
    field — before claiming ``target_observed_info_collected``. A dead IP
    leaves every one of these empty and must fail closed as
    ``target_unreachable`` (mirrors how ``detect`` reports an unreachable
    probe).
    """
    from dcent_toolbox.core.miner import FirmwareType

    if getattr(miner, "firmware", None) not in (None, FirmwareType.UNKNOWN):
        return True
    if getattr(miner, "ports_open", None):
        return True
    if any(
        (getattr(miner, attr, "") or "")
        for attr in ("firmware_version", "hostname", "mac", "model")
    ):
        return True
    if getattr(miner, "pools", None):
        return True
    if getattr(miner, "boards", None):
        return True
    return _status_has_signal(getattr(miner, "status", None))


def _info_row(
    *,
    miner,
    success: bool,
    info_state: str,
    proof_scope: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": miner.ip,
        "success": success,
        "info_state": info_state,
        "proof_ladder_state": info_state,
        "proof_scope": proof_scope,
        "make": miner.make.value if miner.make else "",
        "model": miner.model or "",
        "firmware": miner.firmware.value if miner.firmware else "",
        "firmware_version": miner.firmware_version or "",
        "hostname": miner.hostname or "",
        "mac": miner.mac or "",
        "ports_open": ";".join(str(p) for p in miner.ports_open),
        "detail": detail,
    }


def _print_info_rows(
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
            # Only attach the full miner payload when info was actually collected.
            # Failed reads may have partial / stale data on the Miner object;
            # surfacing that under `miner` would be misleading.
            if row["info_state"] == INFO_STATE_COLLECTED:
                payload["miner"] = result.miner.to_dict()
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
    successful_miners = [
        r.miner for r, row in zip(results, rows)
        if row["info_state"] == INFO_STATE_COLLECTED
    ]
    if not successful_miners:
        for r, row in zip(results, rows):
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
        return
    if len(successful_miners) == 1:
        m = successful_miners[0]
        format_miners_table([m], console)
        format_status_table(m, console)
        if m.pools:
            format_pools_table(m, m.pools, console)
    else:
        format_miners_table(successful_miners, console)
    # Failed targets still get a one-line summary so humans aren't left wondering.
    for r, row in zip(results, rows):
        if row["info_state"] != INFO_STATE_COLLECTED:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
    # Discovery funnel: point operators at the canonical full-triage step.
    print_doctor_next_step(console, [m.ip for m in successful_miners])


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
    """Read full miner status for each target.

    REL-10 exit contract (process exit code, envelope contents unchanged):
    - 0 — at least one target produced a success row
      (``info_collected``), OR a ``--dry-run/--plan`` path.
    - 1 — no target could be read: every target was
      unreachable/failed, or no targets resolved. A mixed batch (some
      succeed, some fail) exits 0.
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
            _info_row(
                miner=miner,
                success=True,
                info_state=INFO_STATE_DRY_RUN_READY,
                proof_scope=INFO_PROOF_NOT_TARGET_CONTACTED,
                detail=(
                    "Plan only; would detect firmware, then read backend info, "
                    "status, and pools. No miner contact, no SSH/HTTP probe. "
                    f"Caveat on execute: {INFO_OBSERVATION_CAVEAT}."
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
            console.print(f"  {row['ip']}: [yellow]{row['info_state']}[/yellow] - {row['detail']}")
        return 0

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 10)

    async def info_op(miner):
        await detect_firmware(miner, password=password)
        try:
            backend = get_backend(miner)
            await backend.get_info(miner)
            miner.status = await backend.get_status(miner)
            miner.pools = await backend.get_pools(miner)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))
        return BatchResult(miner=miner, success=True)

    results = asyncio.run(run_batch(
        miners, info_op, concurrency=concurrency, label="Getting info",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.success and _has_positive_evidence(r.miner):
            rows.append(_info_row(
                miner=r.miner,
                success=True,
                info_state=INFO_STATE_COLLECTED,
                proof_scope=INFO_PROOF_TARGET_OBSERVED_INFO_COLLECTED,
                detail=(
                    f"Read backend info, status, and pools. "
                    f"Caveat: {INFO_OBSERVATION_CAVEAT}."
                ),
            ))
        elif r.success:
            # Backend calls returned without raising, but nothing was
            # actually observed — the backends swallow connection failures
            # and hand back empty defaults. Fail closed as unreachable
            # rather than reporting a phantom "info_collected" success.
            rows.append(_info_row(
                miner=r.miner,
                success=False,
                info_state=INFO_STATE_FAILED,
                proof_scope=INFO_PROOF_TARGET_UNREACHABLE,
                detail=INFO_UNREACHABLE_DETAIL,
            ))
        else:
            rows.append(_info_row(
                miner=r.miner,
                success=False,
                info_state=INFO_STATE_FAILED,
                proof_scope=INFO_PROOF_TARGET_UNREACHABLE,
                detail=r.error or "Info read failed",
            ))

    _print_info_rows(console, results, rows, fmt=fmt)

    # REL-10 exit code: 0 iff at least one target was actually read
    # (info_collected). Every-target-unreachable → 1; a mixed batch (>=1
    # collected) → 0. The rows/envelope above are already emitted.
    reached_any = any(row["info_state"] == INFO_STATE_COLLECTED for row in rows)
    return 0 if reached_any else 1
