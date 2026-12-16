# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""probe command - deep data extraction from miners (VNish, stock, etc.).

Read-only deep probe: extracts VNish-specific data (EEPROMs, configs)
and optionally runs deep hardware diagnostics. Writes per-target probe
JSON to disk and reports a per-target proof scope:

- target_observed_vnish_data — VNish target probed; eeprom + config data
  collected.
- target_observed_non_vnish — target firmware identified but not VNish;
  no VNish-specific extraction was attempted.
- target_observed_deep_diag_only — `--deep-diag` ran but the target was
  not VNish (no VNish payload, just deep_diag results).
- target_unreachable — probe raised an exception.
- not_target_contacted — `--dry-run/--plan` only.

Note: probe data reflects the moment of read; configs and EEPROMs change
with installs / repairs / VNish-side mutations, so a re-probe may differ.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.unlocks.vnish_probe import probe_vnish
from dcent_toolbox.diagnostics.deep_diag import run_deep_diagnostics


PROBE_STATE_DRY_RUN_READY = "dry_run_ready"
PROBE_STATE_VNISH_DATA = "vnish_data_collected"
PROBE_STATE_NON_VNISH = "non_vnish_firmware"
PROBE_STATE_DEEP_DIAG_ONLY = "deep_diag_only"
PROBE_STATE_FAILED = "failed"

# `probe_state` carries probe-specific granularity (which payload was
# collected). `proof_ladder_state` must stay in the canonical RALPH 9H
# vocabulary so automation can read it as a real rung. The data-collecting
# probe states all map to `execution_attempted_only` (target contacted, work
# run, but not a stronger proof like mining); only `dry_run_ready` and
# `failed` are themselves canonical rungs and pass through unchanged.
PROOF_LADDER_EXECUTION_ATTEMPTED_ONLY = "execution_attempted_only"
_PROBE_STATE_TO_PROOF_LADDER = {
    PROBE_STATE_VNISH_DATA: PROOF_LADDER_EXECUTION_ATTEMPTED_ONLY,
    PROBE_STATE_NON_VNISH: PROOF_LADDER_EXECUTION_ATTEMPTED_ONLY,
    PROBE_STATE_DEEP_DIAG_ONLY: PROOF_LADDER_EXECUTION_ATTEMPTED_ONLY,
}

PROBE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
PROBE_PROOF_TARGET_OBSERVED_VNISH_DATA = "target_observed_vnish_data"
PROBE_PROOF_TARGET_OBSERVED_NON_VNISH = "target_observed_non_vnish"
PROBE_PROOF_TARGET_OBSERVED_DEEP_DIAG_ONLY = "target_observed_deep_diag_only"
PROBE_PROOF_TARGET_UNREACHABLE = "target_unreachable"

PROBE_OBSERVATION_CAVEAT = (
    "probe data reflects the moment of read; configs and EEPROMs change "
    "with installs / repairs / VNish-side mutations"
)

_FIELDNAMES = (
    "ip",
    "success",
    "probe_state",
    "probe_result_state",
    "proof_ladder_state",
    "proof_scope",
    "firmware",
    "vnish_eeprom_count",
    "vnish_config_count",
    "deep_diag_health_score",
    "output_file",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "probe",
        help="Deep data extraction from miners",
        description=(
            "Read-only deep probe — VNish data extraction + optional deep "
            "diagnostics. Reports a per-target proof scope: "
            "target_observed_vnish_data, target_observed_non_vnish, "
            "target_observed_deep_diag_only, target_unreachable, or "
            "not_target_contacted (--dry-run only). Writes per-target probe "
            "JSON to disk; the JSON envelope also surfaces the output_file "
            "so automation knows where to find it."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs")
    p.add_argument(
        "--output-dir", "-o", default="probes",
        help="Output directory for probe data (default: probes/)",
    )
    p.add_argument(
        "--deep-diag", action="store_true",
        help="Run deep hardware diagnostics (hw_diag.sh level)",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show probe plan only; do not contact miners or write files",
    )
    p.set_defaults(func=run)


def _probe_row(
    *,
    ip: str,
    success: bool,
    probe_state: str,
    proof_scope: str,
    firmware: str,
    vnish_eeprom_count: int,
    vnish_config_count: int,
    deep_diag_health_score,
    output_file: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "probe_state": probe_state,
        # Original per-command granularity, preserved for downstream consumers.
        "probe_result_state": probe_state,
        # Canonicalized to a real RALPH rung (see _PROBE_STATE_TO_PROOF_LADDER).
        "proof_ladder_state": _PROBE_STATE_TO_PROOF_LADDER.get(probe_state, probe_state),
        "proof_scope": proof_scope,
        "firmware": firmware,
        "vnish_eeprom_count": vnish_eeprom_count,
        "vnish_config_count": vnish_config_count,
        "deep_diag_health_score": deep_diag_health_score if deep_diag_health_score is not None else "",
        "output_file": output_file,
        "detail": detail,
    }


def _print_probe_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
    output_dir: Path,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if isinstance(result.data, dict) and result.data:
                # Attach the full per-target probe payload (vnish + deep_diag)
                # for automation that wants the data inline rather than
                # re-reading the saved JSON file.
                payload["probe_data"] = result.data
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
        if row["probe_state"] == PROBE_STATE_FAILED:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
            continue
        if row["probe_state"] == PROBE_STATE_DRY_RUN_READY:
            console.print(f"  {r.miner.ip}: [yellow]{row['probe_state']}[/yellow] - {row['detail']}")
            continue
        console.print(f"  [green]{r.miner.ip}: {row['detail']}[/green]")
    if any(row["probe_state"] != PROBE_STATE_DRY_RUN_READY for row in rows):
        console.print(f"\n[dim]Probe data saved to: {output_dir}/[/dim]")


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
    deep = getattr(args, "deep_diag", False)
    output_dir = Path(args.output_dir)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        rows = [
            _probe_row(
                ip=miner.ip,
                success=True,
                probe_state=PROBE_STATE_DRY_RUN_READY,
                proof_scope=PROBE_PROOF_NOT_TARGET_CONTACTED,
                firmware="",
                vnish_eeprom_count=0,
                vnish_config_count=0,
                deep_diag_health_score=None,
                output_file="",
                detail=(
                    f"Plan only; would detect firmware then "
                    f"{'extract VNish data + run deep_diag' if deep else 'extract VNish data (skip deep_diag)'} "
                    "and save per-target JSON to "
                    f"{output_dir}/. No miner contact, no file writes. "
                    f"Caveat on execute: {PROBE_OBSERVATION_CAVEAT}."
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
            console.print(f"  {row['ip']}: [yellow]{row['probe_state']}[/yellow] - {row['detail']}")
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    password = getattr(args, "password", None)

    async def probe_op(miner):
        try:
            await detect_firmware(miner, password=password)
            probe_data: dict = {}

            if miner.firmware == FirmwareType.VNISH:
                vnish_result = await probe_vnish(miner, password=password)
                probe_data["vnish"] = vnish_result.to_dict()

            if deep:
                diag = await run_deep_diagnostics(miner, password=password)
                probe_data["deep_diag"] = diag.to_dict()

            out_file = output_dir / f"probe_{miner.ip.replace('.', '_')}.json"
            out_file.write_text(json.dumps(probe_data, indent=2), encoding="utf-8")
            probe_data["_output_file"] = str(out_file)

            return BatchResult(miner=miner, success=True, data=probe_data)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, probe_op, concurrency=3, label="Probing miners",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        miner = r.miner
        if not r.success:
            rows.append(_probe_row(
                ip=miner.ip,
                success=False,
                probe_state=PROBE_STATE_FAILED,
                proof_scope=PROBE_PROOF_TARGET_UNREACHABLE,
                firmware=miner.firmware.value if miner.firmware else "",
                vnish_eeprom_count=0,
                vnish_config_count=0,
                deep_diag_health_score=None,
                output_file="",
                detail=r.error or "Probe failed",
            ))
            continue
        data = r.data if isinstance(r.data, dict) else {}
        vnish_data = data.get("vnish") or {}
        eeprom_count = len(vnish_data.get("eeprom", vnish_data.get("eeprom_data", {}))) if vnish_data else 0
        config_count = len(vnish_data.get("config_files", [])) if vnish_data else 0
        deep_diag = data.get("deep_diag") or {}
        health_score = deep_diag.get("health_score") if deep_diag else None
        output_file = data.get("_output_file", "")
        firmware_str = miner.firmware.value if miner.firmware else ""
        if vnish_data and deep_diag:
            probe_state = PROBE_STATE_VNISH_DATA
            proof_scope = PROBE_PROOF_TARGET_OBSERVED_VNISH_DATA
            detail = (
                f"VNish: {eeprom_count} EEPROM header(s), {config_count} config(s); "
                f"deep_diag health_score={health_score}/100. "
                f"Caveat: {PROBE_OBSERVATION_CAVEAT}."
            )
        elif vnish_data:
            probe_state = PROBE_STATE_VNISH_DATA
            proof_scope = PROBE_PROOF_TARGET_OBSERVED_VNISH_DATA
            detail = (
                f"VNish: {eeprom_count} EEPROM header(s), {config_count} config(s). "
                f"Caveat: {PROBE_OBSERVATION_CAVEAT}."
            )
        elif deep_diag:
            probe_state = PROBE_STATE_DEEP_DIAG_ONLY
            proof_scope = PROBE_PROOF_TARGET_OBSERVED_DEEP_DIAG_ONLY
            detail = (
                f"Firmware: {firmware_str or 'unknown'}; deep_diag "
                f"health_score={health_score}/100. No VNish probe (target is "
                f"not VNish). Caveat: {PROBE_OBSERVATION_CAVEAT}."
            )
        else:
            probe_state = PROBE_STATE_NON_VNISH
            proof_scope = PROBE_PROOF_TARGET_OBSERVED_NON_VNISH
            detail = (
                f"Firmware: {firmware_str or 'unknown'}. No VNish-specific "
                "probe attempted; rerun with --deep-diag for hardware "
                f"diagnostics. Caveat: {PROBE_OBSERVATION_CAVEAT}."
            )
        if vnish_data.get("eeprom_observations"):
            detail += " " + " ".join(vnish_data["eeprom_observations"])
        rows.append(_probe_row(
            ip=miner.ip,
            success=True,
            probe_state=probe_state,
            proof_scope=proof_scope,
            firmware=firmware_str,
            vnish_eeprom_count=eeprom_count,
            vnish_config_count=config_count,
            deep_diag_health_score=health_score,
            output_file=output_file,
            detail=detail,
        ))

    _print_probe_rows(console, results, rows, fmt=fmt, output_dir=output_dir)
