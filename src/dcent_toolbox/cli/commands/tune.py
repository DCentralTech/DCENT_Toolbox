# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""tune command - frequency and voltage tuning for ASIC miners.

Four subcommands:
- `tune get` — read-only frequency/voltage status.
- `tune profile --profile X` — apply a preset profile (silent / eco /
  stock / turbo). DESTRUCTIVE — affects power and heat.
- `tune set --freq F --voltage V` — apply custom values. DESTRUCTIVE.
- `tune profiles --model M` — local-only listing, no network contact.

`tune get`: target_observed_tuning / target_unreachable / not_target_contacted.

`tune profile` / `tune set`: tune_command_acknowledged /
tune_command_failed / target_unreachable / not_target_contacted.

Note: tuning changes may need a mining daemon restart to take effect
(the result row exposes `needs_restart`). `verification_state` is always
`not_attempted` because the command never reads back the live frequency
or voltage after the write — backend ACK is not proof of new freq/voltage
on chip.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
    get_targets,
)
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.exploits.freq_tuner import (
    TuneProfile, apply_profile, apply_custom, get_current_tuning,
    MODEL_PROFILES, get_model_key,
)
from dcent_toolbox.exploits.power_target_config import apply_power_target
from dcent_toolbox.exploits.tuner_mode_config import apply_tuner_mode


# --- tune get ---
TUNE_GET_STATE_DRY_RUN_READY = "dry_run_ready"
TUNE_GET_STATE_TUNING_READ = "tuning_read"
TUNE_GET_STATE_FAILED = "failed"

TUNE_GET_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
TUNE_GET_PROOF_TARGET_OBSERVED_TUNING = "target_observed_tuning"
TUNE_GET_PROOF_TARGET_UNREACHABLE = "target_unreachable"

# --- tune profile / tune set ---
TUNE_WRITE_STATE_DRY_RUN_READY = "dry_run_ready"
TUNE_WRITE_STATE_COMMAND_ACKNOWLEDGED = "command_acknowledged"
TUNE_WRITE_STATE_COMMAND_FAILED = "command_failed"
TUNE_WRITE_STATE_FAILED = "failed"

TUNE_WRITE_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
TUNE_WRITE_PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
TUNE_WRITE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
TUNE_WRITE_PROOF_TUNE_COMMAND_ACKNOWLEDGED = "tune_command_acknowledged"
TUNE_WRITE_PROOF_TUNE_COMMAND_FAILED = "tune_command_failed"
TUNE_WRITE_PROOF_TARGET_UNREACHABLE = "target_unreachable"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

# ── Hard voltage cap (Phase 1 safety, 2026-05-22) ──────────────────────────
#
# Hard cap on the legacy ``dcent tune set --voltage`` path. The
# ``--tuner-mode`` write path already enforces ``voltage_mv ≤ 14500``
# inside ``exploits/tuner_mode_config.py:218``, but the legacy
# ``--voltage`` argparse path bypasses that clamp — voltages above the
# cap can damage silicon (see root the project docs "Live-Hardware Safety" and
# the matching dcentrald-thermal Rust clamp). This is a HARD cap: NEVER
# overridable via ``--yes`` or any flag.
VOLTAGE_HARD_CAP_MV = 14500


def _enforce_voltage_hard_cap_mv(voltage_arg: str | None) -> None:
    """Validate ``--voltage`` against the load-bearing hard cap.

    Called from ``run_set`` BEFORE ``get_targets`` so a bad value bails
    fast with exit code 2 and a clear message — automation/scripts get
    a deterministic refusal even when no target is specified.

    Voltage values can be passed as raw integers (mV) or as
    underscore/decimal strings. If parsing fails we exit 2 rather than
    silently accepting the value: an unparseable voltage is exactly the
    sort of typo the cap protects against.

    Args:
        voltage_arg: Raw ``args.voltage`` string from argparse, or None.

    The cap is NEVER overridable — root the project docs "Live-Hardware
    Safety" + dcentrald-thermal Rust clamp + this CLI clamp form a
    defense-in-depth triangle.
    """
    if voltage_arg is None:
        return
    raw = str(voltage_arg).strip()
    if not raw:
        return
    try:
        value_mv = int(raw)
    except ValueError:
        # Some legacy callers pass scaled values like "12.5" (V instead
        # of mV) or pre-formatted strings. Reject anything that's not an
        # honest integer — we cannot reason about scaling.
        print(
            f"error: --voltage value {raw!r} is not an integer; the "
            f"legacy --voltage path takes voltage in millivolts (mV). "
            f"The hard cap is {VOLTAGE_HARD_CAP_MV} mV (see root "
            "the project docs Live-Hardware Safety + dcentrald-thermal Rust "
            "clamp). Refusing without a parseable value.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if value_mv > VOLTAGE_HARD_CAP_MV:
        print(
            f"error: --voltage {value_mv} mV exceeds the hard cap of "
            f"{VOLTAGE_HARD_CAP_MV} mV. This cap is NEVER overridable "
            "by --yes or any other flag — see root the project docs "
            "\"Live-Hardware Safety\" and the matching dcentrald-thermal "
            "Rust clamp. The --tuner-mode write path enforces the same "
            "cap via exploits/tuner_mode_config.py.",
            file=sys.stderr,
        )
        raise SystemExit(2)


# ── proof_ladder_state aliasing fix (Phase 1 safety, 2026-05-22) ────────────
#
# The per-command FSM tokens (`tune_command_acknowledged`,
# `tune_command_failed`, `tuning_read`, etc.) live in `tune_write_state`
# / `tune_get_state` and are NOT canonical RALPH 9H proof-ladder rungs.
# Previously the row builders mirrored the FSM token into
# `proof_ladder_state` — which exposed the non-canonical
# `command_acknowledged` token to automation reading the canonical
# ladder. The fix: keep the FSM token in `tune_write_state` /
# `tune_get_state`, map it to the closest canonical RALPH 9H rung for
# `proof_ladder_state`.
_CANONICAL_TUNE_LADDER_BY_FSM = {
    TUNE_GET_STATE_DRY_RUN_READY: "dry_run_ready",
    TUNE_GET_STATE_TUNING_READ: "execution_attempted_only",
    TUNE_GET_STATE_FAILED: "local_artifact_only",
    TUNE_WRITE_STATE_DRY_RUN_READY: "dry_run_ready",
    TUNE_WRITE_STATE_CONFIRMATION_REQUIRED: "confirmation_required",
    TUNE_WRITE_STATE_COMMAND_ACKNOWLEDGED: "execution_attempted_only",
    TUNE_WRITE_STATE_COMMAND_FAILED: "execution_attempted_only",
    TUNE_WRITE_STATE_FAILED: "local_artifact_only",
}


def _canonical_ladder_from_fsm(fsm_state: str) -> str:
    """Map a tune FSM token to the canonical RALPH 9H proof-ladder rung.

    Acceptance: no consumer reading ``proof_ladder_state`` will ever
    see ``command_acknowledged`` (the non-canonical FSM token). The FSM
    token continues to live in ``tune_write_state`` / ``tune_get_state``
    for callers that need the fine-grained state.

    Canonical RALPH 9H rungs (subset relevant here):
    - ``dry_run_ready``: dry-run plan; no target contact.
    - ``execution_attempted_only``: a write/read was attempted against
      the target. The backend ACK / failure does NOT prove on-chip
      frequency/voltage changed — that needs ``verification_state !=
      not_attempted``, which the tune command does not implement.
    - ``local_artifact_only``: nothing left the local process (failure
      before the SSH/HTTP transport could attempt).
    """
    return _CANONICAL_TUNE_LADDER_BY_FSM.get(fsm_state, "local_artifact_only")


TUNE_GET_OBSERVATION_CAVEAT = (
    "tuning values reflect the moment of read; auto-tuners can mutate "
    "frequency / voltage between reads"
)
TUNE_WRITE_OBSERVATION_CAVEAT = (
    "tune command acknowledged means the backend wrote the config; "
    "the live on-chip frequency/voltage is NOT read back here, and "
    "the change may need a mining daemon restart to take effect"
)

_GET_FIELDNAMES = (
    "ip",
    "success",
    "tune_get_state",
    "proof_ladder_state",
    "proof_scope",
    "frequency",
    "voltage",
    "detail",
)

_WRITE_FIELDNAMES = (
    "ip",
    "success",
    "tune_write_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "operation",
    "profile",
    "requested_frequency",
    "requested_voltage",
    "needs_restart",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "tune",
        help="Frequency/voltage tuning - profiles or custom values",
        description=(
            "Four tune subcommands. `tune get` is read-only and reports "
            "target_observed_tuning / target_unreachable. `tune profile` "
            "and `tune set` are write commands that report "
            "tune_command_acknowledged / tune_command_failed / "
            "target_unreachable. verification_state is always not_attempted "
            "because the command never re-reads on-chip frequency/voltage "
            "after the write. `tune profiles` is local-only (no network)."
        ),
    )
    sub = p.add_subparsers(dest="tune_action", help="Tuning action")

    get_p = sub.add_parser("get", help="Read current frequency/voltage settings")
    get_p.add_argument("targets", nargs="+", help="Target IPs")
    get_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact miners",
    )
    get_p.set_defaults(func=run_get)

    prof_p = sub.add_parser("profile", help="Apply a tuning profile (silent/eco/stock/turbo)")
    prof_p.add_argument("targets", nargs="+", help="Target IPs")
    prof_p.add_argument(
        "--profile", "-p", required=True,
        choices=["silent", "eco", "stock", "turbo"],
        help="Tuning profile to apply",
    )
    prof_p.add_argument("--restart", "-r", action="store_true", help="Restart mining daemon after applying")
    prof_p.add_argument(
        "--power-target",
        type=int,
        default=None,
        metavar="WATTS",
        help=(
            "Enable the dcentrald [autotune.power_target] closed-loop PI "
            "controller at this target wattage. HARD caps preserved "
            "(voltage_mv ≤14500, fan ≤30 in home mode, ±5 MHz/tick "
            "slew). Writes the [autotune.power_target] TOML block to "
            "/data/dcentrald.toml; requires a daemon restart to take "
            "effect (use --restart). Setting --power-target 0 disables."
        ),
    )
    prof_p.add_argument(
        "--power-target-home-mode",
        action="store_true",
        help="Mark the power-target controller as home/space-heater mode (caps fan ≤30).",
    )
    prof_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write tuning",
    )
    prof_p.set_defaults(func=run_profile)

    set_p = sub.add_parser("set", help="Set custom frequency and/or voltage")
    set_p.add_argument("targets", nargs="+", help="Target IPs")
    set_p.add_argument("--freq", "-f", help="Frequency value (MHz for most models)")
    set_p.add_argument("--voltage", "-v", help="Voltage value (format varies by model)")
    set_p.add_argument("--restart", "-r", action="store_true", help="Restart mining daemon after applying")
    set_p.add_argument(
        "--power-target",
        type=int,
        default=None,
        metavar="WATTS",
        help=(
            "Enable the dcentrald [autotune.power_target] closed-loop PI "
            "controller at this target wattage. HARD caps preserved "
            "(voltage_mv ≤14500, fan ≤30 in home mode, ±5 MHz/tick "
            "slew). Writes the [autotune.power_target] TOML block to "
            "/data/dcentrald.toml; requires a daemon restart to take "
            "effect (use --restart). Setting --power-target 0 disables."
        ),
    )
    set_p.add_argument(
        "--power-target-home-mode",
        action="store_true",
        help="Mark the power-target controller as home/space-heater mode (caps fan ≤30).",
    )
    # TunerMode 6-variant strategy enum
    set_p.add_argument(
        "--tuner-mode",
        choices=["performance", "power-target", "hashrate-target",
                 "manual", "efficiency", "heater", "hashrate-quota"],
        default=None,
        help=(
            "DCENT_OS-only. Write the [autotune] mode = \"...\" strategy "
            "enum to /data/dcentrald.toml. HARD safety caps preserved: "
            "voltage_mv ≤14500, fan ≤30 in heater mode, ±5 MHz/tick "
            "slew, envelope clamps. Efficiency mode: minimize J/TH. "
            "Heater mode: maximize heat output at cap. hashrate-quota "
            "delegates to the gated power-target PI controller. "
            "Requires --restart to engage."
        ),
    )
    # Sugar: `--hashrate-quota 0.6` is shorthand for
    # `--tuner-mode hashrate-quota --quota-fraction 0.6`.
    set_p.add_argument(
        "--hashrate-quota",
        type=float,
        default=None,
        metavar="FRACTION",
        help=(
            "Allocate this FRACTION (0.01..=1.0) of rated max hashrate "
            "— useful for demand-response / home heat-cap scenarios. "
            "Shorthand for --tuner-mode hashrate-quota "
            "--quota-fraction <FRACTION>. Mutually exclusive with "
            "--quota-absolute-ths. The dcentrald TunerMode delegates "
            "to the gated power-target PI controller — voltage_mv "
            "≤14500 / fan ≤30 / ±5 MHz slew preserved, no new bypass."
        ),
    )
    set_p.add_argument(
        "--quota-fraction",
        type=float,
        default=None,
        metavar="FRACTION",
        help="Explicit hashrate-quota fraction (0.01..=1.0). "
             "Same as --hashrate-quota.",
    )
    set_p.add_argument(
        "--quota-absolute-ths",
        type=float,
        default=None,
        metavar="THS",
        help="Absolute hashrate ceiling in TH/s for "
             "--tuner-mode hashrate-quota. Mutually exclusive with "
             "--quota-fraction / --hashrate-quota.",
    )
    set_p.add_argument(
        "--rated-max-ths",
        type=float,
        default=None,
        metavar="THS",
        help="Rated max hashrate (the 100%% reference for "
             "--quota-fraction). Defaults to a conservative "
             "S9-class floor on the daemon side.",
    )
    set_p.add_argument(
        "--rated-max-watts",
        type=int,
        default=None,
        metavar="WATTS",
        help="Rated max wall/chip wattage (the ths→watts slope "
             "endpoint for the delegated power-target). Defaults "
             "to a conservative S9-class value on the daemon side.",
    )
    set_p.add_argument(
        "--target-watts",
        type=int,
        default=None,
        metavar="WATTS",
        help=(
            "Variant payload for --tuner-mode={power-target,heater}. "
            "Wall/chip wattage target (>0). For power-target this is "
            "an alias of --power-target."
        ),
    )
    set_p.add_argument(
        "--target-ths",
        type=float,
        default=None,
        metavar="THS",
        help=(
            "Variant payload for --tuner-mode=hashrate-target. "
            "Target hashrate in TH/s (>0)."
        ),
    )
    set_p.add_argument(
        "--freq-min-mhz",
        type=int,
        default=400,
        metavar="MHZ",
        help="Envelope lower bound for TunerMode (default 400 MHz).",
    )
    set_p.add_argument(
        "--freq-max-mhz",
        type=int,
        default=800,
        metavar="MHZ",
        help="Envelope upper bound for TunerMode (default 800 MHz).",
    )
    set_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write tuning",
    )
    set_p.set_defaults(func=run_set)

    list_p = sub.add_parser("profiles", help="List available tuning profiles for a model")
    list_p.add_argument("--model", "-m", default="s9", help="Miner model (s9, s17, s19, s19k, s21)")
    list_p.set_defaults(func=run_list_profiles)

    def _no_subcommand(_args: argparse.Namespace) -> None:
        # Standardized group-command contract: no subcommand -> print the
        # group help and exit 2 (usage error), matching `dcent asic`.
        p.print_help(sys.stderr)
        sys.exit(2)

    p.set_defaults(func=_no_subcommand)


# ---------------------------------------------------------------------------
# tune get
# ---------------------------------------------------------------------------


def _tune_get_row(
    *,
    ip: str,
    success: bool,
    tune_get_state: str,
    proof_scope: str,
    frequency: str,
    voltage: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "tune_get_state": tune_get_state,
        # Phase 1 safety: report canonical RALPH 9H ladder rung
        # separately from the FSM token. tune_get_state keeps the FSM
        # detail; proof_ladder_state stays canonical.
        "proof_ladder_state": _canonical_ladder_from_fsm(tune_get_state),
        "proof_scope": proof_scope,
        "frequency": frequency,
        "voltage": voltage,
        "detail": detail,
    }


def _print_tune_get_rows(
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
            if isinstance(result.data, dict) and result.data:
                payload["tuning"] = result.data
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    table = Table(show_header=True, title="Current Tuning")
    table.add_column("IP", width=16)
    table.add_column("Frequency")
    table.add_column("Voltage")
    table.add_column("Proof Scope")
    for r, row in zip(results, rows):
        if not r.data:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
            continue
        table.add_row(
            r.miner.ip,
            row["frequency"] or "-",
            row["voltage"] or "-",
            row["proof_scope"],
        )
    console.print(table)


def _empty_envelope_get(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run_get(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_get(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        rows = [
            _tune_get_row(
                ip=miner.ip,
                success=True,
                tune_get_state=TUNE_GET_STATE_DRY_RUN_READY,
                proof_scope=TUNE_GET_PROOF_NOT_TARGET_CONTACTED,
                frequency="",
                voltage="",
                detail=(
                    "Plan only; would read frequency/voltage settings via SSH. "
                    f"No miner contact. Caveat on execute: {TUNE_GET_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['tune_get_state']}[/yellow] - {row['detail']}")
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def tune_get_op(miner):
        try:
            await detect_firmware(miner, password=password)
            tuning = await get_current_tuning(miner, password=password)
            return BatchResult(miner=miner, success=True, data=tuning)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, tune_get_op, concurrency=concurrency, label="Reading tuning",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None or not isinstance(r.data, dict):
            rows.append(_tune_get_row(
                ip=r.miner.ip,
                success=False,
                tune_get_state=TUNE_GET_STATE_FAILED,
                proof_scope=TUNE_GET_PROOF_TARGET_UNREACHABLE,
                frequency="",
                voltage="",
                detail=r.error or "Tuning read failed",
            ))
            continue
        freq = str(r.data.get("frequency", ""))
        volt = str(r.data.get("voltage", ""))
        rows.append(_tune_get_row(
            ip=r.miner.ip,
            success=True,
            tune_get_state=TUNE_GET_STATE_TUNING_READ,
            proof_scope=TUNE_GET_PROOF_TARGET_OBSERVED_TUNING,
            frequency=freq,
            voltage=volt,
            detail=(
                f"Read tuning: freq={freq or 'unknown'}, voltage={volt or 'unknown'}. "
                f"Caveat: {TUNE_GET_OBSERVATION_CAVEAT}."
            ),
        ))

    _print_tune_get_rows(console, results, rows, fmt=fmt)


# ---------------------------------------------------------------------------
# tune profile / tune set (write paths)
# ---------------------------------------------------------------------------


def _tune_write_row(
    *,
    ip: str,
    success: bool,
    tune_write_state: str,
    proof_scope: str,
    operation: str,
    profile: str,
    requested_frequency: str,
    requested_voltage: str,
    needs_restart: bool,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "tune_write_state": tune_write_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        # Phase 1 safety: report canonical RALPH 9H ladder rung
        # separately from the FSM token. tune_write_state keeps the
        # `command_acknowledged` / `command_failed` FSM detail;
        # proof_ladder_state stays canonical so no consumer reading the
        # ladder sees `command_acknowledged`.
        "proof_ladder_state": _canonical_ladder_from_fsm(tune_write_state),
        "proof_scope": proof_scope,
        "operation": operation,
        "profile": profile,
        "requested_frequency": requested_frequency,
        "requested_voltage": requested_voltage,
        "needs_restart": needs_restart,
        "detail": detail,
    }


def _print_tune_write_rows(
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
            if result.data is not None and hasattr(result.data, "to_dict"):
                payload["report"] = result.data.to_dict()
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        state = row["tune_write_state"]
        ip = r.miner.ip
        if state == TUNE_WRITE_STATE_COMMAND_ACKNOWLEDGED:
            console.print(f"  [green]{ip}: {row['detail']}[/green]")
            if row["needs_restart"]:
                console.print("    [yellow]Restart mining daemon to apply (use --restart)[/yellow]")
        elif state == TUNE_WRITE_STATE_DRY_RUN_READY:
            console.print(f"  {ip}: [yellow]{state}[/yellow] - {row['detail']}")
        else:
            console.print(f"  [red]{ip}: {row['detail']}[/red]")


def _empty_envelope_write(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _emit_write_dry_run(rows, fmt, console):
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        console.print(f"  {row['ip']}: [yellow]{row['tune_write_state']}[/yellow] - {row['detail']}")


def _emit_tune_confirmation_required(
    miners,
    *,
    operation: str,
    profile: str,
    fmt: str,
    console: Console,
    requested_frequency: str = "",
    requested_voltage: str = "",
) -> None:
    """Emit a fail-closed ``confirmation_required`` envelope for JSON/CSV.

    Mirrors the fan/flash gate: a structured caller that omits ``--yes`` gets a
    ``confirmation_required`` row and NO live frequency/voltage write. ``--yes``
    is never bypassed for machine-readable output.
    """
    rows = [
        _tune_write_row(
            ip=miner.ip,
            success=False,
            tune_write_state=TUNE_WRITE_STATE_CONFIRMATION_REQUIRED,
            proof_scope=TUNE_WRITE_PROOF_CONFIRMATION_REQUIRED,
            operation=operation,
            profile=profile,
            requested_frequency=requested_frequency,
            requested_voltage=requested_voltage,
            needs_restart=False,
            detail=(
                "Tune write requires --yes after reviewing the dry-run plan. "
                "No miner contact, no config write."
            ),
        )
        for miner in miners
    ]
    _emit_write_dry_run(rows, fmt, console)


def run_profile(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_write(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    profile = TuneProfile(args.profile)
    restart = getattr(args, "restart", False)
    power_target = getattr(args, "power_target", None)
    power_target_home_mode = getattr(args, "power_target_home_mode", False)

    if dry_run:
        rows = [
            _tune_write_row(
                ip=miner.ip,
                success=True,
                tune_write_state=TUNE_WRITE_STATE_DRY_RUN_READY,
                proof_scope=TUNE_WRITE_PROOF_NOT_TARGET_CONTACTED,
                operation="profile",
                profile=profile.value,
                requested_frequency="",
                requested_voltage="",
                needs_restart=False,
                detail=(
                    f"Plan only; would apply '{profile.value}' tuning profile "
                    f"({'and restart mining daemon' if restart else 'without restart'}). "
                    f"No miner contact, no config write. "
                    f"Caveat on execute: {TUNE_WRITE_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        _emit_write_dry_run(rows, fmt, console)
        return

    # Fail-closed --yes gate: this is a LIVE frequency/voltage config write.
    # Without --yes a structured caller gets confirmation_required (no write);
    # an interactive caller is prompted. (The VOLTAGE_HARD_CAP_MV gate above is
    # separate and NEVER overridable by --yes.)
    gate = confirmation_gate(
        args,
        action=f"Applying '{profile.value}' tuning profile on {len(miners)} miner(s)",
        warning=(
            "This writes a live frequency/voltage tuning config. For home/"
            "space-heater units, cut hash power before raising heat."
        ),
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        _emit_tune_confirmation_required(
            miners, operation="profile", profile=profile.value, fmt=fmt, console=console,
        )
        return
    if gate == CONFIRM_CANCELLED:
        return

    if not structured:
        console.print(f"[bold]Applying '{profile.value}' tuning profile[/bold]\n")

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def tune_profile_op(miner):
        try:
            await detect_firmware(miner, password=password)
            result = await apply_profile(miner, profile, password=password, restart=restart)
            if power_target is not None and result.success:
                pt = await apply_power_target(
                    miner, target_watts=int(power_target),
                    home_mode=power_target_home_mode, password=password,
                )
                # Append power-target proof line to result.message.
                result.message = (
                    f"{result.message} | power_target: {pt.message}"
                )
                if not pt.success:
                    result.success = False
            return BatchResult(miner=miner, success=result.success, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, tune_profile_op, concurrency=concurrency, label=f"Applying {profile.value}",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=False,
                tune_write_state=TUNE_WRITE_STATE_FAILED,
                proof_scope=TUNE_WRITE_PROOF_TARGET_UNREACHABLE,
                operation="profile",
                profile=profile.value,
                requested_frequency="",
                requested_voltage="",
                needs_restart=False,
                detail=r.error or "Tune profile failed",
            ))
            continue
        report = r.data
        applied = getattr(report, "applied", {}) or {}
        if report.success:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=True,
                tune_write_state=TUNE_WRITE_STATE_COMMAND_ACKNOWLEDGED,
                proof_scope=TUNE_WRITE_PROOF_TUNE_COMMAND_ACKNOWLEDGED,
                operation="profile",
                profile=profile.value,
                requested_frequency=str(applied.get("freq", "")),
                requested_voltage=str(applied.get("voltage", "")),
                needs_restart=bool(report.needs_restart),
                detail=(
                    f"{report.message}. Backend wrote tuning config; live "
                    f"on-chip freq/voltage NOT read back. "
                    f"Caveat: {TUNE_WRITE_OBSERVATION_CAVEAT}."
                ),
            ))
        else:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=False,
                tune_write_state=TUNE_WRITE_STATE_COMMAND_FAILED,
                proof_scope=TUNE_WRITE_PROOF_TUNE_COMMAND_FAILED,
                operation="profile",
                profile=profile.value,
                requested_frequency="",
                requested_voltage="",
                needs_restart=False,
                detail=report.message or "Tune profile rejected",
            ))

    _print_tune_write_rows(console, results, rows, fmt=fmt)


def run_set(args: argparse.Namespace) -> None:
    console = Console()
    # HARD voltage cap (Phase 1 safety, 2026-05-22): enforce the
    # VOLTAGE_HARD_CAP_MV limit on the legacy --voltage path BEFORE any
    # target resolution. Out-of-cap input exits 2 with a clear message;
    # this gate is NEVER overridable by --yes or any flag.
    _enforce_voltage_hard_cap_mv(getattr(args, "voltage", None))

    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_write(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    freq = getattr(args, "freq", None)
    voltage = getattr(args, "voltage", None)
    power_target = getattr(args, "power_target", None)
    power_target_home_mode = getattr(args, "power_target_home_mode", False)
    tuner_mode = getattr(args, "tuner_mode", None)
    target_watts = getattr(args, "target_watts", None)
    target_ths = getattr(args, "target_ths", None)
    freq_min_mhz = getattr(args, "freq_min_mhz", 400)
    freq_max_mhz = getattr(args, "freq_max_mhz", 800)
    # `--quota-fraction` and the `--hashrate-quota` sugar are the same knob.
    quota_fraction = getattr(args, "quota_fraction", None)
    if quota_fraction is None:
        quota_fraction = getattr(args, "hashrate_quota", None)
    quota_absolute_ths = getattr(args, "quota_absolute_ths", None)
    rated_max_ths = getattr(args, "rated_max_ths", None)
    rated_max_watts = getattr(args, "rated_max_watts", None)
    # `--hashrate-quota` / `--quota-*` imply `--tuner-mode hashrate-quota`
    # without the operator having to also type it.
    if tuner_mode is None and (
        quota_fraction is not None or quota_absolute_ths is not None
    ):
        tuner_mode = "hashrate-quota"

    if not freq and not voltage and power_target is None and tuner_mode is None:
        rows = [
            _tune_write_row(
                ip=miner.ip,
                success=False,
                tune_write_state=TUNE_WRITE_STATE_FAILED,
                proof_scope=TUNE_WRITE_PROOF_NOT_TARGET_CONTACTED,
                operation="set",
                profile="custom",
                requested_frequency="",
                requested_voltage="",
                needs_restart=False,
                detail="Specify --freq, --voltage, --power-target, and/or --tuner-mode",
            )
            for miner in miners
        ]
        if structured:
            _print_tune_write_rows(console, [BatchResult(miner=m, success=False) for m in miners], rows, fmt=fmt)
            return
        console.print("[red]Specify --freq, --voltage, --power-target, and/or --tuner-mode[/red]")
        return

    restart = getattr(args, "restart", False)

    if dry_run:
        tuner_mode_blurb = (
            f" + tuner-mode={tuner_mode}" if tuner_mode else ""
        )
        rows = [
            _tune_write_row(
                ip=miner.ip,
                success=True,
                tune_write_state=TUNE_WRITE_STATE_DRY_RUN_READY,
                proof_scope=TUNE_WRITE_PROOF_NOT_TARGET_CONTACTED,
                operation="set",
                profile="custom",
                requested_frequency=freq or "",
                requested_voltage=voltage or "",
                needs_restart=False,
                detail=(
                    f"Plan only; would apply custom tuning "
                    f"(freq={freq or 'unchanged'}, voltage={voltage or 'unchanged'}"
                    f"{tuner_mode_blurb}, "
                    f"{'with restart' if restart else 'no restart'}). "
                    f"No miner contact, no config write. "
                    f"Caveat on execute: {TUNE_WRITE_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        _emit_write_dry_run(rows, fmt, console)
        return

    # Fail-closed --yes gate: LIVE frequency/voltage write (see run_profile).
    # VOLTAGE_HARD_CAP_MV above stays first and is never overridable by --yes.
    gate = confirmation_gate(
        args,
        action=(
            f"Applying custom tuning (freq={freq or 'unchanged'}, "
            f"voltage={voltage or 'unchanged'}) on {len(miners)} miner(s)"
        ),
        warning=(
            "This writes a live frequency/voltage tuning config. For home/"
            "space-heater units, cut hash power before raising heat."
        ),
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        _emit_tune_confirmation_required(
            miners, operation="set", profile="custom", fmt=fmt, console=console,
            requested_frequency=freq or "", requested_voltage=voltage or "",
        )
        return
    if gate == CONFIRM_CANCELLED:
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def tune_set_op(miner):
        try:
            await detect_firmware(miner, password=password)
            # When --tuner-mode is set WITHOUT --freq/--voltage,
            # apply_custom is skipped and the result starts from the
            # tuner-mode write. When BOTH are set, apply_custom runs
            # first (legacy freq/voltage write) and tuner-mode is
            # appended after.
            if freq or voltage:
                result = await apply_custom(
                    miner, frequency=freq, voltage=voltage,
                    password=password, restart=False,
                )
            else:
                # Synthesize a synthetic "trivially acknowledged"
                # result whose .applied stays empty — the write below
                # will provide real proof.
                from dcent_toolbox.exploits.freq_tuner import TuneResult
                result = TuneResult(
                    ip=miner.ip,
                    success=True,
                    message="no legacy freq/voltage write requested",
                    profile="custom",
                    previous={},
                    applied={},
                    needs_restart=False,
                )
            if power_target is not None and result.success:
                pt = await apply_power_target(
                    miner, target_watts=int(power_target),
                    home_mode=power_target_home_mode, password=password,
                )
                result.message = (
                    f"{result.message} | power_target: {pt.message}"
                )
                if not pt.success:
                    result.success = False
                else:
                    result.needs_restart = True
            if tuner_mode is not None and result.success:
                tm = await apply_tuner_mode(
                    miner,
                    mode=tuner_mode,
                    target_watts=target_watts if target_watts is not None
                        else (int(power_target) if power_target is not None else None),
                    target_ths=target_ths,
                    freq_mhz=int(freq) if freq else None,
                    voltage_mv=int(voltage) if voltage else None,
                    freq_min_mhz=freq_min_mhz,
                    freq_max_mhz=freq_max_mhz,
                    home_mode=power_target_home_mode,
                    quota_fraction=quota_fraction,
                    quota_absolute_ths=quota_absolute_ths,
                    rated_max_ths=rated_max_ths,
                    rated_max_watts=rated_max_watts,
                    password=password,
                )
                result.message = (
                    f"{result.message} | tuner_mode: {tm.message}"
                )
                if not tm.success:
                    result.success = False
                else:
                    result.needs_restart = True
            # Honour --restart at the end, after all writes have
            # landed, so a daemon restart picks up every block at
            # once.
            if restart and result.success:
                from dcent_toolbox.transport.ssh import ssh_command
                await ssh_command(
                    miner.ip, "root", password or "",
                    "/etc/init.d/S82dcentrald restart 2>&1 || true",
                    timeout=10.0,
                )
            return BatchResult(miner=miner, success=result.success, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, tune_set_op, concurrency=concurrency, label="Applying custom tuning",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=False,
                tune_write_state=TUNE_WRITE_STATE_FAILED,
                proof_scope=TUNE_WRITE_PROOF_TARGET_UNREACHABLE,
                operation="set",
                profile="custom",
                requested_frequency=freq or "",
                requested_voltage=voltage or "",
                needs_restart=False,
                detail=r.error or "Tune set failed",
            ))
            continue
        report = r.data
        if report.success:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=True,
                tune_write_state=TUNE_WRITE_STATE_COMMAND_ACKNOWLEDGED,
                proof_scope=TUNE_WRITE_PROOF_TUNE_COMMAND_ACKNOWLEDGED,
                operation="set",
                profile="custom",
                requested_frequency=freq or "",
                requested_voltage=voltage or "",
                needs_restart=bool(report.needs_restart),
                detail=(
                    f"{report.message}. Backend wrote tuning config; live "
                    f"on-chip freq/voltage NOT read back. "
                    f"Caveat: {TUNE_WRITE_OBSERVATION_CAVEAT}."
                ),
            ))
        else:
            rows.append(_tune_write_row(
                ip=r.miner.ip,
                success=False,
                tune_write_state=TUNE_WRITE_STATE_COMMAND_FAILED,
                proof_scope=TUNE_WRITE_PROOF_TUNE_COMMAND_FAILED,
                operation="set",
                profile="custom",
                requested_frequency=freq or "",
                requested_voltage=voltage or "",
                needs_restart=False,
                detail=report.message or "Tune set rejected",
            ))

    _print_tune_write_rows(console, results, rows, fmt=fmt)


# ---------------------------------------------------------------------------
# tune profiles (local-only)
# ---------------------------------------------------------------------------


def run_list_profiles(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    model = args.model.lower()
    model_key = get_model_key(model)

    profiles = MODEL_PROFILES.get(model_key)
    use_cases = {
        "silent": "Home mining - minimal noise/heat (space heater mode)",
        "eco": "Efficient mining - good hashrate, lower power",
        "stock": "Factory defaults - standard operation",
        "turbo": "Maximum hashrate - increased power and heat (check cooling!)",
    }

    if fmt == "json":
        if not profiles:
            print(json.dumps({
                "model": model,
                "model_key": model_key,
                "profiles": [],
                "detail": f"No profiles available for model '{model}'",
            }, indent=2))
            return
        print(json.dumps({
            "model": model,
            "model_key": model_key,
            "profiles": [
                {
                    "profile": prof.value,
                    "frequency": settings["freq"],
                    "voltage": settings["voltage"],
                    "use_case": use_cases.get(prof.value, ""),
                }
                for prof, settings in profiles.items()
            ],
        }, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(
            out,
            fieldnames=["model_key", "profile", "frequency", "voltage", "use_case"],
        )
        writer.writeheader()
        if profiles:
            for prof, settings in profiles.items():
                writer.writerow({
                    "model_key": model_key,
                    "profile": prof.value,
                    "frequency": settings["freq"],
                    "voltage": settings["voltage"],
                    "use_case": use_cases.get(prof.value, ""),
                })
        print(out.getvalue().rstrip())
        return

    if not profiles:
        console.print(f"[red]No profiles available for model '{model}'[/red]")
        return
    table = Table(show_header=True, title=f"Tuning Profiles - {model_key.upper()}")
    table.add_column("Profile", width=12)
    table.add_column("Frequency")
    table.add_column("Voltage")
    table.add_column("Use Case")
    for profile, settings in profiles.items():
        table.add_row(
            profile.value,
            settings["freq"],
            settings["voltage"],
            use_cases.get(profile.value, ""),
        )
    console.print(table)
