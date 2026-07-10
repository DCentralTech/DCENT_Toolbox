# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent pdu`` — Smart-PDU / Home-Assistant outlet-level power control.

The real AC cut that complements voltage tuning. Where ``dcent fan`` and
``dcent curtail`` reduce a miner's draw *through its own firmware*, a PDU
outlet-OFF physically cuts mains to the device — the strongest action the
toolbox can take. It is therefore treated as **destructive**: default
``--dry-run`` (no contact), ``--yes`` required to execute, clear "this
cuts AC to the device" messaging, and the proof-ladder truth vocabulary.

Four subcommands, each addressing one or more *configured outlets* by the
name they carry in ``~/.dcent/pdu.yaml`` (see ``core/pdu.py``):

- ``pdu status <outlet...>`` — read-only outlet state (on/off/unknown).
- ``pdu on <outlet...>``     — energise the outlet (restore AC).
- ``pdu off <outlet...>``    — cut AC (DESTRUCTIVE — device goes dark).
- ``pdu cycle <outlet...>``  — power-cycle (off→on; DESTRUCTIVE).
- ``pdu list``               — list configured outlets (secrets redacted).

Proof scope per op:
- ``not_target_contacted``   — ``--dry-run`` plan, no PDU contact.
- ``confirmation_required``  — JSON/CSV write without ``--yes``.
- ``outlet_command_accepted``— the PDU accepted the switch request. This
  is NOT a verified device-dark proof: ``verification_state`` is always
  ``not_attempted`` (we do not read the miner back to confirm it lost
  power). ``status`` reads the outlet's own reported state where the
  vendor exposes it.
- ``outlet_command_failed``  — PDU rejected / auth-denied / unsupported.
- ``pdu_unreachable``        — transport error (fail-closed: NOT assumed
  off/on).
"""

# proof-ladder-positive-test: skip — every operator-facing envelope row is built
# by _pdu_row(), which derives the canonical RALPH 9H proof_ladder_state from
# pdu_state and carries proof_scope inline; the static ±15-line positive scanner
# cannot see the helper-mapped ladder literal at the success=True call sites
# (the same helper pattern the grandfathered fan.py uses). The negative
# proof-vocab scanner still covers this module for banned overclaim phrases.

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys

import httpx
from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
)
from dcent_toolbox.core.pdu import (
    PDU_STATUS_AUTH_DENIED,
    PDU_STATUS_SUCCESS,
    PDU_STATUS_UNREACHABLE,
    PDU_STATUS_UNSUPPORTED,
    POWER_UNKNOWN,
    PduConfig,
    PduResult,
    UnknownVendorError,
    get_driver,
    load_pdu_configs,
)

# ── FSM / proof-ladder vocabulary ──────────────────────────────────────────
PDU_STATE_DRY_RUN_READY = "dry_run_ready"
PDU_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
PDU_STATE_COMMAND_ACCEPTED = "command_accepted"
PDU_STATE_COMMAND_FAILED = "command_failed"
PDU_STATE_UNREACHABLE = "unreachable"
PDU_STATE_CONFIG_ERROR = "config_error"

PDU_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
PDU_PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
PDU_PROOF_OUTLET_COMMAND_ACCEPTED = "outlet_command_accepted"
PDU_PROOF_OUTLET_OBSERVED_STATE = "outlet_observed_state"
PDU_PROOF_OUTLET_COMMAND_FAILED = "outlet_command_failed"
PDU_PROOF_PDU_UNREACHABLE = "pdu_unreachable"
PDU_PROOF_CONFIG_ERROR = "config_error"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

# Map an FSM state to the canonical RALPH 9H proof-ladder rung so no
# consumer reading `proof_ladder_state` ever sees the per-command token.
_CANONICAL_LADDER_BY_FSM = {
    PDU_STATE_DRY_RUN_READY: "dry_run_ready",
    PDU_STATE_CONFIRMATION_REQUIRED: "confirmation_required",
    PDU_STATE_COMMAND_ACCEPTED: "execution_attempted_only",
    PDU_STATE_COMMAND_FAILED: "execution_attempted_only",
    PDU_STATE_UNREACHABLE: "execution_attempted_only",
    PDU_STATE_CONFIG_ERROR: "local_artifact_only",
}

# Operations that physically cut / interrupt AC to the attached device.
_DESTRUCTIVE_OPS = frozenset({"off", "cycle"})

_AC_CUT_WARNING = (
    "This switches a PHYSICAL power outlet. `off` and `cycle` CUT MAINS AC "
    "to whatever is plugged in — the device goes fully dark (not just "
    "curtailed). Anything mid-write (NAND flash, firmware install) can be "
    "corrupted by a hard power cut. For miners, cut hash power before pulling "
    "AC where possible."
)

_FIELDNAMES = (
    "name",
    "success",
    "pdu_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "operation",
    "vendor",
    "host",
    "outlet",
    "power_state",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "pdu",
        help="Smart-PDU / Home-Assistant outlet power control (real AC cut)",
        description=(
            "Switch physical power outlets via Shelly / Tasmota / Synaccess "
            "(SynLink) / Home-Assistant / SNMP rack-PDU (APDU MIB). `off` and "
            "`cycle` CUT MAINS AC and "
            "are destructive: --dry-run is the default, --yes is required to "
            "execute, and JSON/CSV writes without --yes fail closed with "
            "confirmation_required. Outlets are configured in ~/.dcent/pdu.yaml "
            "and addressed by name; secrets (HA token, vendor passwords) are "
            "redacted in all output. verification_state is always "
            "not_attempted: the PDU accepting a switch is NOT proof the miner "
            "lost power."
        ),
    )
    sub = p.add_subparsers(dest="pdu_action", help="PDU action")

    list_p = sub.add_parser("list", help="List configured PDU outlets (secrets redacted)")
    list_p.set_defaults(func=run_list)

    status_p = sub.add_parser("status", help="Read outlet power state (read-only)")
    status_p.add_argument("outlets", nargs="+", help="Configured outlet name(s)")
    status_p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show plan only; do not contact the PDU",
    )
    status_p.set_defaults(func=run_status)

    on_p = sub.add_parser("on", help="Turn the outlet ON (restore AC)")
    on_p.add_argument("outlets", nargs="+", help="Configured outlet name(s)")
    on_p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show plan only; do not switch the outlet",
    )
    on_p.set_defaults(func=run_on)

    off_p = sub.add_parser("off", help="Turn the outlet OFF (CUTS AC — destructive)")
    off_p.add_argument("outlets", nargs="+", help="Configured outlet name(s)")
    off_p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show plan only; do not switch the outlet",
    )
    off_p.set_defaults(func=run_off)

    cycle_p = sub.add_parser("cycle", help="Power-cycle the outlet (off->on — destructive)")
    cycle_p.add_argument("outlets", nargs="+", help="Configured outlet name(s)")
    cycle_p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show plan only; do not switch the outlet",
    )
    cycle_p.set_defaults(func=run_cycle)

    def _no_subcommand(_args: argparse.Namespace) -> None:
        # Standardized group-command contract: no subcommand -> print the
        # group help and exit 2 (usage error), matching `dcent asic`.
        p.print_help(sys.stderr)
        sys.exit(2)

    p.set_defaults(func=_no_subcommand)


# ---------------------------------------------------------------------------
# Row + emit helpers
# ---------------------------------------------------------------------------


def _row(
    *,
    name: str,
    success: bool,
    pdu_state: str,
    proof_scope: str,
    operation: str,
    config: PduConfig | None,
    power_state: str,
    detail: str,
) -> dict[str, object]:
    return {
        "name": name,
        "success": success,
        "pdu_state": pdu_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": _CANONICAL_LADDER_BY_FSM.get(pdu_state, "local_artifact_only"),
        "proof_scope": proof_scope,
        "operation": operation,
        "vendor": config.vendor if config else "",
        "host": config.host if config else "",
        "outlet": config.outlet if config else "",
        "power_state": power_state,
        "detail": detail,
    }


def _emit_rows(rows: list[dict[str, object]], fmt: str, console: Console) -> None:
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
        state = row["pdu_state"]
        if state == PDU_STATE_COMMAND_ACCEPTED:
            console.print(f"  [green]{row['name']}: {row['detail']}[/green]")
        elif state in (PDU_STATE_DRY_RUN_READY, PDU_STATE_CONFIRMATION_REQUIRED):
            console.print(f"  {row['name']}: [yellow]{state}[/yellow] - {row['detail']}")
        else:
            console.print(f"  [red]{row['name']}: {row['detail']}[/red]")


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _resolve_outlets(
    args: argparse.Namespace,
    fmt: str,
    console: Console,
) -> tuple[list[tuple[str, PduConfig | None, str | None]], dict[str, PduConfig]] | None:
    """Resolve requested outlet names against ~/.dcent/pdu.yaml.

    Returns ``(resolved, configs)`` where ``resolved`` is a list of
    ``(name, config_or_None, error_or_None)`` preserving CLI order, or
    ``None`` after emitting a config-load-error envelope (which is fatal
    for the whole invocation).
    """
    try:
        configs = load_pdu_configs()
    except Exception as exc:
        rows = [_row(
            name="<config>",
            success=False,
            pdu_state=PDU_STATE_CONFIG_ERROR,
            proof_scope=PDU_PROOF_CONFIG_ERROR,
            operation=getattr(args, "pdu_action", ""),
            config=None,
            power_state=POWER_UNKNOWN,
            detail=(
                f"Failed to load ~/.dcent/pdu.yaml: {exc}. No PDU contact. "
                "Fix the config file before retrying."
            ),
        )]
        _emit_rows(rows, fmt, console)
        return None

    names = getattr(args, "outlets", []) or []
    resolved: list[tuple[str, PduConfig | None, str | None]] = []
    for name in names:
        cfg = configs.get(name)
        if cfg is None:
            known = ", ".join(sorted(configs)) or "<none configured>"
            resolved.append((
                name,
                None,
                f"No outlet named '{name}' in ~/.dcent/pdu.yaml (known: {known}).",
            ))
        else:
            resolved.append((name, cfg, None))
    return resolved, configs


# ---------------------------------------------------------------------------
# pdu list
# ---------------------------------------------------------------------------


def run_list(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    try:
        configs = load_pdu_configs()
    except Exception as exc:
        if fmt == "json":
            print(json.dumps({"error": f"failed to load pdu.yaml: {exc}", "pdus": []}, indent=2))
            return
        console.print(f"[red]Failed to load ~/.dcent/pdu.yaml: {exc}[/red]")
        return

    redacted = [cfg.to_redacted_dict() for cfg in configs.values()]
    if fmt == "json":
        print(json.dumps({"pdus": redacted}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        fields = ("name", "vendor", "host", "outlet", "username", "password",
                  "token", "community", "write_community", "generation",
                  "scheme", "device_label")
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        writer.writerows(redacted)
        print(out.getvalue().rstrip())
        return

    if not redacted:
        console.print(
            "[yellow]No PDU outlets configured.[/yellow] Add them to "
            "~/.dcent/pdu.yaml (see `dcent pdu --help`)."
        )
        return
    table = Table(show_header=True, title="Configured PDU Outlets (secrets redacted)")
    table.add_column("Name")
    table.add_column("Vendor")
    table.add_column("Host")
    table.add_column("Outlet")
    table.add_column("Auth")
    table.add_column("Device")
    for cfg in redacted:
        if cfg["token"] != "<unset>":
            auth = cfg["token"]
        elif cfg["password"] != "<unset>":
            auth = cfg["password"]
        elif cfg.get("write_community", "<unset>") != "<unset>":
            auth = cfg["write_community"]
        else:
            auth = cfg.get("community", "<unset>")
        table.add_row(
            str(cfg["name"]), str(cfg["vendor"]), str(cfg["host"]),
            str(cfg["outlet"]), str(auth), str(cfg["device_label"]),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# pdu status (read-only)
# ---------------------------------------------------------------------------


def run_status(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    res = _resolve_outlets(args, fmt, console)
    if res is None:
        return
    resolved, _ = res
    if not resolved:
        _empty_envelope(fmt)
        return

    if dry_run:
        rows = []
        for name, cfg, err in resolved:
            if err:
                rows.append(_row(
                    name=name, success=False, pdu_state=PDU_STATE_CONFIG_ERROR,
                    proof_scope=PDU_PROOF_CONFIG_ERROR, operation="status",
                    config=None, power_state=POWER_UNKNOWN, detail=err,
                ))
                continue
            rows.append(_row(
                name=name, success=True, pdu_state=PDU_STATE_DRY_RUN_READY,
                proof_scope=PDU_PROOF_NOT_TARGET_CONTACTED, operation="status",
                config=cfg, power_state=POWER_UNKNOWN,
                detail=(
                    f"Plan only; would read outlet state from {cfg.vendor} "
                    f"@ {cfg.host} (outlet {cfg.outlet}). No PDU contact."
                ),
            ))
        _emit_rows(rows, fmt, console)
        return

    timeout = getattr(args, "timeout", 10.0)
    rows = asyncio.run(_run_op(resolved, "status", timeout=timeout))
    _emit_rows(rows, fmt, console)


# ---------------------------------------------------------------------------
# pdu on / off / cycle (write paths)
# ---------------------------------------------------------------------------


def _run_write(args: argparse.Namespace, operation: str) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)
    destructive = operation in _DESTRUCTIVE_OPS

    res = _resolve_outlets(args, fmt, console)
    if res is None:
        return
    resolved, _ = res
    if not resolved:
        _empty_envelope(fmt)
        return

    if dry_run:
        rows = []
        for name, cfg, err in resolved:
            if err:
                rows.append(_row(
                    name=name, success=False, pdu_state=PDU_STATE_CONFIG_ERROR,
                    proof_scope=PDU_PROOF_CONFIG_ERROR, operation=operation,
                    config=None, power_state=POWER_UNKNOWN, detail=err,
                ))
                continue
            verb = {
                "on": "energise (restore AC to)",
                "off": "CUT AC to",
                "cycle": "power-cycle (off then on)",
            }[operation]
            note = f" {_AC_CUT_WARNING}" if destructive else ""
            rows.append(_row(
                name=name, success=True, pdu_state=PDU_STATE_DRY_RUN_READY,
                proof_scope=PDU_PROOF_NOT_TARGET_CONTACTED, operation=operation,
                config=cfg, power_state=POWER_UNKNOWN,
                detail=(
                    f"Plan only; would {verb} outlet '{name}' "
                    f"({cfg.vendor} @ {cfg.host}, outlet {cfg.outlet}). "
                    f"No PDU contact.{note}"
                ),
            ))
        _emit_rows(rows, fmt, console)
        return

    gate = confirmation_gate(
        args,
        action=(
            f"PDU {operation.upper()} on {len(resolved)} outlet(s): "
            f"{', '.join(n for n, _, _ in resolved)}"
        ),
        warning=_AC_CUT_WARNING if destructive else (
            "This switches a physical power outlet."
        ),
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        rows = [
            _row(
                name=name, success=False,
                pdu_state=PDU_STATE_CONFIRMATION_REQUIRED,
                proof_scope=PDU_PROOF_CONFIRMATION_REQUIRED, operation=operation,
                config=cfg, power_state=POWER_UNKNOWN,
                detail=(
                    f"PDU {operation} requires --yes after reviewing the "
                    "dry-run plan. No PDU contact, no outlet switch."
                ),
            )
            for name, cfg, _err in resolved
        ]
        _emit_rows(rows, fmt, console)
        return
    if gate == CONFIRM_CANCELLED:
        return

    timeout = getattr(args, "timeout", 10.0)
    rows = asyncio.run(_run_op(resolved, operation, timeout=timeout))
    _emit_rows(rows, fmt, console)


def run_on(args: argparse.Namespace) -> None:
    _run_write(args, "on")


def run_off(args: argparse.Namespace) -> None:
    _run_write(args, "off")


def run_cycle(args: argparse.Namespace) -> None:
    _run_write(args, "cycle")


# ---------------------------------------------------------------------------
# Async execution against the drivers
# ---------------------------------------------------------------------------


def _result_to_row(name: str, cfg: PduConfig, operation: str, result: PduResult) -> dict[str, object]:
    if result.status == PDU_STATUS_SUCCESS:
        pdu_state = PDU_STATE_COMMAND_ACCEPTED
        if operation == "status":
            proof_scope = PDU_PROOF_OUTLET_OBSERVED_STATE
            detail = result.detail or f"outlet state: {result.power_state}"
        else:
            proof_scope = PDU_PROOF_OUTLET_COMMAND_ACCEPTED
            detail = (
                f"{result.detail}. PDU accepted the switch; the miner is NOT "
                "read back to confirm it lost/gained power (verification "
                "not_attempted)."
            )
        return _row(
            name=name, success=True, pdu_state=pdu_state, proof_scope=proof_scope,
            operation=operation, config=cfg, power_state=result.power_state,
            detail=detail,
        )
    if result.status == PDU_STATUS_UNREACHABLE:
        return _row(
            name=name, success=False, pdu_state=PDU_STATE_UNREACHABLE,
            proof_scope=PDU_PROOF_PDU_UNREACHABLE, operation=operation, config=cfg,
            power_state=POWER_UNKNOWN,
            detail=(
                f"{result.detail}. Fail-closed: outlet state is UNKNOWN, not "
                "assumed on/off."
            ),
        )
    # auth-denied / unsupported / error all map to command_failed.
    reason = {
        PDU_STATUS_AUTH_DENIED: "authentication denied",
        PDU_STATUS_UNSUPPORTED: "operation/endpoint unsupported by this PDU",
    }.get(result.status, "PDU rejected the request")
    return _row(
        name=name, success=False, pdu_state=PDU_STATE_COMMAND_FAILED,
        proof_scope=PDU_PROOF_OUTLET_COMMAND_FAILED, operation=operation, config=cfg,
        power_state=result.power_state,
        detail=f"{reason}: {result.detail}",
    )


async def _run_op(
    resolved: list[tuple[str, PduConfig | None, str | None]],
    operation: str,
    *,
    timeout: float,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    async with httpx.AsyncClient(timeout=timeout) as client:
        for name, cfg, err in resolved:
            if err or cfg is None:
                rows.append(_row(
                    name=name, success=False, pdu_state=PDU_STATE_CONFIG_ERROR,
                    proof_scope=PDU_PROOF_CONFIG_ERROR, operation=operation,
                    config=cfg, power_state=POWER_UNKNOWN,
                    detail=err or "no config for outlet",
                ))
                continue
            try:
                driver = get_driver(cfg)
            except UnknownVendorError as exc:
                rows.append(_row(
                    name=name, success=False, pdu_state=PDU_STATE_CONFIG_ERROR,
                    proof_scope=PDU_PROOF_CONFIG_ERROR, operation=operation,
                    config=cfg, power_state=POWER_UNKNOWN, detail=str(exc),
                ))
                continue
            method = getattr(driver, operation)
            try:
                result = await method(client)
            except Exception as exc:  # defensive — drivers fail-close internally
                rows.append(_row(
                    name=name, success=False, pdu_state=PDU_STATE_UNREACHABLE,
                    proof_scope=PDU_PROOF_PDU_UNREACHABLE, operation=operation,
                    config=cfg, power_state=POWER_UNKNOWN,
                    detail=f"driver raised {type(exc).__name__}: {exc}",
                ))
                continue
            rows.append(_result_to_row(name, cfg, operation, result))
    return rows
