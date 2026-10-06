# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""``dcent revert`` — standing stock-restore command.

The standing sibling of ``dcent install``: restore stock firmware on a
unit D-Central's toolbox installed onto. Today ONE real restore executor
is wired end to end — the beta-journey stock restore
(:func:`dcent_toolbox.core.beta_journey.step_restore` ->
``core.am2_stock_restore.execute_am2_stock8_restore``), which rebinds the
exact unit's own install session, its verified full-NAND backup and its
signed capsule. It is reachable here with ``--workspace``:

    dcent revert <ip> --workspace <first-light-journey> --known-hosts <pinned>

For any other invocation the command refuses with the documented gap:
bare-IP vendor-restore executors for other controllers (Amlogic,
CVitek, BeagleBone) are NOT built. What does exist and where:

* ``dcent recovery stock …`` — the am1-s9 exact saved-stock SSH restore
  transaction (``cli/stock_revert.py``). This is the am1-s9 first-light
  leg's stock-restore path (that leg keeps no full-NAND journey backup).
* ``dcent install <ip> --revert-to-stock`` — evidence-backed revert
  triggers for custom-firmware sources (BraiinsOS / VNish / LuxOS /
  DCENT_OS).

PREREQUISITE (RedInstall F2): the wired AM2 journey restore executes
ONLY in the unit's RAM recovery boot — power-cycle the unit into its
recovery image FIRST (the same recovery boot the install stage set up:
``/proc/cmdline`` shows ``root=/dev/ram0`` and no ``ubi.mtd=`` entry).
A natively-running unit refuses fail-closed with the
``restore_recovery_boot_required`` remedy naming exactly that.

This command never fakes success: no executor means a fail-closed,
no-contact refusal that names the real alternatives.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.cli.commands.firstlight import (
    build_transport,
    refuse_evidence_gap_target,
    refuse_xil25_protected_mac,
    refuse_xil25_protected_target,
)
from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
)
from dcent_toolbox.core import beta_journey as journey

ENVELOPE_SCHEMA = "dcent-toolbox.revert.v1"

#: Honest, documented executor gap for bare-IP invocations. Kept in one
#: place so the refusal, the help text and the report cannot drift apart.
NO_EXECUTOR_GAP = (
    "No bare-IP stock-restore executor is wired in this toolbox build. "
    "Standing alternatives: (1) journey restore for an installed unit — "
    "dcent revert <ip> --workspace <first-light-journey> --known-hosts "
    "<pinned-hosts> (AM2 stock8 executor; restores the exact unit from "
    "its own verified full-NAND backup — the unit must FIRST be booted "
    "into its RAM recovery image, root=/dev/ram0 with no ubi.mtd= entry); "
    "(2) dcent recovery stock … (am1-s9 exact saved-stock SSH restore "
    "transaction — the am1-s9 first-light leg's restore path, since that "
    "leg keeps no full-NAND journey backup); (3) dcent install <ip> "
    "--revert-to-stock (evidence-backed revert triggers for BraiinsOS / "
    "VNish / LuxOS / DCENT_OS sources). Vendor stock-window restore "
    "executors for other controllers (Amlogic, CVitek, BeagleBone) are "
    "not built; this command refuses rather than fake success."
)

#: The am1-s9 first-light leg's honest restore gap: the journey restore
#: executor is the AM2 stock8 one (it rebinds an AM2 install session and
#: full-NAND backup); the am1-s9 network leg has neither, by design.
AM1_S9_RESTORE_GAP = (
    "This journey workspace belongs to the am1-s9 network leg, which keeps "
    "no full-NAND backup and no AM2 install session — the wired journey "
    "restore executor cannot serve it. Stock restore for this unit is the "
    "standing exact saved-stock transaction: dcent recovery stock "
    "source-import-s9 --host <ip> … (prepare, then execute under --yes)."
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "revert",
        help="Restore stock firmware on an installed unit (journey restore; honest gap elsewhere)",
        description=(
            "Standing stock-restore sibling of `dcent install`. With "
            "--workspace, runs the beta-journey stock restore: the exact "
            "unit is restored from ITS OWN verified full-NAND backup "
            "(install session, backup and signed capsule are rebound and "
            "identity-checked; any mismatch refuses). PREREQUISITE "
            "(RedInstall F2): the restore executes ONLY in the unit's RAM "
            "recovery boot — power-cycle the unit into its recovery image "
            "FIRST (the same recovery boot the install stage set up: "
            "/proc/cmdline shows root=/dev/ram0 and no ubi.mtd= entry); a "
            "natively-running unit refuses fail-closed with the "
            "restore_recovery_boot_required remedy. Without a journey "
            "workspace the command fails closed and names the real "
            "alternatives — it never simulates a restore. SCOPE: the ONLY "
            "wired executor is the AM2 stock8 journey restore; an am1-s9 "
            "first-light workspace refuses with the standing `dcent recovery "
            "stock` alternative (that leg keeps no full-NAND journey backup). "
            "Never contacts the miner before one explicit confirmation; "
            "JSON/CSV callers need --yes like every destructive dcent "
            "command. No step reboots the miner."
        ),
    )
    p.add_argument(
        "ip",
        nargs="?",
        help="The one exact miner IP (must match the unit recorded in the journey workspace)",
    )
    p.add_argument(
        "--workspace",
        metavar="DIR",
        help=(
            "First-light/beta-journey workspace holding this unit's install "
            "session, verified full-NAND backup/ and signed capsule"
        ),
    )
    p.add_argument(
        "--known-hosts",
        metavar="PATH",
        dest="known_hosts",
        help="Operator-pinned SSH known_hosts file for this unit",
    )
    p.add_argument("--username", default="root", help="SSH username (default: root)")
    p.add_argument(
        "--identity-file",
        metavar="KEY",
        dest="identity_file",
        help="SSH private key (the per-install recovery client key works here)",
    )
    p.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Confirm the persistent stock restore (rewrites the stock firmware windows)",
    )
    p.set_defaults(func=run)


def _envelope() -> dict:
    return {
        "schema": ENVELOPE_SCHEMA,
        "command": "revert",
        "state": "not_started",
        "proof_scope": "not_target_contacted",
        "device_contact": "none",
        "consent": "not_granted",
        "journey_id": "",
        "target": "",
        "steps": {},
        "next_action": "",
    }


def _emit_json(envelope: dict) -> None:
    print(json.dumps(envelope, indent=2))


def _emit_csv(envelope: dict) -> None:
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=("command", "state", "proof_scope", "device_contact", "detail"),
    )
    writer.writeheader()
    error = envelope.get("error") or {}
    writer.writerow(
        {
            "command": envelope["command"],
            "state": envelope["state"],
            "proof_scope": envelope["proof_scope"],
            "device_contact": envelope["device_contact"],
            "detail": (
                f"{error.get('mode', '')}: {error.get('remedy', '')}"
                if error
                else envelope.get("next_action", "")
            ),
        }
    )
    print(output.getvalue(), end="")


def _print_summary(console: Console, envelope: dict) -> None:
    error = envelope.get("error") or {}
    if error:
        console.print(f"[red]refused — {error.get('mode')}[/red]")
        console.print(f"  remedy: {error.get('remedy', '')}", markup=False)
    elif envelope["state"] == "ok":
        console.print("[bold green]Stock restored from the journey backup.[/bold green]")
        console.print(
            "  power-cycle the miner to boot the restored stock firmware "
            "(the toolbox never reboots it)."
        )
    if envelope.get("steps"):
        console.print(
            "  steps: "
            + " ".join(f"{name}={state}" for name, state in envelope["steps"].items())
        )
    if envelope.get("next_action"):
        console.print(f"  next: {envelope['next_action']}", markup=False)


def _emit(args: argparse.Namespace, console: Console, envelope: dict) -> None:
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        _emit_json(envelope)
    elif fmt == "csv":
        _emit_csv(envelope)
    else:
        _print_summary(console, envelope)


def _preflight_record(args: argparse.Namespace) -> dict:
    """Offline: load the journey record and check restore is admissible."""
    if getattr(args, "workspace", None):
        record = journey.load_journey(Path(args.workspace))
    else:
        raise journey.BetaJourneyError("no_restore_executor", NO_EXECUTOR_GAP)
    if record.get("family") == "am1":
        # The journey restore executor is the AM2 stock8 one; the am1-s9
        # network leg has no full-NAND backup / install session to rebind.
        raise journey.BetaJourneyError("no_restore_executor", AM1_S9_RESTORE_GAP)
    steps = record.get("steps", {})
    # Blind-critic F1 follow-up (2026-09-15): refuse the protected XIL25
    # unit from its recorded detect MAC on every invocation, not only at
    # detect time.
    refuse_xil25_protected_mac(steps.get("detect", {}).get("mac"))
    for required in ("install", "observe"):
        if steps.get(required, {}).get("state") != "ok":
            raise journey.BetaJourneyError(
                "out_of_order",
                f"stock restore rebinds this journey's install session and "
                f"backup; step '{required}' must be complete first "
                f"(finish the first-light journey for this unit)",
            )
    return record


def run(args: argparse.Namespace) -> int:
    console = Console()
    envelope = _envelope()
    record = None
    # build_transport() reads the unified `host` attribute; the revert
    # positional is spelled `ip`.
    args.host = getattr(args, "ip", None) or getattr(args, "host", None)
    try:
        # RedInstall F1: same front gates as `dcent install` and firstlight.
        refuse_evidence_gap_target(args.host)
        refuse_xil25_protected_target(args.host)
        record = _preflight_record(args)
        envelope["journey_id"] = record.get("journey_id", "")
        envelope["target"] = record.get("target", "")
        envelope["steps"] = {
            name: record.get("steps", {}).get(name, {}).get("state", "not_run")
            for name in ("detect", "fetch", "backup", "install", "reconnect", "observe")
        }
        paths = record.get("paths", {})
        if getattr(args, "output_format", "table") == "table":
            console.print(
                f"[bold]Stock restore plan — {record.get('model_display', '')} "
                f"[{record.get('target', '')}][/bold]"
            )
            console.print(f"  workspace:    {args.workspace}")
            console.print(f"  backup:       {paths.get('backup', '')} (verified full stock NAND)")
            console.print(f"  restore txn:  {paths.get('restore_session', '')}")
            console.print(
                f"  host:         {getattr(args, 'ip', '') or '<ip>'} "
                "(identity re-checked against the install session before any write)"
            )
            console.print(
                "  prerequisite: unit booted into its RAM recovery image "
                "(root=/dev/ram0, no ubi.mtd=) — a native boot refuses"
            )
            console.print(
                "[yellow]This rewrites the stock firmware windows from this "
                "journey's backup. No step reboots the miner.[/yellow]"
            )
        gate = confirmation_gate(
            args,
            action=(
                "Stock restore: rewrite the stock firmware windows on "
                f"{record.get('model_display', '')} from this journey's backup"
            ),
            warning=(
                "Persistent NAND write. PREREQUISITE: the unit must be booted "
                "into its RAM recovery image (root=/dev/ram0, no ubi.mtd= — "
                "power-cycle it into the recovery boot first; a native boot "
                "refuses fail-closed). The unit identity, backup and capsule "
                "are rebound and re-verified; a mismatch refuses before any "
                "write. Power-cycle afterwards to boot stock."
            ),
            console=console,
        )
        if gate == CONFIRM_NEEDS_CONFIRMATION:
            envelope["state"] = "confirmation_required"
            envelope["next_action"] = (
                "Review the restore plan, then re-run with --yes. Nothing "
                "contacted the miner."
            )
            _emit(args, console, envelope)
            return 0
        if gate == CONFIRM_CANCELLED:
            envelope["state"] = "cancelled"
            envelope["next_action"] = "Consent declined; nothing contacted the miner."
            _emit(args, console, envelope)
            return 0
        envelope["consent"] = (
            "granted_via_yes" if getattr(args, "yes", False) else "granted_interactive"
        )

        if not getattr(args, "known_hosts", None):
            raise journey.BetaJourneyError(
                "known_hosts_missing", "--known-hosts PATH for the exact unit"
            )
        transport = build_transport(args, record)
        envelope["device_contact"] = "ssh_root_pinned"
        envelope["proof_scope"] = "execution_attempted_only"

        record = journey.step_restore(record, transport, confirm=True)
        restore = record.get("steps", {}).get("restore", {})
        envelope["steps"]["restore"] = "ok"
        envelope["state"] = "ok"
        envelope["next_action"] = (
            f"Restored windows: {restore.get('verified_windows')}. Power-cycle "
            "the miner to boot stock; keep the workspace for the record."
        )
        _emit(args, console, envelope)
        return 0
    except journey.BetaJourneyError as refused:
        envelope["state"] = "refused"
        envelope["error"] = {
            "mode": refused.mode,
            "remedy": refused.remedy or str(refused),
            "message": str(refused),
        }
        envelope["next_action"] = refused.remedy or str(refused)
        _emit(args, console, envelope)
        return 1
