# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent receipts`` — T3 qualification-receipts CLI (W9-D G1).

Two operator surfaces over the wave-8 receipts program:

- ``dcent receipts pack`` — the STANDALONE TESTER path: pure read-only
  HTTP GETs against one miner. Fetches ``/api/telemetry/consent``
  (feature probe + collect-consent check + the device receipt PUBLIC
  key) and ``/api/telemetry/export-pack`` (the device-signed evidence
  pack, collect-consent gated) and writes the pack to a local file.
  Nothing is sent anywhere: sharing the pack is your explicit human
  act. ``device_contact: get_only``.

- ``dcent receipts pull | export | pubkey`` — the FLEET OPERATOR path:
  wrappers around the Rust ``dcent-fleet-receipts`` binary
  (dcent-fleet-controller, ``cargo build -p dcent-fleet-controller
  --bin dcent-fleet-receipts``), which drives the controller library
  calls (``TelemetryIntake::pull_device`` — the call behind
  ``FleetController::pull_telemetry`` — and ``EvidencePack::export``)
  through the controller's EgressGuard choke point (loopback /
  operator subnet; the controller phones nothing but your fleet).

Privacy laws carried: consent is the tester's LOCAL act (never pushed);
packs are pid-keyed (no device identifiers); the operator seed enters
only via a file from your protected store and is never printed — only
public halves ever appear on stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from typing import Any

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

_DEFAULT_HTTP_TIMEOUT = 10.0
_DEFAULT_API_PORT = 8080
_RECEIPTS_BIN_ENV = "DCENT_FLEET_RECEIPTS_BIN"
_RECEIPTS_BIN_NAME = "dcent-fleet-receipts"

_CONSENT_PATH = "/api/telemetry/consent"
_EXPORT_PACK_PATH = "/api/telemetry/export-pack"


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the ``receipts`` top-level subcommand group."""
    parser = subparsers.add_parser(
        "receipts",
        help="T3 qualification receipts: pack (standalone) / pull+export (operator)",
        description=(
            "Operator/tester CLI for the opt-in qualification-receipts "
            "program. 'pack' is pure read-only HTTP against one miner "
            "(standalone tester). 'pull'/'export'/'pubkey' wrap the "
            "dcent-fleet-receipts controller binary. Nothing here "
            "transmits anything anywhere."
        ),
    )
    subs = parser.add_subparsers(dest="receipts_cmd", metavar="<subcommand>", required=True)

    pack = subs.add_parser(
        "pack",
        help="Export the device-signed evidence pack from one miner (GET-only)",
        description=(
            "Standalone-tester path: GET /api/telemetry/export-pack from "
            "the miner and save the signed pack locally. Requires "
            "collect-consent ON (the tester's local opt-in); "
            "transmit-consent is NOT required. device_contact: get_only."
        ),
    )
    pack.add_argument("miner_ip", help="Miner IP / hostname")
    pack.add_argument("--port", type=int, default=_DEFAULT_API_PORT,
                      help=f"dcentrald API port (default: {_DEFAULT_API_PORT})")
    pack.add_argument("--out", required=True,
                      help="Destination file for the evidence pack JSON")
    pack.add_argument("--pubkey-out",
                      help="Also write the device receipt PUBLIC key (64 hex) to this file")
    pack.add_argument("--timeout", type=float, default=_DEFAULT_HTTP_TIMEOUT,
                      help=f"Per-request HTTP timeout (default: {_DEFAULT_HTTP_TIMEOUT}s)")
    pack.add_argument("--json", dest="output_format", action="store_const",
                      const="json", default="table", help="Output as JSON")

    pull = subs.add_parser(
        "pull",
        help="Pull receipts from consented fleet devices (controller host)",
        description=(
            "Operator path: run 'dcent-fleet-receipts pull' — the "
            "controller-PULL collection into your durable pid-keyed "
            "intake journal. Devices without telemetry consent are "
            "skips, not errors."
        ),
    )
    _add_bin_args(pull)
    pull.add_argument("--root", required=True,
                      help="Controller state root (telemetry/ + enrollment-anchors.json)")
    pull.add_argument("--inventory",
                      help="Inventory JSONL (default: <root>/inventory.jsonl)")
    pull.add_argument("--subnet",
                      help="Widen DeviceApi egress to an operator-owned CIDR (default: loopback only)")
    pull.add_argument("--device", action="append", default=[],
                      help="Pull only this device id (repeatable)")
    pull.add_argument("--json", dest="output_format", action="store_const",
                      const="json", default="table", help="Output as JSON")

    export = subs.add_parser(
        "export",
        help="Export + sign the controller evidence pack (explicit human act)",
        description=(
            "Operator path: run 'dcent-fleet-receipts export' — signs "
            "the controller evidence pack with YOUR operator key. The "
            "pack is a local artifact; sending it to D-Central is your "
            "next human act outside any DCENT_OS component."
        ),
    )
    _add_bin_args(export)
    export.add_argument("--root", required=True,
                        help="Controller state root (telemetry/ + enrollment-anchors.json)")
    export.add_argument("--operator-key", required=True,
                        help="File holding the 32-byte operator seed as 64 hex chars (0600, from your protected store)")
    export.add_argument("--sku", action="append", default=[],
                        help="Board target to include (repeatable; empty = all)")
    export.add_argument("--out",
                        help="Evidence pack destination (default: <root>/evidence-pack.json)")
    export.add_argument("--json", dest="output_format", action="store_const",
                        const="json", default="table", help="Output as JSON")

    pubkey = subs.add_parser(
        "pubkey",
        help="Print the operator PUBLIC key (64 hex) from a seed file",
        description=(
            "Prints the public half of the operator key so the receiver "
            "can verify your packs. The seed itself is never printed."
        ),
    )
    _add_bin_args(pubkey)
    pubkey.add_argument("--operator-key", required=True,
                        help="File holding the 32-byte operator seed as 64 hex chars")

    parser.set_defaults(func=run)


def _add_bin_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--bin",
        help=(f"Path to the dcent-fleet-receipts binary (default: "
              f"${_RECEIPTS_BIN_ENV} env var, else '{_RECEIPTS_BIN_NAME}' on PATH)"),
    )


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> None:
    cmd = getattr(args, "receipts_cmd", None)
    if cmd == "pack":
        _run_pack(args)
    elif cmd == "pull":
        _run_wrapped(args, ["pull"])
    elif cmd == "export":
        _run_wrapped(args, ["export"])
    elif cmd == "pubkey":
        _run_wrapped(args, ["pubkey"])
    else:
        Console().print("[red]dcent receipts: missing subcommand[/red] (pack | pull | export | pubkey)")
        sys.exit(2)


# ---------------------------------------------------------------------------
# pack (standalone tester, GET-only)
# ---------------------------------------------------------------------------


def _fetch(url: str, timeout: float) -> tuple[int, Any, str]:
    """GET and return (status, parsed-json-or-None, raw-text)."""
    try:
        resp = httpx.get(url, timeout=timeout)
    except httpx.HTTPError as exc:
        return 0, None, str(exc)
    text = resp.text
    try:
        return resp.status_code, resp.json(), text
    except ValueError:
        return resp.status_code, None, text


def _run_pack(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    base = f"http://{args.miner_ip}:{args.port}"

    # Step 0/1: probe the consent route (always answers on an image that
    # carries the feature, regardless of switch state).
    status, consent, _text = _fetch(base + _CONSENT_PATH, args.timeout)
    if status == 0:
        _pack_fail(console, fmt, args, f"miner unreachable: {consent!r}", 2)
        return
    if status == 404:
        _pack_fail(console, fmt, args,
                   "404 on /api/telemetry/consent — this image predates the "
                   "qualification-receipts feature", 2)
        return
    if status != 200 or not isinstance(consent, dict):
        _pack_fail(console, fmt, args, f"consent route answered HTTP {status}", 2)
        return

    collect_enabled = bool(consent.get("collect_enabled"))
    pubkey = str(consent.get("device_receipt_pubkey") or "")
    error_field = str(consent.get("error") or "")
    if not collect_enabled:
        _pack_fail(console, fmt, args,
                   "collect-consent is OFF on this miner — the export-pack "
                   "route stays unexposed. Opt in first (Tester Guide §2, a "
                   "LOCAL config act); it cannot and must not be pushed.", 2)
        return
    if error_field:
        _pack_fail(console, fmt, args,
                   f"telemetry consent is in a refused state: {error_field}", 2)
        return

    # Step 2: fetch the device-signed pack (collect-consent gated).
    status, _payload, text = _fetch(base + _EXPORT_PACK_PATH, args.timeout)
    if status == 0:
        _pack_fail(console, fmt, args, f"miner unreachable during export-pack: {_payload!r}", 2)
        return
    if status != 200:
        _pack_fail(console, fmt, args,
                   f"export-pack answered HTTP {status} — the pack was not exported", 2)
        return

    try:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    except OSError as exc:
        _pack_fail(console, fmt, args, f"cannot write {args.out}: {exc}", 2)
        return

    if args.pubkey_out:
        try:
            with open(args.pubkey_out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(pubkey + "\n")
        except OSError as exc:
            _pack_fail(console, fmt, args, f"cannot write {args.pubkey_out}: {exc}", 2)
            return

    if fmt == "json":
        out = {
            "miner_ip": args.miner_ip,
            "device_contact": "get_only",
            "pack_path": args.out,
            "pack_bytes": len(text.encode("utf-8")),
            "device_receipt_pubkey": pubkey,
            "pubkey_path": args.pubkey_out or None,
            "collect_enabled": True,
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        sys.exit(0)

    table = Table(title="qualification receipts — device pack", show_header=False)
    table.add_column("field", style="bold")
    table.add_column("value")
    table.add_row("miner", args.miner_ip)
    table.add_row("pack", args.out)
    table.add_row("device receipt PUBLIC key", pubkey or "(not exposed by this image)")
    if args.pubkey_out:
        table.add_row("pubkey file", args.pubkey_out)
    console.print(table)
    console.print(
        Panel(
            "Read every row in the pack before sending it anywhere. Sharing\n"
            "it with D-Central is YOUR explicit human act (issue or email),\n"
            "including the PUBLIC key above — never key material.\n"
            "Receiver procedure: tools/trust/docs/TELEMETRY_RECEIVE_PROCEDURE.md",
            title="next steps",
            border_style="cyan",
        )
    )
    sys.exit(0)


def _pack_fail(console: Console, fmt: str, args: argparse.Namespace, message: str, code: int) -> None:
    if fmt == "json":
        sys.stdout.write(json.dumps({
            "miner_ip": getattr(args, "miner_ip", None),
            "device_contact": "get_only",
            "error": message,
        }, indent=2) + "\n")
    else:
        console.print(f"[red]dcent receipts pack:[/red] {message}")
    sys.exit(code)


# ---------------------------------------------------------------------------
# pull / export / pubkey (Rust binary wrappers)
# ---------------------------------------------------------------------------


def _resolve_bin(explicit: str | None) -> str:
    candidate = explicit or os.environ.get(_RECEIPTS_BIN_ENV) or _RECEIPTS_BIN_NAME
    if os.sep in candidate or (os.altsep and os.altsep in candidate):
        # An explicit path (--bin / env): use it as-is when it is a file.
        if os.path.isfile(candidate):
            return candidate
    else:
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    Console().print(
        f"[red]dcent receipts:[/red] '{candidate}' not found.\n"
        "Build the controller receipts CLI first:\n"
        "  cargo build -p dcent-fleet-controller --bin dcent-fleet-receipts\n"
        "(from the dcentrald workspace), or pass --bin / set "
        f"{_RECEIPTS_BIN_ENV}."
    )
    sys.exit(2)


def _run_wrapped(args: argparse.Namespace, argv_head: list[str]) -> None:
    binary = _resolve_bin(getattr(args, "bin", None))
    if argv_head[0] == "pubkey":
        argv = [binary, "pubkey", "--operator-key", args.operator_key]
    else:
        argv = [binary, *argv_head, "--root", args.root]
        if argv_head[0] == "pull":
            if getattr(args, "inventory", None):
                argv += ["--inventory", args.inventory]
            if getattr(args, "subnet", None):
                argv += ["--subnet", args.subnet]
            for device in getattr(args, "device", []) or []:
                argv += ["--device", device]
        else:  # export
            argv += ["--operator-key", args.operator_key]
            for sku in getattr(args, "sku", []) or []:
                argv += ["--sku", sku]
            if getattr(args, "out", None):
                argv += ["--out", args.out]

    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        Console().print(f"[red]dcent receipts {argv_head[0]}:[/red] timed out after 600s")
        sys.exit(1)
    except OSError as exc:
        Console().print(f"[red]dcent receipts {argv_head[0]}:[/red] cannot run {binary}: {exc}")
        sys.exit(2)

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)
