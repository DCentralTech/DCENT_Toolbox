# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent uart — UART rescue / advanced flashing (Developer Preview, default-OFF).

The third install-method group. A user buys a D-Central USB-to-UART cable, plugs
it in, and the Toolbox: discovers the serial device, identifies the board,
selects + verifies the signed artifact, and guides the boot-mode/reset steps.
It is **advanced / recovery only** — the honest classification for every board is
Developer Preview at best (see
src/dcent_toolbox/core/install_methods.py).

Subcommands
-----------
* ``uart list-ports``        — enumerate serial ports; flag USB-to-UART adapters
                               (read-only; no port is opened).
* ``uart identify``          — report the expected U-Boot pinout/terminal for a
                               ``--board`` target, or classify a captured banner
                               with ``--from-banner`` (read-only, no hardware).
* ``uart plan --board T``    — build the full non-destructive U-Boot console plan
                               (wiring + terminal + safe sequences). Dry-run.
* ``uart flash --board T -f`` — evaluate the SAME write gates as network install
                               (valid Ed25519 signature + board match +
                               restore-verified backup proof + not an
                               evidence-gap target). **Stops at the
                               live-execution boundary** — it never opens a port
                               or writes NAND in this build; the live drive is
                               operator-gated behind the documented runbook.

Hard guarantees (do not regress)
--------------------------------
* Read/plan subcommands contact NO serial port and need no pyserial (a canned
  banner or ``--board`` drives them). ``list-ports`` degrades cleanly when
  pyserial is absent.
* ``flash`` is fail-closed: any missing/invalid signature, board mismatch,
  absent restore-verified proof, or evidence-gap target → ``state=blocked``.
* Never claims a live flash happened — the strongest state this command emits is
  ``confirmation_required`` with ``execution_state=not_started``.
* JSON/CSV paths emit no banners/FX/color.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core import install_methods, serial_discovery
from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS
from dcent_toolbox.core.install_methods import InstallMethod, MethodClass


# ── proof-ladder / envelope vocabulary (shared with install/recover) ─────────
STATE_DRY_RUN_READY = "dry_run_ready"
STATE_CONFIRMATION_REQUIRED = "confirmation_required"
STATE_BLOCKED = "blocked"
EXEC_NOT_STARTED = "not_started"

CLASSIFICATION_BANNER = (
    "UART rescue is an ADVANCED / RECOVERY-ONLY path (Developer Preview). "
    "It uses a D-Central USB-to-UART cable + the resident U-Boot console. "
    "Prefer network install (dcent install) or an SD card first."
)


def _out_format(args: argparse.Namespace) -> str:
    """Resolve the effective output format (local flag beats global)."""
    local = getattr(args, "uart_format", None)
    if local:
        return local
    return getattr(args, "output_format", "table") or "table"


def _emit(args: argparse.Namespace, payload: dict, table_fn) -> None:
    """Emit ``payload`` as json/csv or render via ``table_fn`` (a Console)."""
    fmt = _out_format(args)
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    if fmt == "csv":
        table_fn(None, payload, as_csv=True)
        return
    table_fn(Console(), payload, as_csv=False)


# ── uart list-ports ──────────────────────────────────────────────────────────
def run_list_ports(args: argparse.Namespace) -> int:
    timeout = getattr(args, "wait_for_adapter", None)
    status = 0
    if timeout is None:
        payload = serial_discovery.discover().to_dict()
    else:
        try:
            attached = serial_discovery.wait_for_new_adapters(timeout)
        except (RuntimeError, ValueError) as error:
            payload = {"ports": [], "state": "unavailable", "summary": str(error)}
            status = 2
        else:
            result = serial_discovery.SerialDiscoveryResult(attached, attached, True)
            payload = result.to_dict()
            payload["state"] = "adapter_attached" if attached else "timed_out"
            if attached:
                names = ", ".join(port.device for port in attached)
                payload["summary"] = f"New USB-to-UART adapter ports: {names}"
            else:
                payload["summary"] = "No new USB-to-UART adapter appeared before the timeout."
                status = 1
    payload["classification"] = "Developer Preview"

    def render(console, data, as_csv=False):
        if as_csv:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["device", "vid_pid", "cable_label", "dcentral_cable"])
            for p in data["ports"]:
                w.writerow([
                    p["device"], p["vid_pid"] or "", p["cable_label"] or "",
                    p["is_dcentral_cable"],
                ])
            sys.stdout.write(buf.getvalue())
            if status:
                print(data["summary"], file=sys.stderr)
            return
        console.print(data["summary"], style="bold", markup=False)
        if not data["ports"]:
            return
        t = Table(title="Serial ports")
        t.add_column("Device")
        t.add_column("VID:PID")
        t.add_column("Adapter")
        t.add_column("Label")
        for p in data["ports"]:
            adapter = "cable" if p["is_dcentral_cable"] else (
                "yes" if p["is_usb_uart_bridge"] else "—")
            t.add_row(p["device"], p["vid_pid"] or "—", adapter,
                      p["cable_label"] or "")
        console.print(t)

    _emit(args, payload, render)
    return status


# ── uart identify ────────────────────────────────────────────────────────────
def _classify_banner(text: str) -> dict:
    """Classify a captured U-Boot banner into a board class (read-only)."""
    from dcent_toolbox.locked_install.uboot_console import (
        UartBoardClass,
        build_terminal_spec,
        detect_uboot_prompt,
    )
    low = text.lower()
    board_class: Optional[str] = None
    # Cheap keyword heuristic over the banner; never guesses on no evidence.
    if "am335x" in low or "beaglebone" in low or "sitara" in low:
        board_class = UartBoardClass.AM335X_BB18.value
    elif "zynq" in low and ("s17" in low or "t17" in low):
        board_class = UartBoardClass.ZYNQ_S17.value
    elif "zynq" in low:
        board_class = UartBoardClass.ZYNQ_S9.value
    spec = None
    if board_class is not None:
        spec = build_terminal_spec(UartBoardClass(board_class))
    reached_prompt = detect_uboot_prompt(
        text, build_terminal_spec(UartBoardClass.AM335X_BB18)
    )
    return {
        "board_class": board_class,
        "uboot_prompt_seen": reached_prompt,
        "terminal": {"baud": spec.baud, "mode": spec.mode} if spec else None,
    }


def run_identify(args: argparse.Namespace) -> int:
    from dcent_toolbox.locked_install.uboot_console import (
        UartBoardClass,
        build_terminal_spec,
        get_uart_pinout,
    )

    payload: dict = {"classification": "Developer Preview", "device_contact": "none"}

    banner_file = getattr(args, "from_banner", None)
    board = getattr(args, "board", None)

    if banner_file:
        try:
            with open(banner_file, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            payload["error"] = f"cannot read banner file: {exc}"
            _emit(args, payload, _identify_render)
            return 2
        payload["from_banner"] = banner_file
        payload.update(_classify_banner(text))
    elif board:
        token = install_methods.uart_board_class_token(board)
        payload["board_target"] = board
        payload["human_label"] = install_methods.human_board_label(board)
        if token is None:
            payload["board_class"] = None
            payload["note"] = (
                "This control board has no U-Boot UART console path "
                "(e.g. Amlogic uses USB-OTG, CV1835 uses eMMC). UART rescue "
                "is not mapped for it."
            )
        else:
            bc = UartBoardClass(token)
            pinout = get_uart_pinout(bc)
            spec = build_terminal_spec(bc)
            payload["board_class"] = bc.value
            payload["pinout"] = {
                "header_label": pinout.header_label,
                "pin_order": list(pinout.pin_order),
                "voltage": pinout.voltage,
                "wiring": list(pinout.crossover_wiring()),
            }
            payload["terminal"] = {"baud": spec.baud, "mode": spec.mode}
    else:
        payload["error"] = "provide --board <target> or --from-banner <file>"
        _emit(args, payload, _identify_render)
        return 2

    _emit(args, payload, _identify_render)
    return 0


def _identify_render(console, data, as_csv=False):
    if as_csv:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["key", "value"])
        for k in ("board_target", "board_class", "human_label", "note", "error"):
            if k in data:
                w.writerow([k, data[k]])
        sys.stdout.write(buf.getvalue())
        return
    if "error" in data:
        console.print(f"[red]{data['error']}[/red]")
        return
    if data.get("human_label"):
        console.print(f"[bold]{data['human_label']}[/bold]")
    if data.get("board_class"):
        console.print(f"U-Boot board class: [cyan]{data['board_class']}[/cyan]")
    if data.get("note"):
        console.print(f"[yellow]{data['note']}[/yellow]")
    pinout = data.get("pinout")
    if pinout:
        console.print(
            f"Header [cyan]{pinout['header_label']}[/cyan] "
            f"({pinout['voltage']}): {' · '.join(pinout['pin_order'])}"
        )
        for line in pinout["wiring"]:
            console.print(f"  {line}")


# ── uart plan ────────────────────────────────────────────────────────────────
def run_plan(args: argparse.Namespace) -> int:
    from dcent_toolbox.locked_install.uboot_console import (
        UartBoardClass,
        plan_uboot_console_session,
    )

    board = getattr(args, "board", None)
    payload: dict = {"classification": "Developer Preview"}
    if not board:
        payload["error"] = "provide --board <target> (e.g. am1-s9, am3-bb-s19jpro)"
        _emit(args, payload, _plan_render)
        return 2
    token = install_methods.uart_board_class_token(board)
    payload["board_target"] = board
    payload["human_label"] = install_methods.human_board_label(board)
    cls = install_methods.classify(board, InstallMethod.UART_RESCUE)
    payload["method_classification"] = cls.klass.value
    payload["confidence_label"] = cls.confidence_label
    if token is None:
        payload["state"] = STATE_BLOCKED
        payload["note"] = (
            "No U-Boot UART console path for this control board "
            "(Amlogic = USB-OTG, CV1835 = eMMC). Use the network or SD path."
        )
        _emit(args, payload, _plan_render)
        return 0
    plan = plan_uboot_console_session(UartBoardClass(token))
    payload["plan"] = plan.to_dict()
    payload["state"] = STATE_DRY_RUN_READY
    _emit(args, payload, _plan_render)
    return 0


def _plan_render(console, data, as_csv=False):
    if as_csv:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["board_target", "state", "classification"])
        w.writerow([data.get("board_target", ""), data.get("state", ""),
                    data.get("method_classification", "")])
        sys.stdout.write(buf.getvalue())
        return
    console.print(f"[dim]{CLASSIFICATION_BANNER}[/dim]")
    if "error" in data:
        console.print(f"[red]{data['error']}[/red]")
        return
    console.print(f"[bold]{data.get('human_label', '')}[/bold] — "
                  f"{data.get('confidence_label', '')}")
    if data.get("note"):
        console.print(f"[yellow]{data['note']}[/yellow]")
    plan = data.get("plan")
    if not plan:
        return
    console.print(
        f"Header [cyan]{plan['header_label']}[/cyan] ({plan['voltage']}), "
        f"{plan['terminal']['baud']} {plan['terminal']['mode']}"
    )
    for line in plan["wiring"]:
        console.print(f"  {line}")
    for seq in plan["sequences"]:
        tag = "[red]destructive[/red]" if seq["destructive"] else "[green]safe[/green]"
        console.print(f"  • {seq['name']} ({tag}): {seq['purpose']}")
    for caveat in plan.get("caveats", []):
        console.print(f"[yellow]![/yellow] {caveat}")


# ── uart flash (gated; stops at the live boundary) ───────────────────────────
def _evaluate_flash_gates(args: argparse.Namespace) -> dict:
    """Evaluate every write gate. Returns an envelope; NEVER opens a port."""
    board = getattr(args, "board", None) or ""
    pkg_path = getattr(args, "firmware", None)
    target_ip = getattr(args, "target_ip", None)
    restore_verified = bool(getattr(args, "restore_verified", False))
    confirm_yes = bool(getattr(args, "yes", False))
    at_console = bool(getattr(args, "i_am_at_console", False))

    gates: list[dict] = []

    def gate(name, ok, detail):
        gates.append({"gate": name, "pass": bool(ok), "detail": detail})
        return bool(ok)

    # Gate 0 — classification must be at least Developer Preview for UART.
    cls = install_methods.classify(board, InstallMethod.UART_RESCUE)
    cls_ok = cls.klass in (MethodClass.DEVELOPER_PREVIEW,
                           MethodClass.PUBLIC_BETA_EXPERIMENTAL,
                           MethodClass.PUBLIC_BETA_SUPPORTED)
    gate("uart_supported_for_board", cls_ok,
         f"{board or '<none>'} → {cls.klass.value}")

    # Gate 1 — evidence-gap target is a hard block.
    eg_ok = not (target_ip and target_ip in EVIDENCE_GAP_TARGETS)
    gate("not_evidence_gap_target", eg_ok,
         f"{target_ip or 'no ip'}"
         + (" is a hard-blocked evidence-gap target" if not eg_ok else ""))

    # Gate 2 — package present + valid Ed25519 signature (fail-closed).
    sig_ok = False
    sig_detail = "no package provided"
    pkg_board_target = ""
    if pkg_path:
        try:
            from dcent_toolbox.core.install_package import InstallPackage
            pkg = InstallPackage.load(pkg_path)
            status = pkg.signature_status
            pkg_board_target = pkg.manifest.board_target or ""
            sig_ok = status == "signed"
            sig_detail = f"signature_status={status}"
        except Exception as exc:  # unreadable / malformed package
            sig_detail = f"package load failed: {exc}"
    gate("valid_signature", sig_ok, sig_detail)

    # Gate 3 — package board_target must match the requested board.
    board_match = bool(pkg_board_target) and pkg_board_target == board
    gate("board_matches_package", board_match,
         f"package={pkg_board_target or '<none>'} requested={board or '<none>'}")

    # Gate 4 — restore-verified backup proof for THIS exact unit.
    gate("restore_verified_backup", restore_verified,
         "operator asserted a verified full backup + restore proof"
         if restore_verified else
         "no restore-verified backup proof (--restore-verified absent)")

    # Gate 5 — explicit operator confirmation.
    gate("operator_confirmed", confirm_yes and at_console,
         "--yes + --i-am-at-console"
         if (confirm_yes and at_console) else
         "requires --yes AND --i-am-at-console")

    all_pass = all(g["pass"] for g in gates)
    if not all_pass:
        state = STATE_BLOCKED
    else:
        # Every gate green: we STILL stop at the live-execution boundary. The
        # live U-Boot serial drive is operator-gated behind the documented
        # runbook; this command never opens a port or writes NAND.
        state = STATE_CONFIRMATION_REQUIRED

    return {
        "command": "uart flash",
        "classification": "Developer Preview",
        "board_target": board,
        "human_label": install_methods.human_board_label(board),
        "gates": gates,
        "state": state,
        "execution_state": EXEC_NOT_STARTED,
        "device_contact": "none",
        "note": (
            "All gates green. The live UART flash is operator-gated behind the "
            "documented rescue runbook and is NOT performed by this command."
            if state == STATE_CONFIRMATION_REQUIRED else
            "One or more safety gates failed — refusing. Fix the gate(s) above."
        ),
    }


def run_flash(args: argparse.Namespace) -> int:
    payload = _evaluate_flash_gates(args)

    def render(console, data, as_csv=False):
        if as_csv:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["gate", "pass", "detail"])
            for g in data["gates"]:
                w.writerow([g["gate"], g["pass"], g["detail"]])
            w.writerow(["STATE", data["state"], data["execution_state"]])
            sys.stdout.write(buf.getvalue())
            return
        console.print(f"[dim]{CLASSIFICATION_BANNER}[/dim]")
        console.print(f"[bold]{data['human_label']}[/bold]")
        t = Table(title="UART flash safety gates")
        t.add_column("Gate")
        t.add_column("Pass")
        t.add_column("Detail")
        for g in data["gates"]:
            mark = "[green]✓[/green]" if g["pass"] else "[red]✗[/red]"
            t.add_row(g["gate"], mark, g["detail"])
        console.print(t)
        colour = "yellow" if data["state"] == STATE_CONFIRMATION_REQUIRED else "red"
        console.print(f"[{colour}]state={data['state']} "
                      f"execution_state={data['execution_state']}[/{colour}]")
        console.print(data["note"])

    _emit(args, payload, render)
    # blocked → non-zero exit so scripts/CI notice the refusal.
    return 0 if payload["state"] == STATE_CONFIRMATION_REQUIRED else 3


# ── argparse registration ────────────────────────────────────────────────────
def _add_format_flags(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--json", dest="uart_format", action="store_const", const="json",
                   help="Emit JSON envelope.")
    g.add_argument("--csv", dest="uart_format", action="store_const", const="csv",
                   help="Emit CSV rows.")
    p.set_defaults(uart_format=None)


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse hook — wired in from ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "uart",
        help="UART rescue / advanced flashing (Developer Preview, default-OFF)",
        description=(
            "The third install-method group: a D-Central USB-to-UART cable + the "
            "resident U-Boot console. Advanced / recovery only. Discovery, "
            "identify, and plan are read-only and need no hardware; flash "
            "evaluates the full write-gate set and stops at the live-execution "
            "boundary (never opens a port or writes NAND here)."
        ),
    )
    sub = p.add_subparsers(dest="uart_command", metavar="<subcommand>")

    lp = sub.add_parser("list-ports", help="List serial ports; flag USB-UART cables")
    lp.add_argument(
        "--wait-for-adapter", type=int, metavar="SECONDS",
        help="Wait for a USB-UART adapter plugged in after launch (1–120 seconds).",
    )
    _add_format_flags(lp)
    lp.set_defaults(func=run_list_ports)

    idp = sub.add_parser("identify", help="Report expected pinout for --board, or classify --from-banner")
    idp.add_argument("--board", help="Board target (e.g. am1-s9, am3-bb-s19jpro)")
    idp.add_argument("--from-banner", dest="from_banner",
                     help="Classify a captured U-Boot banner text file (no hardware)")
    idp.add_argument("--port", help="Serial port (informational; no port is opened)")
    _add_format_flags(idp)
    idp.set_defaults(func=run_identify)

    pl = sub.add_parser("plan", help="Build the non-destructive U-Boot console plan (dry-run)")
    pl.add_argument("--board", help="Board target (e.g. am1-s9, am3-bb-s19jpro)")
    _add_format_flags(pl)
    pl.set_defaults(func=run_plan)

    fl = sub.add_parser("flash", help="Evaluate UART flash safety gates (stops at live boundary)")
    fl.add_argument("--board", required=True, help="Board target the package is for")
    fl.add_argument("-f", "--firmware", help="Signed sysupgrade package path")
    fl.add_argument("--target-ip", dest="target_ip",
                    help="Optional IP (evidence-gap guard); UART is a local cable")
    fl.add_argument("--restore-verified", dest="restore_verified", action="store_true",
                    help="Assert a verified full backup + restore proof exists for THIS unit")
    fl.add_argument("-y", "--yes", action="store_true", help="Operator confirmation")
    fl.add_argument("--i-am-at-console", dest="i_am_at_console", action="store_true",
                    help="Confirm you are physically at the serial console")
    _add_format_flags(fl)
    fl.set_defaults(func=run_flash)

    p.set_defaults(func=_run_group_default)


def _run_group_default(args: argparse.Namespace) -> int:
    """No subcommand → print help (via the group parser's own error path)."""
    Console().print(
        "[yellow]Usage:[/yellow] dcent uart <list-ports|identify|plan|flash>. "
        "Run `dcent uart --help`."
    )
    return 2


def run(args: argparse.Namespace) -> None:
    """Entry point (kept for symmetry; subcommands set their own func)."""
    func = getattr(args, "func", None)
    if func is not None and func is not run:
        func(args)
        return
    _run_group_default(args)
