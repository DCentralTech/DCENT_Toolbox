# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent stock-unlock` — per-stock-label unlock strategy dispatcher.

Reference-installer parity front door: map an observed Bitmain stock firmware label
to DCENT's honest unlock strategy (ready / re_pending / operator_gated /
blocked / no_strategy), list the registry, or probe a miner's label read-only.

Subcommands:

* ``list``  — the strategy registry (offline).
* ``plan``  — offline dispatch of one label (``--label`` +
  ``--board-family``; optionally ``--inspect-kit DIR`` validates a staged
  modern SSH/SFTP persistence kit).
* ``probe`` — READ-ONLY live label probe of one miner (GET only, optional
  digest credentials), then the same dispatch. Never uploads, never
  authenticates beyond the provided credentials, never writes.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.ssh_kit import expected_kit_manifest, inspect_ssh_kit
from dcent_toolbox.core.stock_unlock_strategy import (
    KNOWN_FAMILIES,
    dispatch_stock_unlock,
    list_strategies,
    parse_stock_label,
)


# Old-vs-new stock API endpoint set (held-corpus-confirmed + our held CGI
# knowledge). Ordered: newest-generation PHP endpoints first.
PROBE_ENDPOINTS: tuple[str, ...] = (
    "/cgi-bin/get_system_info.php",
    "/cgi-bin/get_system_info.cgi",
    "/cgi-bin/miner_type.cgi",
    "/cgi-bin/summary.cgi",
)

_STATUS_COLORS = {
    "ready": "green",
    "re_pending": "yellow",
    "operator_gated": "cyan",
    "blocked": "red",
    "no_strategy": "red",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "stock-unlock",
        help="Per-stock-label unlock strategy dispatcher (installer parity)",
        description=(
            "Map a Bitmain stock firmware label to DCENT's unlock strategy. "
            "Fail-closed: unknown labels never fall through to a generic "
            "strategy. `plan` and `list` are offline; `probe` performs "
            "READ-ONLY GETs against one miner and never writes."
        ),
        epilog=(
            "Examples:\n"
            "  dcent stock-unlock list\n"
            "  dcent stock-unlock plan --label 'FR-1.76(251015-S5ff)' --board-family amlogic\n"
            "  dcent stock-unlock plan --label '2019-07-31 15:11:14' --board-family xil --inspect-kit ~/kits/armhf\n"
            "  dcent stock-unlock probe 192.168.1.50 --user root --password root\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser("list", help="List the unlock strategy registry (offline)")

    plan = subs.add_parser("plan", help="Dispatch one label offline (plan-only)")
    plan.add_argument("--label", required=True, help="Observed stock firmware label/version string")
    plan.add_argument(
        "--board-family",
        required=True,
        help=f"Control-board family: {', '.join(sorted(KNOWN_FAMILIES))} (aliases xil/bb/aml/cv)",
    )
    plan.add_argument(
        "--inspect-kit",
        metavar="DIR",
        help="Also validate a staged modern SSH/SFTP persistence kit directory",
    )

    probe = subs.add_parser("probe", help="Read-only live label probe of one miner")
    probe.add_argument("ip", help="Miner IP address")
    probe.add_argument("--user", default="root", help="HTTP digest user (default root)")
    probe.add_argument("--password", default="root", help="HTTP digest password (default root)")
    probe.add_argument(
        "--board-family",
        help="Board family for dispatch; when omitted it is inferred from the probe response",
    )
    probe.add_argument("--timeout", type=float, default=6.0, help="Per-request timeout seconds")
    parser.set_defaults(func=run)


def _print_dispatch(payload: dict[str, Any]) -> None:
    console = Console()
    status = payload["status"]
    color = _STATUS_COLORS.get(status, "yellow")
    console.print(
        f"[{color}]Strategy: {payload['strategy_id']} ({status})[/{color}]"
    )
    console.print(f"  label: {payload['label']['raw']}")
    if payload["label"].get("fr_version"):
        console.print(
            f"  FR tag: {payload['label']['fr_version']} "
            f"build={payload['label']['build_date'] or 'unknown'} "
            f"model={payload['label']['model_tag'] or '-'}"
        )
    console.print(f"  family: {payload['board_family']}")
    console.print(f"  plan command: {payload['plan_command']}")
    if payload["third_party_proven_label"]:
        console.print(
            "  [yellow]Third-party-proven label — DCENT payload is an "
            "RE-pending engineering target, not a runnable claim.[/yellow]"
        )
    console.print(f"  {payload['summary']}")
    if payload["gates"]:
        console.print(f"  gates: {payload['gates']}")
    fallback = payload.get("fallback_route")
    if fallback:
        color = "green" if fallback["registration"] == "registered" else "yellow"
        console.print(
            f"  [{color}]successor fallback: {fallback['route_id']} "
            f"({fallback['registration']}, {fallback['status']})[/{color}]"
        )
        console.print(f"    fingerprint: {fallback['fingerprint_law']}")
        console.print(
            f"    adapter: {fallback['adapter']} ({fallback['adapter_kind']})"
        )
        if fallback.get("evidence_needed"):
            console.print(
                f"    [yellow]not ready — evidence still needed: "
                f"{fallback['evidence_needed']}[/yellow]"
            )
    for alt in payload.get("alternatives", []):
        console.print(
            f"  [cyan]alternative: {alt['strategy_id']} ({alt['status']})[/cyan]"
            f" — {alt['note']} ({alt['plan_command']})"
        )


def _probe_label(ip: str, user: str, password: str, timeout: float) -> dict[str, Any]:
    """READ-ONLY GET of the endpoint set; extract the firmware label."""

    import httpx

    responses: dict[str, str] = {}
    errors: dict[str, str] = {}
    base_urls = [f"http://{ip}"]
    for base in base_urls:
        for endpoint in PROBE_ENDPOINTS:
            url = base + endpoint
            try:
                client = httpx.Client(
                    auth=httpx.DigestAuth(user, password),
                    timeout=timeout,
                    follow_redirects=True,
                )
                with client:
                    resp = client.get(url)
                if resp.status_code == 200 and resp.text.strip():
                    responses[endpoint] = resp.text
            except Exception as exc:  # noqa: BLE001 — probe reports, never raises
                errors[endpoint] = str(exc)
    return label_from_probe_responses(responses, errors)


def label_from_probe_responses(
    responses: dict[str, str], errors: dict[str, str]
) -> dict[str, Any]:
    """Pure extractor: probe responses → firmware label + board family hint."""

    import re

    text = "\n".join(responses.values())
    fr = re.search(r"FR-\d+\.\d+(?:\([^)]*\))?", text)
    iso = re.search(r"20\d{2}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2})?", text)
    label = ""
    if fr:
        label = fr.group(0)
    elif iso:
        label = iso.group(0)
    family_hint = ""
    lower = text.lower()
    if "amlogic" in lower or "meson" in lower:
        family_hint = "amlogic"
    elif "xilinx" in lower or "zynq" in lower:
        family_hint = "zynq"
    elif "beaglebone" in lower or "am335x" in lower:
        family_hint = "beaglebone"
    elif "cvitek" in lower or "cv1835" in lower:
        family_hint = "cvitek"
    return {
        "kind": "stock_label_probe",
        "label": label,
        "board_family_hint": family_hint,
        "endpoints_answered": sorted(responses),
        "endpoints_failed": sorted(errors),
        "api_generation": "php" if any(e.endswith(".php") for e in responses) else "cgi",
        "device_contact": "read_only_get",
    }


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode == "list":
        rows = list_strategies()
        if output_format == "json":
            print(json.dumps({"kind": "stock_unlock_registry", "strategies": rows}, indent=2))
            return 0
        table = Table(title="DCENT stock-unlock strategy registry (plan-only)")
        table.add_column("strategy_id")
        table.add_column("families")
        table.add_column("status")
        table.add_column("summary")
        for row in rows:
            status = row["status"]
            color = _STATUS_COLORS.get(status, "yellow")
            table.add_row(
                row["strategy_id"],
                "/".join(row["families"]),
                f"[{color}]{status}[/{color}]",
                row["summary"],
            )
        Console().print(table)
        return 0

    if args.mode == "plan":
        try:
            payload = dispatch_stock_unlock(args.label, args.board_family).to_dict()
            parse_stock_label(args.label)  # already parsed inside dispatch
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        kit_dir = getattr(args, "inspect_kit", None)
        payload["ssh_kit"] = inspect_ssh_kit(kit_dir) if kit_dir else None
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_dispatch(payload)
            kit = payload.get("ssh_kit")
            if kit:
                color = "green" if kit["verdict"] == "kit_ready" else "yellow"
                Console().print(
                    f"[{color}]SSH/SFTP kit: {kit['verdict']}"
                    f"{' (' + kit['arch'] + ')' if kit['arch'] else ''}[/{color}]"
                )
                for problem in kit.get("problems", []):
                    Console().print(f"  [yellow]kit problem:[/yellow] {problem}")
                for name in kit.get("missing", []):
                    Console().print(f"  [red]kit missing:[/red] {name}")
        return 0

    # probe mode — read-only live contact.
    probe = _probe_label(args.ip, args.user, args.password, args.timeout)
    if not probe["label"]:
        if output_format == "json":
            print(json.dumps(probe, indent=2))
        else:
            Console().print(
                "[red]No firmware label found via read-only probe.[/red]"
            )
            Console().print(
                "  endpoints answered: "
                + (", ".join(probe["endpoints_answered"]) or "none")
            )
        return 2
    family = getattr(args, "board_family", None) or probe["board_family_hint"] or "amlogic"
    payload = dispatch_stock_unlock(probe["label"], family).to_dict()
    payload["probe"] = probe
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    else:
        _print_dispatch(payload)
        Console().print(
            f"  probe: {probe['api_generation']} API, family hint "
            f"'{probe['board_family_hint'] or 'none'}' "
            f"({len(probe['endpoints_answered'])} endpoints answered)"
        )
    return 0
