# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent discover`` — read-only CIDR fleet scan + device table.

STOCK_ONRAMP_BLUEPRINT §1 S1 (+ the S2 read-only classification cues):
probes the three stock surfaces (cgminer API :4028, stock web :80, SSH :22)
over operator-supplied CIDR ranges and renders a deterministic device
table — host, OS type (Stock/DCENT/Unknown), board family, FR label where
seen, and the source surface that produced the classification.

Fail-closed UX rules:

* **Read-only** — contact class C1 only. No credential attempts (operator
  SSH/web credentials, when supplied, are used class-A style for READS).
* **Never auto-chains** — the table offers no follow-on action; the path
  onward is a SEPARATE operator invocation of
  ``dcent install --from-stock --dry-run`` (mentioned in help text only).
* Empty results are valid; zero devices is success, not failure.

Exit codes (REL-10 contract, matching ``dcent scan``):
0 — scan completed (including zero devices); 1 — invalid range input or
the scan raised.

Terminology: operator-facing strings use the unlock/enabler vocabulary
(2026-08-25 terminology rule).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import time

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.discover import (
    DEVICE_CONTACT_SCAN,
    DISCOVER_STATE_COMPLETED,
    DISCOVER_STATE_FAILED,
    DISCOVER_STATE_INPUT_ERROR,
    OS_TYPE_DISPLAY,
    OS_TYPE_UNKNOWN,
    DiscoverRangeError,
    DiscoveryProbe,
    discover_fleet,
)

_FIELDNAMES = (
    "host",
    "os_type",
    "board_family",
    "stock_label",
    "source_surface",
    "surfaces",
    "notes",
)

_TABLE_COLUMNS = ("Host", "OS Type", "Board Family", "FR Label", "Source Surface")


def _operator_row(row) -> dict[str, object]:
    payload = row.to_json_dict()
    payload["identity_is_authority"] = False
    return payload


#: The ONLY mention of the onward path — help text, never scan output.
ONWARD_PATH_HELP_NOTE = (
    "Discovery is read-only and never auto-chains: the onward path is a "
    "separate `dcent install --from-stock --dry-run` invocation."
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "discover",
        help="CIDR fleet scan: stock/custom-OS miner device table (read-only)",
        description=(
            "Read-only CIDR fleet scan over the three stock surfaces "
            "(cgminer API :4028, stock web :80, SSH :22). Renders a "
            "deterministic device table: host, OS type (Stock/DCENT/Unknown), "
            "board family (cpuinfo-marker allowlist), FR label where seen, "
            "and the source surface that produced the classification. " + ONWARD_PATH_HELP_NOTE
        ),
        epilog="Separate invocation only: dcent install --from-stock --dry-run",
    )
    p.add_argument(
        "--ranges",
        "-r",
        required=True,
        metavar="CIDR[,CIDR...]",
        help=(
            "Comma-separated IPv4 CIDRs and/or single IPs to scan "
            "(e.g. '192.168.1.0/24,10.0.0.7'). Operator-supplied — there is "
            "no default range and nothing auto-scans."
        ),
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Timeout per port probe in seconds (default: 1.0)",
    )
    p.add_argument(
        "--retries",
        type=int,
        default=0,
        help=(
            "Extra port-probe attempts per closed port after the first "
            "(default: 0; passed through to the prober)"
        ),
    )
    p.add_argument(
        "--concurrency",
        type=int,
        default=32,
        help="Max hosts probed in parallel (default: 32)",
    )
    p.add_argument(
        "--ssh-user",
        metavar="USER",
        default=None,
        help=(
            "Operator SSH username (class A, read-only): enables the "
            "board-family cpuinfo marker read. Without it board family "
            "stays Unknown — discovery never tries default credentials."
        ),
    )
    p.add_argument(
        "--ssh-password",
        metavar="PASSWORD",
        default=None,
        help=(
            "Operator SSH password (class A, read-only). Prefer a shell "
            "prompt over a persisted flag; never echoed back in any output."
        ),
    )
    p.add_argument(
        "--web-user",
        metavar="USER",
        default=None,
        help=(
            "Operator stock-web username (class A, read-only): enables the "
            "FR firmware-label read. Without it stock rows show '-' for the "
            "label when only the digest challenge was seen."
        ),
    )
    p.add_argument(
        "--web-password",
        metavar="PASSWORD",
        default=None,
        help=("Operator stock-web password (class A, read-only); never echoed back in any output."),
    )
    p.set_defaults(func=run)


def _build_probe(args: argparse.Namespace) -> DiscoveryProbe:
    """Construct the live (socket-capable) probe from CLI flags.

    Split out so unit tests can monkeypatch a fake in place of every
    socket-capable path.
    """
    from dcent_toolbox.core.discover import LiveDiscoveryProbe

    return LiveDiscoveryProbe(
        timeout_s=float(getattr(args, "timeout", 1.0)),
        retries=int(getattr(args, "retries", 0)),
        sleeper=time.sleep,
        ssh_user=getattr(args, "ssh_user", None),
        ssh_password=getattr(args, "ssh_password", None),
        web_user=getattr(args, "web_user", None),
        web_password=getattr(args, "web_password", None),
    )


def _emit_input_error(console: Console, fmt: str, detail: str) -> None:
    payload = {
        "discover_state": DISCOVER_STATE_INPUT_ERROR,
        "device_contact": "none",
        "detail": detail,
        "results": [],
    }
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())
    else:
        console.print(f"[red]discover {DISCOVER_STATE_INPUT_ERROR}:[/red] {detail}")


def _emit_failed(console: Console, fmt: str, ranges: str, error: str) -> None:
    payload = {
        "discover_state": DISCOVER_STATE_FAILED,
        "device_contact": DEVICE_CONTACT_SCAN,
        "ranges": ranges,
        "detail": "scan raised an exception",
        "error": error,
        "results": [],
    }
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())
    else:
        console.print(f"[red]Scan failed:[/red] {error}")


def _print_table(
    console: Console,
    rows: list[dict[str, object]],
    *,
    quiet: bool,
    verbose: bool,
) -> None:
    table = Table(title="Discovered devices" if not quiet else None)
    for column in _TABLE_COLUMNS:
        table.add_column(column)
    for row in rows:
        os_display = OS_TYPE_DISPLAY.get(str(row["os_type"]), OS_TYPE_DISPLAY[OS_TYPE_UNKNOWN])
        table.add_row(
            str(row["host"]),
            os_display,
            ("Unknown" if str(row["board_family"]) == "unknown" else str(row["board_family"])),
            str(row["stock_label"]) or "-",
            str(row["source_surface"]) or "-",
        )
    console.print(table)
    if verbose:
        for row in rows:
            notes = [str(note) for note in (row.get("notes") or [])]
            if notes:
                console.print(f"[dim]{row['host']}:[/dim]")
                for note in notes:
                    console.print(f"[dim]  - {note}[/dim]")
    if not quiet:
        console.print(
            "[dim]discovery is read-only (contact class C1); no action is "
            "taken from this table.[/dim]"
        )


def run(args: argparse.Namespace) -> int:
    """Run the read-only discovery scan."""
    console = Console()
    fmt = getattr(args, "output_format", "table")
    quiet = bool(getattr(args, "quiet", False))
    verbose = bool(getattr(args, "verbose", False))
    ranges = str(getattr(args, "ranges", "") or "").strip()

    try:
        probe = _build_probe(args)
        result = discover_fleet(ranges, probe, concurrency=int(getattr(args, "concurrency", 32)))
    except DiscoverRangeError as exc:
        _emit_input_error(console, fmt, str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 — scan_failed envelope, exit 1
        _emit_failed(console, fmt, ranges, str(exc))
        return 1

    if fmt == "json":
        payload = result.to_json_dict()
        payload["results"] = [_operator_row(row) for row in result.rows]
        payload["identity_note"] = (
            "Marketing identity is informational and never authorizes a board target or writer."
        )
        print(json.dumps(payload, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(
            [
                {
                    "host": row.host,
                    "os_type": row.os_type,
                    "board_family": row.board_family,
                    "stock_label": row.stock_label,
                    "source_surface": row.source_surface,
                    "surfaces": ";".join(sorted(row.surfaces)),
                    "notes": " | ".join(row.notes),
                }
                for row in result.rows
            ]
        )
        print(out.getvalue().rstrip())
    else:
        rows = [_operator_row(row) for row in result.rows]
        if rows:
            _print_table(console, rows, quiet=quiet, verbose=verbose)
        else:
            console.print(
                "[yellow]No devices answered on any stock surface "
                "(:4028/:80/:22). Check the range and connectivity.[/yellow]"
            )
        if not quiet:
            console.print(f"[dim]{result.detail}[/dim]")
    # Scan completed — zero devices found is STILL success (exit 0).
    assert result.state == DISCOVER_STATE_COMPLETED
    return 0


__all__ = ["ONWARD_PATH_HELP_NOTE", "register", "run"]
