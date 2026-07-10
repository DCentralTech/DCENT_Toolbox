# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""W13.D3 — ``dcent boot-phase`` subcommand.

Read-only fetch of the daemon's cold-boot phase machine state from
``/api/boot/phase`` (W13.D1 endpoint). One-shot by default; pass
``--watch`` to poll every second and print transitions until the
terminal ``mining`` substate is observed (or the operator hits
Ctrl+C).

``device_contact: get_only`` — never sends data to the miner; uses
HTTP GET only.

Substates (mirrors the Rust enum in
``dcentrald-api::routes::boot_phase``):

- ``starting``        — daemon binary started, services loading
- ``hal_init``        — platform HAL bring-up (UIO/I²C/GPIO/devmem)
- ``psu_init``        — PSU service running (cold-boot 5-step done)
- ``pic_handshake``   — PIC1704 / dsPIC handshake + heartbeat OK
- ``asic_enum``       — chain enumeration + address assignment
- ``asic_open_core``  — open-core dummy work activating SHA cores
- ``baud_upgrade``    — chain UART moved to fast baud
- ``stratum_connect`` — pool connect + subscribe + authorize OK
- ``mining``          — accepting work + producing nonces (terminal)
- ``error``           — terminal failure (one-shot exit; --watch stops)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Optional

import httpx
from rich.console import Console


# Substate vocabulary (string-equal compare with the Rust serde
# representation). The order matters for the "expected progression"
# rendering — earlier rows are earlier substates.
_KNOWN_SUBSTATES: tuple[str, ...] = (
    "starting",
    "hal_init",
    "psu_init",
    "pic_handshake",
    "asic_enum",
    "asic_open_core",
    "baud_upgrade",
    "stratum_connect",
    "mining",
    "error",
)
_TERMINAL_OK = "mining"
_TERMINAL_ERR = "error"

_DEFAULT_HTTP_TIMEOUT = 5.0
_WATCH_POLL_SECONDS = 1.0


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the ``boot-phase`` top-level subcommand."""
    parser = subparsers.add_parser(
        "boot-phase",
        help="Show or watch dcentrald's cold-boot phase machine",
        description=(
            "Fetch the daemon's cold-boot phase machine state from "
            "/api/boot/phase. One-shot by default; --watch polls every "
            "second and prints transitions until the terminal 'mining' "
            "substate is reached (or Ctrl+C). device_contact: get_only."
        ),
    )
    parser.add_argument("miner_ip", help="Miner IP / hostname")
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Poll every 1s and print transitions until mining or Ctrl+C",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=_WATCH_POLL_SECONDS,
        help=f"Polling interval for --watch (default: {_WATCH_POLL_SECONDS}s)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_HTTP_TIMEOUT,
        help=f"Per-request HTTP timeout (default: {_DEFAULT_HTTP_TIMEOUT}s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="dcentrald API port (default: 8080)",
    )
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=0,
        help=(
            "Optional --watch safety cap (number of polls). 0 = unbounded "
            "(default). Set to a positive integer for tests / CI."
        ),
    )
    parser.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    """Entry point for ``dcent boot-phase ...``."""
    console = Console()
    miner_ip = args.miner_ip
    fmt = getattr(args, "output_format", "table")
    url = f"http://{miner_ip}:{args.port}/api/boot/phase"

    if args.watch:
        _run_watch(
            url=url,
            miner_ip=miner_ip,
            console=console,
            fmt=fmt,
            timeout=args.timeout,
            interval=args.interval,
            max_iterations=args.max_iterations,
        )
        return

    _run_oneshot(url=url, miner_ip=miner_ip, console=console, fmt=fmt, timeout=args.timeout)


# ---------------------------------------------------------------------------
# one-shot
# ---------------------------------------------------------------------------


def _run_oneshot(
    *,
    url: str,
    miner_ip: str,
    console: Console,
    fmt: str,
    timeout: float,
) -> None:
    payload, error = _fetch_phase(url, timeout)

    if fmt == "json":
        out: dict[str, Any] = {
            "miner_ip": miner_ip,
            "device_contact": "get_only",
            "url": url,
            "payload": payload,
        }
        if error is not None:
            out["error"] = error
            out["dcentrald_reachable"] = False
        else:
            out["dcentrald_reachable"] = True
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        sys.exit(0 if error is None else 2)

    if error is not None:
        console.print(
            f"[yellow]dcentrald unreachable at {url}[/yellow] — {error}"
        )
        sys.exit(2)

    substate = _extract_substate(payload)
    detail = _extract_detail(payload)
    console.print(f"[bold]boot phase[/bold] @ {miner_ip}: [bold cyan]{substate}[/bold cyan]")
    if detail:
        console.print(f"  detail: {detail}")
    sys.exit(0)


# ---------------------------------------------------------------------------
# watch
# ---------------------------------------------------------------------------


def _run_watch(
    *,
    url: str,
    miner_ip: str,
    console: Console,
    fmt: str,
    timeout: float,
    interval: float,
    max_iterations: int,
) -> None:
    """Poll until terminal 'mining' substate or Ctrl+C.

    JSON mode emits one JSON document per transition (newline-
    delimited) for stream-friendly consumption.
    """
    last_substate: Optional[str] = None
    iteration = 0
    try:
        while True:
            iteration += 1
            payload, error = _fetch_phase(url, timeout)
            substate = _extract_substate(payload) if error is None else None

            if substate != last_substate or error is not None:
                _emit_watch_row(
                    miner_ip=miner_ip,
                    url=url,
                    payload=payload,
                    error=error,
                    substate=substate,
                    console=console,
                    fmt=fmt,
                )
                last_substate = substate

            if substate == _TERMINAL_OK:
                if fmt == "table":
                    console.print(
                        f"[green]reached terminal substate '{_TERMINAL_OK}' — exit[/green]"
                    )
                sys.exit(0)
            if substate == _TERMINAL_ERR:
                if fmt == "table":
                    console.print(
                        f"[red]reached terminal substate '{_TERMINAL_ERR}' — exit[/red]"
                    )
                sys.exit(1)

            if max_iterations and iteration >= max_iterations:
                if fmt == "table":
                    console.print(
                        f"[yellow]max-iterations={max_iterations} reached "
                        "without terminal substate — exit[/yellow]"
                    )
                sys.exit(3)
            time.sleep(interval)
    except KeyboardInterrupt:
        if fmt == "table":
            console.print("\n[yellow]interrupted by operator[/yellow]")
        sys.exit(130)


def _emit_watch_row(
    *,
    miner_ip: str,
    url: str,
    payload: Optional[dict[str, Any]],
    error: Optional[str],
    substate: Optional[str],
    console: Console,
    fmt: str,
) -> None:
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if fmt == "json":
        row: dict[str, Any] = {
            "ts": timestamp,
            "miner_ip": miner_ip,
            "device_contact": "get_only",
            "url": url,
            "substate": substate,
            "payload": payload,
        }
        if error is not None:
            row["error"] = error
            row["dcentrald_reachable"] = False
        else:
            row["dcentrald_reachable"] = True
        sys.stdout.write(json.dumps(row) + "\n")
        sys.stdout.flush()
        return

    if error is not None:
        console.print(f"[{timestamp}] [yellow]unreachable[/yellow] — {error}")
        return
    detail = _extract_detail(payload)
    extra = f" ({detail})" if detail else ""
    console.print(f"[{timestamp}] [bold cyan]{substate}[/bold cyan]{extra}")


# ---------------------------------------------------------------------------
# HTTP + payload helpers
# ---------------------------------------------------------------------------


def _fetch_phase(
    url: str,
    timeout: float,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """GET ``/api/boot/phase``; never raises.

    Returns ``(payload, None)`` on success or ``(None, error_message)``
    on transport / HTTP error so callers can degrade gracefully when
    dcentrald is down.
    """
    try:
        resp = httpx.get(url, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
    except httpx.HTTPError as exc:
        return None, f"HTTP error: {exc}"
    except ValueError as exc:
        return None, f"JSON decode error: {exc}"

    if not isinstance(payload, dict):
        return None, f"unexpected payload shape: {type(payload).__name__}"
    return payload, None


def _extract_substate(payload: Optional[dict[str, Any]]) -> Optional[str]:
    """Pull the substate string out of /api/boot/phase payload.

    Accepts either ``{"substate": "..."}`` or ``{"phase": "..."}`` for
    forward/backward compat with the W13.D1 endpoint shape.
    """
    if not payload:
        return None
    for key in ("substate", "phase", "state"):
        val = payload.get(key)
        if isinstance(val, str):
            return val
    return None


def _extract_detail(payload: Optional[dict[str, Any]]) -> Optional[str]:
    """Optional human-readable detail field (e.g. last error, chain id)."""
    if not payload:
        return None
    for key in ("detail", "message", "note"):
        val = payload.get(key)
        if isinstance(val, str) and val:
            return val
    return None
