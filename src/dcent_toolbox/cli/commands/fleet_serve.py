# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent fleet-serve`` — the host-side fleet-batch HTTP service (F-1).

The fleet-manager GUI's one blocking hook (follow-up F-1 in
internal development notes
W13H_FLEET_GUI_BUILD.md``): a thin loopback service that serves the
documented HTTP/WS batch contract and executes batches IN-PROCESS through
the same core functions ``dcent fleet convert|rollback`` call. Every CLI
gate stays intact; the service is a pipe, never a bypass.

* Binds ``127.0.0.1`` by default — NEVER ``0.0.0.0``. Binding beyond
  loopback is an explicit operator choice via ``--bind`` and is flagged.
* Live convert refuses without a retained dry-run plan, an artifact and
  the typed ``ack: YES``; live rollback refuses without ``ack: YES``;
  rollback dry-run needs saved states documents. Fail-closed, always.
* No new required dependency (stdlib ``http.server`` + hand-rolled WS
  frames), same posture as ``dcent serve``.

All heavy imports live inside :func:`run` (the serve.py convention);
``register`` only imports argparse.
"""

from __future__ import annotations

import argparse


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "fleet-serve",
        help="Host-side fleet-batch HTTP service for the fleet-manager GUI (loopback)",
        description=(
            "Serve the fleet-manager GUI's documented batch contract "
            "(POST /api/fleet-batch/{convert,rollback}, GET /jobs/:id, "
            "POST /jobs/:id/abort, WS /jobs/:id/events) on a loopback "
            "HTTP server. Batches execute in-process through the exact "
            "core the `dcent fleet convert|rollback` CLI commands use "
            "(dcent-migrate / dcent-rollback per device); every tool gate "
            "stays intact. Live batches are fail-closed: convert needs a "
            "retained dry-run plan + artifact + typed ack YES, rollback "
            "needs ack YES."
        ),
        epilog=(
            "Examples:\n"
            "  dcent fleet-serve\n"
            "  dcent fleet-serve --port 9834 --controller-base http://127.0.0.1:8443\n"
            "  dcent fleet-serve --reports-dir ~/fleet-serve-reports\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    p.add_argument(
        "--bind",
        default="127.0.0.1",
        help=(
            "Address to bind (default: 127.0.0.1 — loopback ONLY; the GUI "
            "pins this URL in its settings). Never defaults to 0.0.0.0."
        ),
    )
    p.add_argument(
        "--port",
        type=int,
        default=9834,
        help="TCP port (default: 9834)",
    )
    p.add_argument(
        "--controller-base",
        default="",
        metavar="URL",
        help=(
            "Optional dcent-fleet-controller base URL; when set, "
            "GET /api/fleet-batch/inventory proxies the controller's "
            "read-only GET /api/fleet/miners surface (opt-in — the service "
            "adds no network reach of its own by default)"
        ),
    )
    p.add_argument(
        "--reports-dir",
        default="fleet-serve-reports",
        metavar="DIR",
        help="Where batch reports + job inputs are written (default: fleet-serve-reports/)",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    import time

    from rich.console import Console

    from dcent_toolbox.core.fleet_batch_service import (
        LOOPBACK_BINDS,
        FleetBatchService,
        FleetBatchServiceConfig,
        FleetBatchHTTPServer,
        service_banner,
    )

    console = Console()
    bind = getattr(args, "bind", "127.0.0.1") or "127.0.0.1"
    port = int(getattr(args, "port", 9834))

    if bind not in LOOPBACK_BINDS:
        console.print(
            f"[bold red]Note:[/bold red] binding {bind}:{port} exposes the batch "
            "service BEYOND localhost. The service is unauthenticated by "
            "design (the GUI contract has no auth headers); front it with a "
            "reverse proxy + auth, or keep it loopback."
        )
    if bind == "0.0.0.0":
        console.print(
            "[yellow]0.0.0.0 binds every interface. This is never the "
            "default; operator responsibility.[/yellow]"
        )

    cfg = FleetBatchServiceConfig(
        bind=bind,
        port=port,
        controller_base=(getattr(args, "controller_base", "") or "").strip(),
        reports_dir=getattr(args, "reports_dir", "fleet-serve-reports")
        or "fleet-serve-reports",
    )
    service = FleetBatchService(cfg)
    server = FleetBatchHTTPServer(service)
    bound_port = server.start()
    console.print(service_banner(service))
    console.print(
        f"[green]listening[/green] on http://{cfg.bind}:{bound_port} — Ctrl+C to stop."
    )
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        console.print("\n[yellow]dcent fleet-serve interrupted[/yellow]")
    finally:
        server.stop()
