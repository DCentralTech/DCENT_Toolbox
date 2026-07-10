# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent serve`` — headless host-side fleet daemon.

A long-running local service that:

* discovers the operator's fleet (or polls a fixed ``--targets`` list),
* polls every miner on a configurable interval via its backend,
* exposes ``GET /metrics`` (Prometheus text exposition) +
  ``GET /status`` (JSON) bound to ``127.0.0.1`` by default,
* runs the existing rules engine on each poll tick so alerts fire
  without the operator hand-running ``dcent rules run-once``.

It is HOST-SIDE and SEPARATE from the on-miner ``dcentrald``
``/metrics`` exporter.

Dependency posture (per the W10 contract):

* The Prometheus exporter is hand-rolled on the stdlib
  ``http.server`` — the BASE command needs NO extra. A ``[serve]``
  extra exists for operators who prefer ``prometheus_client`` /
  ``aiohttp``, but it is OPTIONAL; the daemon degrades gracefully to the
  hand-rolled exporter when the extra is absent.
* Notification sinks reuse the rules engine's ``DefaultActionDispatcher``
  (stdlib ``smtplib`` for email, the already-core ``httpx`` for
  webhook/discord/telegram) — alerting adds ZERO new deps and secrets
  are redacted by the engine before they reach any log.

All heavy imports are inside :func:`run` (PEP-562 / clean-wheel-smoke
posture) — ``register`` only imports argparse.
"""

from __future__ import annotations

import argparse


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "serve",
        help="Run a host-side fleet daemon: /metrics (Prometheus) + /status + rules",
        description=(
            "Headless local fleet daemon. Discovers + polls your miners and "
            "exposes Prometheus /metrics and a /status JSON endpoint (bound to "
            "127.0.0.1 by default). Runs the rules engine each poll tick so "
            "alerts fire automatically. Host-side; separate from on-miner dcentrald."
        ),
    )
    p.add_argument(
        "--bind",
        default="127.0.0.1",
        help="Address to bind the metrics server (default: 127.0.0.1 — localhost only)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=9833,
        help="TCP port for /metrics + /status (default: 9833)",
    )
    p.add_argument(
        "--scan",
        default="192.168.1.0/24",
        metavar="CIDR",
        help="Discovery range when no --targets given (default: 192.168.1.0/24)",
    )
    p.add_argument(
        "--targets",
        default="",
        metavar="IP[,IP...]",
        help="Comma-separated fixed fleet — skips discovery entirely",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=30.0,
        metavar="SECONDS",
        help="Per-miner poll cadence in seconds (default: 30)",
    )
    p.add_argument(
        "--discovery-interval",
        type=float,
        default=900.0,
        metavar="SECONDS",
        help="Rescan cadence in seconds when discovering (default: 900)",
    )
    p.add_argument(
        "--poll-concurrency",
        type=int,
        default=4,
        help="Max concurrent backend polls (default: 4 — keep low for SSH fleets)",
    )
    p.add_argument(
        "--no-rules",
        action="store_true",
        help="Do not run the rules engine on each poll tick",
    )
    p.add_argument(
        "--once",
        action="store_true",
        help="Do a single discover+poll cycle, print /status, and exit (no server)",
    )
    p.set_defaults(func=run)


def _parse_targets(raw: str) -> list[str]:
    return [t.strip() for t in (raw or "").split(",") if t.strip()]


def run(args: argparse.Namespace) -> None:
    # Heavy imports live here, never at module/`register` load time.
    import asyncio
    import json

    from rich.console import Console

    from dcent_toolbox.core.serve.daemon import ServeConfig, ServeDaemon

    console = Console()
    fmt = getattr(args, "output_format", "table")

    bind = getattr(args, "bind", "127.0.0.1")
    port = int(getattr(args, "port", 9833))
    targets = _parse_targets(getattr(args, "targets", ""))
    cfg = ServeConfig(
        bind=bind,
        port=port,
        scan_network=getattr(args, "scan", "192.168.1.0/24"),
        targets=targets,
        poll_interval_s=float(getattr(args, "interval", 30.0)),
        discovery_interval_s=float(getattr(args, "discovery_interval", 900.0)),
        backend_concurrency=int(getattr(args, "poll_concurrency", 4)),
        enable_rules=not getattr(args, "no_rules", False),
    )

    if bind not in ("127.0.0.1", "localhost", "::1") and fmt == "table":
        console.print(
            f"[yellow]Note:[/yellow] binding {bind}:{port} exposes /metrics + /status "
            "beyond localhost. Front it with a reverse proxy + auth if untrusted."
        )

    # Surface daemon log lines through rich (suppressed in JSON mode so
    # --once --json stays machine-readable on stdout).
    def _logger(msg: str) -> None:
        if fmt == "table":
            console.print(f"[dim]serve:[/dim] {msg}")

    daemon = ServeDaemon(cfg)
    daemon.set_logger(_logger)

    # ---- --once: single scrape, print status, exit -----------------------
    if getattr(args, "once", False):
        payload = asyncio.run(daemon.run_once())
        if fmt == "json":
            print(json.dumps(payload, indent=2))
            return
        if fmt == "csv":
            _print_status_csv(payload)
            return
        _print_status_table(console, payload)
        # Also show the metrics body so a one-shot operator can eyeball it.
        console.print()
        console.print("[bold]GET /metrics[/bold] (preview):")
        console.print(daemon.render_metrics_text())
        return

    # ---- long-running daemon ---------------------------------------------
    if fmt == "table":
        scope = (
            f"targets={','.join(targets)}" if targets else f"scan={cfg.scan_network}"
        )
        console.print(
            f"[bold green]dcent serve[/bold green] starting — {scope}, "
            f"interval={cfg.poll_interval_s:g}s, rules={'on' if cfg.enable_rules else 'off'}"
        )
        console.print(
            f"  metrics:  http://{bind}:{port}/metrics\n"
            f"  status:   http://{bind}:{port}/status\n"
            "  Ctrl+C to stop."
        )

    async def _serve() -> None:
        stop = asyncio.Event()
        try:
            await daemon.run_forever(stop_event=stop)
        finally:
            daemon.stop_http()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        if fmt == "table":
            console.print("\n[yellow]dcent serve interrupted[/yellow]")


def _print_status_table(console, payload: dict) -> None:
    from rich.table import Table

    fleet = payload.get("fleet", {})
    console.print(
        f"[bold]Fleet[/bold]: {fleet.get('online', 0)}/{fleet.get('total', 0)} online, "
        f"{fleet.get('hashrate_ghs', 0):g} GH/s, {fleet.get('power_w', 0):g} W, "
        f"shares {fleet.get('shares_accepted', 0)}A/{fleet.get('shares_rejected', 0)}R"
    )
    miners = payload.get("miners", [])
    if not miners:
        console.print("[dim]No miners discovered.[/dim]")
        return
    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("IP")
    table.add_column("Model")
    table.add_column("Firmware")
    table.add_column("Up")
    table.add_column("GH/s", justify="right")
    table.add_column("Temp", justify="right")
    table.add_column("Power", justify="right")
    for m in miners:
        up = "[green]yes[/green]" if m.get("online") else "[red]no[/red]"
        table.add_row(
            m.get("ip", ""),
            m.get("model", "") or "-",
            m.get("firmware", "") or "-",
            up,
            f"{m.get('hashrate_ghs', 0):g}",
            f"{m.get('temp_max_c', 0):g}",
            f"{m.get('power_w', 0):g}",
        )
    console.print(table)


def _print_status_csv(payload: dict) -> None:
    import csv
    import sys

    writer = csv.writer(sys.stdout)
    writer.writerow(
        ["ip", "model", "firmware", "online", "hashrate_ghs", "temp_max_c", "power_w"]
    )
    for m in payload.get("miners", []):
        writer.writerow(
            [
                m.get("ip", ""),
                m.get("model", ""),
                m.get("firmware", ""),
                m.get("online", False),
                m.get("hashrate_ghs", 0),
                m.get("temp_max_c", 0),
                m.get("power_w", 0),
            ]
        )
