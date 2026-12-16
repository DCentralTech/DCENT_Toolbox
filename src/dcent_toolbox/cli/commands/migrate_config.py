# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""migrate-config command — translate a vendor config onto DCENT_OS (local-only).

Reads a source firmware's config file (stock cgminer.conf / VNish config.json /
BraiinsOS bosminer.toml / LuxOS groups TOML) and emits the DCENT_OS-shaped config
(pools + best-effort tuning intent + honest warnings). Contacts no miner — it is
a pure file→file translation, so an operator can preview exactly what would
carry over before installing DCENT_OS.
"""

# proof-ladder-positive-test: skip — local-only file→file config translation;
# contacts no device and emits no write/proof-ladder envelope.

from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console

from dcent_toolbox.core.config_migration import migrate_config_file, to_dcentos_config


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "migrate-config",
        help="Translate a vendor firmware config (pools/tuning) onto DCENT_OS (local-only)",
        description=(
            "Read a source firmware config file (stock cgminer.conf / VNish "
            "config.json / BraiinsOS bosminer.toml / LuxOS TOML / ePIC config.toml) and emit the "
            "DCENT_OS-shaped config: pools + best-effort tuning + warnings. "
            "Local-only; contacts no miner."
        ),
    )
    p.add_argument("config_file", help="Path to the source firmware config file")
    p.add_argument(
        "--from", dest="source_firmware", default="",
        help=("Source firmware (stock/vnish/braiinsos/luxos/epic). Select epic for UMC OS. "
              "With no selection, detect JSON or group TOML."),
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    try:
        result = migrate_config_file(args.config_file, getattr(args, "source_firmware", ""))
    except OSError as exc:
        if fmt in ("json", "csv"):
            print(json.dumps({"error": str(exc)}))
        else:
            console.print(f"[red]Could not read {args.config_file}: {exc}[/red]")
        return 1

    envelope = to_dcentos_config(result, include_posture=False, include_network=False)

    if fmt == "json":
        print(json.dumps(envelope, indent=2))
    elif fmt == "csv":
        import csv
        import io

        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["url", "user", "password"])
        for p in envelope["pools"]:
            w.writerow([p["url"], p["user"], p["password"]])
        print(out.getvalue().rstrip())
        warnings = result.warnings if result.source_firmware == "epic" else result.pool_password_warnings
        for warning in warnings:
            print(warning, file=sys.stderr)
    else:
        if result.pools:
            console.print(
                f"[green]Migrated {len(result.pools)} pool(s)[/green] from "
                f"[cyan]{result.source_firmware or 'auto-detected'}[/cyan] "
                f"({result.source_format}):"
            )
            for p in result.pools:
                console.print(f"  • {p.url}  user=[cyan]{p.worker}[/cyan]")
            if result.tuning:
                console.print(f"  tuning: {result.tuning}")
        else:
            console.print("[yellow]No pools migrated.[/yellow]")
        for w in result.warnings:
            console.print(f"  [yellow]! {w}[/yellow]")

    # exit 0 when we produced a usable config (pools), 1 otherwise
    return 0 if result.ok else 1
