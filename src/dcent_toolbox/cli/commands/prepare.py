# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""prepare command — plan-only access/unlock stage.

North Star Prepare: given facts or a board token, emit the same fail-closed
capability profile plus the unlock/OTG/credential plan. Never contacts a
miner and never accepts ``--yes``.
"""

from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console

from dcent_toolbox.core.device_capabilities import (
    load_observations_from_path,
    observations_from_mapping,
)
from dcent_toolbox.core.prepare_access import plan_access_preparation


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "prepare",
        help="Plan-only access/unlock preparation (no device contact)",
        description=(
            "Plan how Toolbox would prepare SSH/access for a discovered miner. "
            "Uses the fail-closed capability profile. Local-only with "
            "--from-facts or --board. Never uploads a payload and never "
            "accepts --yes."
        ),
    )
    p.add_argument(
        "--from-facts",
        metavar="PATH",
        default=None,
        help="Local JSON facts for one miner. No device contact.",
    )
    p.add_argument(
        "--board",
        metavar="TARGET",
        default=None,
        help="Board target (e.g. am1-s9) when facts are not supplied.",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    facts = (getattr(args, "from_facts", None) or "").strip()
    board = (getattr(args, "board", None) or "").strip()
    if not facts and not board:
        msg = "Add --from-facts <file.json> or --board <target>."
        if fmt == "json":
            print(json.dumps({"error": "missing_identity", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return 1
    try:
        if facts:
            obs = load_observations_from_path(facts)
            if board:
                from dataclasses import replace

                obs = replace(obs, board_target=board)
        else:
            obs = observations_from_mapping({"board_target": board})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        msg = f"Could not read facts: {exc}"
        if fmt == "json":
            print(json.dumps({"error": "invalid_facts", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return 1

    plan = plan_access_preparation(obs)
    payload = plan.to_dict()
    if "--yes" in (payload.get("command") or ""):
        payload["command"] = payload["command"].replace("--yes", "").strip()
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return 0
    if fmt == "csv":
        sys.stdout.write(
            "state,strategy,command,execution_allowed,destructive\n"
            f"{plan.state},{plan.strategy},{plan.command},"
            f"{plan.execution_allowed},{plan.destructive}\n"
        )
        return 0
    console.print(f"Prepare: {plan.state} · {plan.strategy}")
    if plan.recommended_method or plan.verdict:
        console.print(
            f"Recommended: {plan.recommended_method or '(none)'} · "
            f"rail={plan.install_rail or '(none)'} · {plan.verdict or '(none)'}"
        )
    console.print(plan.reason)
    if plan.methods:
        console.print("Methods (plan only):")
        for method in plan.methods:
            role = method.get("role") or ""
            suffix = f" [{role}]" if role else ""
            console.print(f"  · {method['id']}: {method['display']}{suffix}")
    if plan.command:
        console.print(f"Next: {plan.command}")
    return 0
