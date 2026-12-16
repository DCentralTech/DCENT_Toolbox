# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""artifact command — plan-only signed-package locator.

Given a board token or local facts, name the exact expected DCENT_OS
package and optionally report a local match. Never fetches, never
contacts a miner, never accepts ``--yes``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

from rich.console import Console

from dcent_toolbox.core.artifact_fetch import build_artifact_stage
from dcent_toolbox.core.device_capabilities import (
    load_observations_from_path,
    observations_from_mapping,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "artifact",
        help="Name or find the signed DCENT_OS package for a board (local only)",
        description=(
            "Given --board or --from-facts, name the exact signed DCENT_OS "
            "package that board needs. Optional --search looks in local "
            "directories. Never downloads, never contacts a miner, and never "
            "accepts --yes. Ambiguous model-only facts do not pick a package."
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
    p.add_argument(
        "--search",
        metavar="DIR",
        action="append",
        default=None,
        help="Local build or published release directory to search (repeatable). Also reads DCENT_ARTIFACT_DIR.",
    )
    p.add_argument(
        "--url",
        default=None,
        help=(
            "Optional operator URL to evaluate against the catalog. "
            "Never downloaded. Refused unless it exactly matches a pinned URL."
        ),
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

    stage = build_artifact_stage(
        obs,
        search_roots=getattr(args, "search", None),
        url=getattr(args, "url", None),
    )
    result = stage.locate
    payload = stage.to_dict()
    command = payload.get("next_action") or ""
    if re.search(r"(^|\s)--yes(\s|$)", command):
        payload["next_action"] = re.sub(r"(^|\s)--yes(\s|$)", " ", command).strip()
        command = payload["next_action"]
    payload["fetch"] = False
    payload["execution_allowed"] = False
    payload["destructive"] = False
    payload["download"] = False
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return 0
    if fmt == "csv":
        names = ";".join(result.expected_filenames)
        sys.stdout.write(
            "status,board_target,next_action,execution_allowed,fetch,expected\n"
            f"{result.status},{result.board_target},{command},"
            f"false,false,{names}\n"
        )
        return 0
    console.print(f"Artifact: {result.status} · {result.board_target or '(none)'}")
    console.print(result.reason)
    if result.expected_filenames:
        console.print("Expected:")
        for name in result.expected_filenames:
            console.print(f"  · {name}")
    if result.matches:
        console.print("Found:")
        for match in result.matches:
            console.print(f"  · {match['path']}")
    if result.refused:
        console.print("Refused (wrong family):")
        for item in result.refused:
            console.print(f"  · {item['filename']}: {item['reason']}")
    console.print(
        f"Inspect: {stage.inspect.status} · present={stage.inspect.present} "
        f"ok={stage.inspect.inspect_ok}"
    )
    if stage.inspect.archive_signature_status != "not_checked":
        console.print(f"Detached archive signature: {stage.inspect.archive_signature_status}")
    console.print(
        f"Fetch: {stage.fetch.status} · url={stage.fetch.url or '(none)'}"
    )
    if command:
        console.print(f"Next: {command}")
    return 0
