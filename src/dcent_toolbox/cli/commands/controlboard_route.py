# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Controller-first, no-contact DCENT_OS route selector."""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
import sys
from typing import Any, Mapping

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core import controlboard_install_selector
from dcent_toolbox.core.controlboard_install_selector import (
    evidence_template,
    observations_from_fingerprint,
    select_controlboard_install_route,
)
from dcent_toolbox.core.flash_readiness import build_flash_readiness


MAX_EVIDENCE_BYTES = 1024 * 1024


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "controlboard-route",
        help="Choose an exact DCENT_OS route or evidence workflow from controller facts",
        description=(
            "Map one independently observed Antminer control board to the safest "
            "current SD, SSH/OTA, recovery, or specialist route. This command is "
            "offline-only: it never contacts a miner and never authorizes a write."
        ),
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--evidence",
        metavar="FILE",
        help="JSON observations for exactly one physical control board",
    )
    source.add_argument(
        "--fingerprint-json",
        metavar="FILE",
        help="Consume one successful `dcent fingerprint <ip> --json` envelope",
    )
    source.add_argument(
        "--template",
        action="store_true",
        help="Print the one-controller JSON observation template",
    )
    source.add_argument(
        "--list-targets",
        action="store_true",
        help="List current Antminer control-board routes, evidence targets, and proof ceilings",
    )
    parser.add_argument(
        "--board-family",
        help=(
            "Independent controller-family observation; mandatory for broad Zynq "
            "fingerprints because model names cannot distinguish AM1 from AM2"
        ),
    )
    parser.add_argument(
        "--board-target",
        help="Optional independently observed exact board target; never inferred",
    )
    parser.add_argument(
        "--source-firmware",
        help="Optional observed source firmware family/version for route filtering",
    )
    parser.set_defaults(func=run)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_evidence(path: Path) -> Mapping[str, Any]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_EVIDENCE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read evidence file: {exc}") from exc
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"evidence file is not valid unambiguous UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("evidence JSON must be one object, not a list or scalar")
    return value


def _error_payload(message: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "controlboard_install_selection",
        "status": "refused",
        "selected": False,
        "selection_scope": "none",
        "install_route_selected": False,
        "usb_otg_recovery_available": False,
        "selector_authorizes_execution": False,
        "selector_device_contact_authorized": False,
        "selector_network_contact_authorized": False,
        "selector_block_device_write_authorized": False,
        "selector_payload_substitution_authorized": False,
        "selector_persistent_install_authorized": False,
        "device_contact": "none",
        "destructive_execution": False,
        "identity": {},
        "route_kind": "evidence-gap",
        "recommended_command": "",
        "candidate_commands": [],
        "toolbox_routes": [],
        "proof_ceiling": "no route selected",
        "blockers": [message],
        "required_next_observations": [],
        "evidence_refs": [],
    }


def _target_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in build_flash_readiness():
        if not row.model.lower().startswith("antminer "):
            continue
        commands = controlboard_install_selector._route_commands(row, "")
        route_kind = controlboard_install_selector._route_kind(row, commands)
        install_route_available = (
            controlboard_install_selector._persistent_install_route_available(
                row, commands
            )
        )
        runtime_route_available = (
            route_kind == "ssh-ota-or-runtime" and not install_route_available
        )
        usb_otg_recovery_available = any(
            command.startswith("dcent amlogic-unlock ") for command in commands
        )
        rows.append({
            "model": row.model,
            "control_board": row.control_board,
            "board_family": row.board_family,
            "board_target": row.board_target,
            "verdict": row.verdict,
            "toolbox_state": row.toolbox_state,
            "sdcard_state": row.sdcard_state,
            "route_kind": route_kind,
            "selection_scope": (
                "evidence_only"
                if route_kind
                in {"evidence-analysis", "evidence-assessment", "evidence-gap"}
                else "recovery_only"
                if route_kind == "vendor-recovery-media"
                else "install_route_guidance"
                if install_route_available
                else "route_guidance"
            ),
            "install_route_available": install_route_available,
            "runtime_route_available": runtime_route_available,
            "usb_otg_recovery_available": usb_otg_recovery_available,
            "install_route_selected": False,
            "commands": list(commands),
            "public_install_state": row.public_install_state,
            "install_path_class": row.install_path_class,
            "proof_ceiling": row.install_path_class or row.public_install_state or row.verdict,
            "blockers": list(row.blockers),
            "required_next_observations": list(row.next_steps),
            "selector_authorizes_execution": False,
            "selector_device_contact_authorized": False,
            "selector_network_contact_authorized": False,
            "selector_block_device_write_authorized": False,
            "selector_payload_substitution_authorized": False,
            "selector_persistent_install_authorized": False,
            "device_contact": "none",
            "destructive_execution": False,
        })
    return rows


def _coverage_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize install coverage without granting any selector authority."""

    by_family: dict[str, dict[str, int]] = {}
    by_route_kind: dict[str, int] = {}
    installable: list[dict[str, str]] = []
    runtime_guidance: list[dict[str, str]] = []
    host_artifacts: list[dict[str, str]] = []
    recovery_only: list[dict[str, str]] = []
    usb_otg_recovery: list[dict[str, str]] = []
    evidence_only: list[dict[str, str]] = []

    for row in rows:
        family = str(row.get("board_family", ""))
        route_kind = str(row.get("route_kind", ""))
        scope = str(row.get("selection_scope", ""))
        family_bucket = by_family.setdefault(
            family,
            {
                "rows": 0,
                "install_route_available": 0,
                "runtime_route_guidance": 0,
                "host_artifact_only": 0,
                "vendor_recovery_only": 0,
                "usb_otg_recovery": 0,
                "evidence_only": 0,
            },
        )
        family_bucket["rows"] += 1
        by_route_kind[route_kind] = by_route_kind.get(route_kind, 0) + 1
        entry = {
            "model": str(row.get("model", "")),
            "board_target": str(row.get("board_target", "")),
            "route_kind": route_kind,
            "verdict": str(row.get("verdict", "")),
        }
        if row.get("usb_otg_recovery_available") is True:
            family_bucket["usb_otg_recovery"] += 1
            usb_otg_recovery.append(entry)
        if row.get("install_route_available") is True:
            family_bucket["install_route_available"] += 1
            installable.append(entry)
        elif row.get("runtime_route_available") is True:
            family_bucket["runtime_route_guidance"] += 1
            runtime_guidance.append(entry)
        elif route_kind in {"host-artifact-only", "vendor-host-artifact"}:
            family_bucket["host_artifact_only"] += 1
            host_artifacts.append(entry)
        elif route_kind == "vendor-recovery-media" or scope == "recovery_only":
            family_bucket["vendor_recovery_only"] += 1
            recovery_only.append(entry)
        elif scope == "evidence_only" or route_kind.startswith("evidence"):
            family_bucket["evidence_only"] += 1
            evidence_only.append(entry)

    def _sorted(items: list[dict[str, str]]) -> list[dict[str, str]]:
        return sorted(items, key=lambda item: (item["board_target"], item["model"]))

    return {
        "total_antminer_rows": len(rows),
        "install_route_available_count": len(installable),
        "runtime_route_guidance_count": len(runtime_guidance),
        "host_artifact_only_count": len(host_artifacts),
        "vendor_recovery_only_count": len(recovery_only),
        "usb_otg_recovery_count": len(usb_otg_recovery),
        "evidence_only_count": len(evidence_only),
        "by_family": dict(sorted(by_family.items())),
        "by_route_kind": dict(sorted(by_route_kind.items())),
        "install_route_targets": _sorted(installable),
        "runtime_route_targets": _sorted(runtime_guidance),
        "host_artifact_targets": _sorted(host_artifacts),
        "vendor_recovery_targets": _sorted(recovery_only),
        "usb_otg_recovery_targets": _sorted(usb_otg_recovery),
        "evidence_only_targets": _sorted(evidence_only),
        "authority": {
            "selector_authorizes_execution": False,
            "selector_device_contact_authorized": False,
            "selector_network_contact_authorized": False,
            "selector_block_device_write_authorized": False,
            "selector_persistent_install_authorized": False,
            "device_contact": "none",
        },
    }


def _csv(payload: Mapping[str, Any]) -> str:
    identity = payload.get("identity") or {}
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=(
            "status",
            "selected",
            "miner_model",
            "board_family",
            "board_target",
            "controller",
            "soc",
            "pcb",
            "route_kind",
            "recommended_command",
            "toolbox_routes",
            "blockers",
            "required_next_observations",
        ),
    )
    writer.writeheader()
    writer.writerow(
        {
            "status": payload.get("status", "refused"),
            "selected": str(bool(payload.get("selected"))).lower(),
            "miner_model": identity.get("miner_model", ""),
            "board_family": identity.get("board_family", ""),
            "board_target": identity.get("board_target", ""),
            "controller": identity.get("controller", ""),
            "soc": identity.get("soc", ""),
            "pcb": identity.get("pcb", ""),
            "route_kind": payload.get("route_kind", ""),
            "recommended_command": payload.get("recommended_command", ""),
            "toolbox_routes": ";".join(payload.get("toolbox_routes", [])),
            "blockers": ";".join(payload.get("blockers", [])),
            "required_next_observations": ";".join(
                payload.get("required_next_observations", [])
            ),
        }
    )
    return output.getvalue()


def _print_selection(payload: Mapping[str, Any]) -> None:
    console = Console()
    identity = payload.get("identity") or {}
    selected = bool(payload.get("selected"))
    color = "yellow" if selected else "red"
    console.print(
        f"[{color}]Controller route: {payload.get('status', 'refused')}[/{color}]"
    )
    console.print("  device contact: none")
    console.print("  selector authorizes execution: false")
    if identity:
        console.print(
            f"  identity: {identity.get('miner_model', '')} / "
            f"{identity.get('board_family', '')} / {identity.get('board_target', '')}"
        )
        console.print(
            f"  controller: {identity.get('controller', '')} / "
            f"{identity.get('soc', '')} / {identity.get('pcb', '') or 'PCB not supplied'}"
        )
    if payload.get("route_kind"):
        console.print(f"  route kind: {payload.get('route_kind')}")
    if payload.get("recommended_command"):
        console.print(f"  next command: {payload.get('recommended_command')}")
    for blocker in payload.get("blockers", []):
        console.print(f"  [yellow]proof boundary:[/yellow] {blocker}")
    for item in payload.get("required_next_observations", []):
        console.print(f"  [red]needs observation:[/red] {item}")


def _print_targets(rows: list[dict[str, Any]]) -> None:
    summary = _coverage_summary(rows)
    Console().print(
        "[bold]Coverage:[/bold] "
        f"{summary['install_route_available_count']} install routes, "
        f"{summary['runtime_route_guidance_count']} runtime routes, "
        f"{summary['vendor_recovery_only_count']} vendor recovery targets, "
        f"{summary['usb_otg_recovery_count']} USB-OTG recovery targets, "
        f"{summary['host_artifact_only_count']} host-artifact targets, "
        f"{summary['evidence_only_count']} evidence-only targets "
        f"across {summary['total_antminer_rows']} Antminer rows."
    )
    table = Table(title="Antminer controller routes and evidence targets")
    table.add_column("Model")
    table.add_column("Controller")
    table.add_column("Target")
    table.add_column("Toolbox")
    table.add_column("SD")
    table.add_column("Ceiling")
    for row in rows:
        table.add_row(
            row["model"],
            row["control_board"],
            row["board_target"],
            row["toolbox_state"],
            row["sdcard_state"],
            row["verdict"],
        )
    Console().print(table)


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")
    if args.template:
        print(json.dumps(evidence_template(), indent=2))
        return 0
    if args.list_targets:
        rows = _target_rows()
        if output_format == "json":
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "kind": "controlboard_routes_and_evidence",
                        "device_contact": "none",
                        "coverage_summary": _coverage_summary(rows),
                        "rows": rows,
                    },
                    indent=2,
                )
            )
        elif output_format == "csv":
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=tuple(rows[0]) if rows else ())
            if rows:
                writer.writeheader()
                writer.writerows(rows)
            sys.stdout.write(output.getvalue())
        else:
            _print_targets(rows)
        return 0

    try:
        fingerprint_json = getattr(args, "fingerprint_json", None)
        if fingerprint_json:
            raw = observations_from_fingerprint(
                _load_evidence(Path(fingerprint_json).expanduser()),
                board_family=getattr(args, "board_family", None) or "",
                board_target=getattr(args, "board_target", None) or "",
                source_firmware=getattr(args, "source_firmware", None) or "",
            )
        else:
            raw = _load_evidence(Path(args.evidence).expanduser())
        payload = select_controlboard_install_route(raw).to_dict()
    except ValueError as exc:
        payload = _error_payload(str(exc))

    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        sys.stdout.write(_csv(payload))
    else:
        _print_selection(payload)
    return 0 if payload.get("selected") else 2
