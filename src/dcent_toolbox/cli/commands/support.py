# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""support command - generated support matrix from shipped code truth."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import tarfile
import tempfile
from pathlib import Path

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.antminer_roadmap import (
    build_antminer_roadmap,
    build_antminer_roadmap_dict,
    build_antminer_variant_discovery,
)
from dcent_toolbox.core.flash_readiness import (
    build_flash_readiness,
    build_flash_readiness_dict,
    build_install_readiness_dict,
)
from dcent_toolbox.core.support_matrix import build_support_matrix, build_support_matrix_dict


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "support",
        help="Show generated support matrix",
        description=(
            "Show a generated support matrix built from shipped backend metadata and "
            "currently test-backed planner truth. This stays proof-first: in-development "
            "combinations are omitted or explicitly marked as evidence gaps."
        ),
    )
    p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    p.add_argument(
        "--flash-readiness",
        action="store_true",
        help="Show operator-facing DCENT_OS flash readiness across Toolbox, SD-card, OTA, and USB paths",
    )
    p.add_argument(
        "--install-readiness",
        action="store_true",
        help=(
            "Show install-path readiness (SD boot vs Toolbox flash) with public-beta "
            "classification fields; aggregate public install GO stays false until "
            "HTTPS + dual clean-unit capstone"
        ),
    )
    p.add_argument(
        "--antminer-roadmap",
        action="store_true",
        help="Show planning-only Antminer S9-S23 preparedness roadmap from local RE/catalog data",
    )
    p.set_defaults(func=run)
    bundle = p.add_subparsers(dest="support_action").add_parser(
        "bundle", help="Package redacted evidence from a saved install JSON report or prepare a redacted local diagnostic archive",
    )
    bundle.add_argument("targets", nargs="?", help="Optional device address for local diagnostic archive mode")
    bundle.add_argument("--evidence", type=Path, help="Saved dcent install --json output")
    bundle.add_argument("--backup-manifest", type=Path, help="Matching unit backup manifest")
    bundle.add_argument("--output", "-o", type=Path, default=None, help="Local archive path")
    bundle.add_argument("--dry-run", "--plan", action="store_true", help="Show the collection plan without device contact")
    bundle.add_argument(
        "--backup-sha256",
        action="append",
        default=[],
        type=_parse_backup_digest,
        help="Include one operator-supplied backup digest (repeatable)",
    )
    bundle.set_defaults(func=_dispatch_bundle, redact=True)


def _parse_backup_digest(value: str) -> str:
    try:
        from dcent_toolbox.core.nano3s_install_warning import backup_digest
    except ImportError:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("expected a SHA-256 digest of a backup file")
        return value.lower()
    return backup_digest(value)


def _dispatch_bundle(args: argparse.Namespace) -> int:
    if getattr(args, "evidence", None) is not None:
        if getattr(args, "output", None) is None:
            args.output = Path("dcent-support.tar.gz")
        return run_bundle(args)
    if getattr(args, "targets", None):
        from .diag import run_bundle as diag_run_bundle
        args.targets = [args.targets] if isinstance(args.targets, str) else list(args.targets)
        if getattr(args, "output", None) is not None:
            args.output = str(args.output)
        return diag_run_bundle(args)
    print("Error: specify either --evidence <install-json> or a target device address.", file=sys.stderr)
    return 1


def run_bundle(args: argparse.Namespace) -> int:
    from dcent_toolbox.cli.commands.diag import redact_text
    from dcent_toolbox.core.native_sd_image import read_direct_snapshot

    try:
        receipt = json.loads(read_direct_snapshot(args.evidence, 8 * 1024 * 1024, label="install evidence"))
        if not isinstance(receipt, dict) or not isinstance(receipt.get("plans"), list) or not receipt["plans"]:
            raise ValueError("Expected an install report with target plans")
        backup = None
        if args.backup_manifest:
            backup = json.loads(read_direct_snapshot(args.backup_manifest, 65536, label="backup manifest"))
            if not isinstance(backup, dict) or not re.fullmatch("[a-fA-F0-9]{64}", str(backup.get("backup_sha256"))):
                raise ValueError("Backup manifest has no SHA-256")
        rows = []
        backup_matched = False
        for plan in receipt["plans"]:
            row = {key: plan.get(key) for key in ("board_family", "board_target", "source_firmware", "method")}
            row["package_version"] = (plan.get("package") or {}).get("version")
            row["model"] = (plan.get("identity") or {}).get("model")
            row["route"] = (plan.get("planner") or {}).get("route_id")
            # Keep the structured preflight log. Free-form command output and
            # paths may contain credentials even when no recognizable key labels them.
            row = {key: redact_text(value) for key, value in row.items() if isinstance(value, str)}
            row["checks"] = [
                {"severity": redact_text(check["severity"]), "label": redact_text(check["label"])}
                for check in plan.get("checks", [])
                if isinstance(check.get("severity"), str) and isinstance(check.get("label"), str)
            ]
            if row.get("board_target") in ("cv1835-s19jpro-bhb42601", "cv1835-s19kpro-nopic-bhb56902"):
                for decision in ("risk_acknowledged", "origin_acknowledged"):
                    if type(plan.get(decision)) is bool:
                        row[decision] = plan[decision]
            if (backup and backup.get("miner_ip") and backup["miner_ip"] == plan.get("ip")
                    and backup.get("board_target") and backup["board_target"] == plan.get("board_target")):
                row["reported_backup_sha256"] = backup["backup_sha256"].lower()
                backup_matched = True
            rows.append(row)
        if backup and not backup_matched:
            raise ValueError("Backup identity does not match a plan in this report")
        data = json.dumps({"redacted": True, "plans": rows}, indent=2).encode("utf-8")
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as temporary:
            staged = Path(temporary.name)
        try:
            with tarfile.open(staged, mode="w:gz") as archive:
                info = tarfile.TarInfo("install-evidence.json")
                info.size = len(data)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(data))
            os.link(staged, args.output)
        finally:
            staged.unlink(missing_ok=True)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        print(f"Could not create support bundle ({type(exc).__name__}). Check the report, backup identity and output path.", file=sys.stderr)
        return 2
    print(args.output)
    return 0


def _join(values: tuple[str, ...] | list[str]) -> str:
    return ";".join(values)


def _board_display(row) -> str:
    if row.kind != "install":
        return "-"
    family = row.board_family or "unknown"
    target = row.board_target or "unknown"
    if target in ("", "unknown"):
        return family
    return f"{family}/{target}"


def _row_identifier(row) -> str:
    return row.backend_id if row.kind == "backend" else row.route_id


def _row_status(row) -> str:
    return "shipped-backend" if row.kind == "backend" else row.planner_outcome


def _row_summary(row) -> str:
    if row.kind == "backend":
        return f"transports={_join(row.transports)} caps={_join(row.capabilities)}"
    summary = []
    if row.install_method:
        summary.append(f"method={row.install_method}")
    if row.capabilities:
        summary.append(f"requires={_join(row.capabilities)}")
    if row.local_inputs:
        summary.append(f"inputs={_join(row.local_inputs)}")
    if row.bundled_dependencies:
        summary.append(f"bundled={_join(row.bundled_dependencies)}")
    if row.proof_scope:
        summary.append(f"scope={row.proof_scope}")
    if row.notes:
        summary.append(row.notes)
    return " | ".join(summary)


def _format_support_csv() -> str:
    output = io.StringIO()
    rows = build_support_matrix()
    fieldnames = [
        "kind",
        "firmware",
        "backend_id",
        "board_family",
        "device_family",
        "board_target",
        "planner_outcome",
        "route_id",
        "install_method",
        "is_dcent_os_install",
        "install_target_state",
        "install_availability",
        "install_maturity",
        "capabilities",
        "transports",
        "local_inputs",
        "bundled_dependencies",
        "proof_scope",
        "notes",
        "proof",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({
            "kind": row.kind,
            "firmware": row.firmware,
            "backend_id": row.backend_id,
            "board_family": row.board_family,
            "device_family": row.device_family,
            "board_target": row.board_target,
            "planner_outcome": row.planner_outcome,
            "route_id": row.route_id,
            "install_method": row.install_method,
            "is_dcent_os_install": str(row.is_dcent_os_install).lower(),
            "install_target_state": row.install_target_state,
            "install_availability": row.install_availability,
            "install_maturity": row.install_maturity,
            "capabilities": _join(row.capabilities),
            "transports": _join(row.transports),
            "local_inputs": _join(row.local_inputs),
            "bundled_dependencies": _join(row.bundled_dependencies),
            "proof_scope": row.proof_scope,
            "notes": row.notes,
            "proof": _join(row.proof),
        })
    return output.getvalue()


def _format_flash_readiness_csv() -> str:
    output = io.StringIO()
    rows = build_flash_readiness()
    fieldnames = [
        "model",
        "control_board",
        "board_family",
        "board_target",
        "toolbox_state",
        "toolbox_routes",
        "sdcard_state",
        "sdcard_commands",
        "source_inspection_commands",
        "artifacts",
        "blockers",
        "next_steps",
        "verdict",
        "public_install_state",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({
            "model": row.model,
            "control_board": row.control_board,
            "board_family": row.board_family,
            "board_target": row.board_target,
            "toolbox_state": row.toolbox_state,
            "toolbox_routes": _join(row.toolbox_routes),
            "sdcard_state": row.sdcard_state,
            "sdcard_commands": _join(row.sdcard_commands),
            "source_inspection_commands": _join(row.source_inspection_commands),
            "artifacts": _join(row.artifacts),
            "blockers": _join(row.blockers),
            "next_steps": _join(row.next_steps),
            "verdict": row.verdict,
            "public_install_state": row.public_install_state or row.verdict,
        })
    return output.getvalue()


def _format_antminer_roadmap_csv() -> str:
    output = io.StringIO()
    rows = build_antminer_roadmap()
    fieldnames = [
        "generation",
        "model_line",
        "representative_models",
        "control_board_families",
        "board_targets",
        "asic_families",
        "image_targets",
        "toolbox_state",
        "firmware_image_state",
        "flash_policy",
        "blockers",
        "next_steps",
        "evidence",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({
            "generation": row.generation,
            "model_line": row.model_line,
            "representative_models": _join(row.representative_models),
            "control_board_families": _join(row.control_board_families),
            "board_targets": _join(row.board_targets),
            "asic_families": _join(row.asic_families),
            "image_targets": _join(row.image_targets),
            "toolbox_state": row.toolbox_state,
            "firmware_image_state": row.firmware_image_state,
            "flash_policy": row.flash_policy,
            "blockers": _join(row.blockers),
            "next_steps": _join(row.next_steps),
            "evidence": _join(row.evidence),
        })
    return output.getvalue()


def _print_support_table(console: Console) -> None:
    rows = build_support_matrix()
    table = Table(title=f"Support Matrix ({len(rows)})")
    table.add_column("Kind", style="cyan", no_wrap=True)
    table.add_column("Firmware")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Install")
    table.add_column("Identifier")
    table.add_column("Summary")

    for row in rows:
        table.add_row(
            row.kind,
            row.firmware,
            _board_display(row),
            _row_status(row),
            row.install_target_state or "-",
            _row_identifier(row),
            _row_summary(row),
        )

    console.print(table)


def _print_flash_readiness_table(console: Console) -> None:
    rows = build_flash_readiness()
    table = Table(title=f"DCENT_OS Flash Readiness ({len(rows)})")
    table.add_column("Miner", style="cyan", no_wrap=True)
    table.add_column("Control Board")
    table.add_column("Target")
    table.add_column("Toolbox")
    table.add_column("SD Card")
    table.add_column("Verdict")
    table.add_column("Public Install")
    table.add_column("Blockers")

    for row in rows:
        target = row.board_target if row.board_target != "unknown" else row.board_family
        table.add_row(
            row.model,
            row.control_board,
            target,
            row.toolbox_state,
            row.sdcard_state,
            row.verdict,
            row.public_install_state or row.verdict,
            "\n".join(row.blockers) if row.blockers else "none",
        )

    console.print(table)


def _print_antminer_roadmap_table(console: Console) -> None:
    rows = build_antminer_roadmap()
    table = Table(title=f"Antminer S9-S23 Preparedness Roadmap ({len(rows)})")
    table.add_column("Gen", style="cyan", no_wrap=True)
    table.add_column("Model Line")
    table.add_column("Board Families")
    table.add_column("Board Targets")
    table.add_column("Images")
    table.add_column("Policy")
    table.add_column("Blockers")

    for row in rows:
        table.add_row(
            row.generation,
            row.model_line,
            "\n".join(row.control_board_families),
            "\n".join(row.board_targets) if row.board_targets else "none",
            "\n".join(row.image_targets) if row.image_targets else "none",
            row.flash_policy,
            "\n".join(row.blockers) if row.blockers else "none",
        )

    console.print(table)
    variants = build_antminer_variant_discovery()
    identity = Table(title=f"Antminer held-evidence identities ({len(variants)})")
    identity.add_column("Model", style="cyan")
    identity.add_column("Identity evidence")
    identity.add_column("Install availability")
    identity.add_column("Maturity")
    identity.add_column("Next step")
    for row in variants:
        identity.add_row(
            str(row["marketing_model"]),
            str(row["identity_evidence"]),
            str(row["install_availability"]),
            str(row["install_maturity"]),
            str(row["next_step"]),
        )
    console.print(identity)
    console.print(
        "[dim]Marketing identity is informational; it never authorizes a board target or writer.[/dim]"
    )


def _print_install_readiness_table(console: Console) -> None:
    """Human table for install-path classification (SD vs Toolbox)."""
    rows = build_flash_readiness()
    table = Table(title=f"DCENT_OS Install-Path Readiness ({len(rows)}) — public GO=false")
    table.add_column("Miner", style="cyan", no_wrap=True)
    table.add_column("Target")
    table.add_column("SD boot class")
    table.add_column("Toolbox install class")
    table.add_column("Install-path class")
    table.add_column("SD state")
    table.add_column("Toolbox state")

    for row in rows:
        target = row.board_target if row.board_target != "unknown" else row.board_family
        table.add_row(
            row.model,
            target,
            row.sd_boot_class or row.sdcard_state,
            row.toolbox_install_class or row.toolbox_state,
            row.install_path_class or (row.public_install_state or row.verdict),
            row.sdcard_state,
            row.toolbox_state,
        )

    console.print(table)
    console.print(
        "[dim]Source: flash_readiness + install-path campaign. "
        "Aggregate public install GO is false until HTTPS + dual clean-unit capstone.[/dim]"
    )


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    flash_readiness = getattr(args, "flash_readiness", False)
    install_readiness = getattr(args, "install_readiness", False)
    antminer_roadmap = getattr(args, "antminer_roadmap", False)

    if fmt == "json":
        if antminer_roadmap:
            data = build_antminer_roadmap_dict()
        elif install_readiness:
            data = build_install_readiness_dict()
        elif flash_readiness:
            data = build_flash_readiness_dict()
        else:
            data = build_support_matrix_dict()
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
    elif fmt == "csv":
        if antminer_roadmap:
            sys.stdout.write(_format_antminer_roadmap_csv())
        elif install_readiness or flash_readiness:
            # Same columns as flash readiness CSV (includes install-path fields via to_dict path for JSON)
            sys.stdout.write(_format_flash_readiness_csv())
        else:
            sys.stdout.write(_format_support_csv())
    elif antminer_roadmap:
        _print_antminer_roadmap_table(console)
    elif install_readiness:
        _print_install_readiness_table(console)
    elif flash_readiness:
        _print_flash_readiness_table(console)
    else:
        _print_support_table(console)
