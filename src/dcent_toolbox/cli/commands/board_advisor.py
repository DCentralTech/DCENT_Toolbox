# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent board-advisor` — offline SSH-access + DCENT_OS install playbook.

One honest answer per Antminer control-board family (XIL/BB/AML/CV) to:
"how do I enable SSH/get root, and how does DCENT_OS get onto this
board?" — including the documented workarounds for blocked lanes
(SD-boot rail, USB-OTG downgrade, UART console, control-board swap).

Offline-only and plan-only: this command never contacts a miner, never
authorizes execution, and every ``plan_command`` it shows is the
dry-run/plan form of a real command. Execution gates are described in
prose; nothing here emits ``--yes``.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from typing import Any, Mapping

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.board_install_advisor import (
    ADVISOR_FAMILIES,
    advisor_families_for_model,
    advisor_report_for_board_target,
    build_advisor_report,
)
from dcent_toolbox.core.stock_ota_coverage import build_stock_ota_coverage
from dcent_toolbox.core.installer_parity import build_installer_parity


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "board-advisor",
        help="Offline playbook: enable SSH/root + install DCENT_OS per control-board family",
        description=(
            "The complete access-and-install playbook for every Antminer "
            "control-board family (XIL/Zynq, BB/BeagleBone, AML/Amlogic, "
            "CV/CVitek): the SSH-enable ladder (with workarounds for locked "
            "stock), the DCENT_OS install routes, expected artifacts, and "
            "honest blocked-lane workarounds (SD rail, USB-OTG downgrade, "
            "UART console, control-board swap). Offline-only: never contacts "
            "a miner; never authorizes a write."
        ),
        epilog=(
            "Examples:\n"
            "  dcent board-advisor                        # all four families\n"
            "  dcent board-advisor --ota-coverage         # per-model S9→S21 stock→DCENT_OS OTA scoreboard\n"
            "  dcent board-advisor --family cv            # CVitek playbook + swap options\n"
            "  dcent board-advisor --board-target am3-s19k\n"
            "  dcent board-advisor --model 'S19j Pro'     # every board that model shipped on\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument(
        "--family",
        choices=ADVISOR_FAMILIES,
        help="Board family playbook (xil=Zynq, bb=BeagleBone, aml=Amlogic, cv=CVitek)",
    )
    selector.add_argument(
        "--board-target",
        metavar="TARGET",
        help="Exact board target from the enablement matrix or stock boot inputs (e.g. am2-s21e-hydro)",
    )
    selector.add_argument(
        "--model",
        metavar="MODEL",
        help="Miner model (e.g. 'S19j Pro'); lists every control board it shipped on — never unique-picks",
    )
    selector.add_argument(
        "--list-families",
        action="store_true",
        help="List the four advisor families with one-line summaries",
    )
    selector.add_argument(
        "--ota-coverage",
        action="store_true",
        help=(
            "Per-model stock→DCENT_OS OTA install coverage for every "
            "Antminer S9→S21 readiness row: executable today / writer-"
            "ready-after-unlock / capsule-missing / SD-only / swap-only, "
            "with the single named missing piece per class"
        ),
    )
    selector.add_argument(
        "--installer-parity",
        action="store_true",
        help=(
            "Third-party reference-installer parity map: every confirmed "
            "ability from the held release-0.16.4 RE corpus, each tagged "
            "have/partial/missing for DCENT_Toolbox"
        ),
    )
    parser.set_defaults(func=run)


def _list_families_payload() -> list[dict[str, str]]:
    return [
        {
            "family": "xil",
            "label": "XIL — Xilinx Zynq (AM1 S9-class / AM2 S17-S19-class)",
            "ssh_summary": "web-bypass cascade (pre-Jul-2019 + Jul-31-2019 proven); SD rail for any date",
        },
        {
            "family": "bb",
            "label": "BB — BeagleBone AM335x (BB18 S19j/S19j Pro)",
            "ssh_summary": "stock SSH on (miner:miner) + 22322 root privesc; UART J1 fallback",
        },
        {
            "family": "aml",
            "label": "AML — Amlogic A113D (S19j/S19k/S19XP/S21/T21-class)",
            "ssh_summary": "lock-window dependent: not locked / USB-OTG downgrade / Sept-2025+ blocked",
        },
        {
            "family": "cv",
            "label": "CV — CVitek CV1835 (C88/CB8/CB4)",
            "ssh_summary": "no software path for anyone; control-board swap is the workaround",
        },
    ]


def _print_families(rows: list[dict[str, str]]) -> None:
    table = Table(title="DCENT_OS board-advisor families (offline, plan-only)")
    table.add_column("Family")
    table.add_column("Boards")
    table.add_column("SSH / root access summary")
    for row in rows:
        table.add_row(row["family"], row["label"], row["ssh_summary"])
    Console().print(table)


def _installable_text(row: dict[str, Any]) -> str:
    """yes / with --accept-risk / no (operator policy 2026-10-06)."""
    if row.get("dcentos_installable"):
        return "yes"
    if row.get("installable_with_risk_ack"):
        return "with --accept-risk"
    return "no"


def _print_model_rows(rows: list[dict[str, Any]]) -> None:
    table = Table(title="Control boards for this miner model (never unique-picked)")
    table.add_column("Model")
    table.add_column("Board target")
    table.add_column("Family")
    table.add_column("Tier")
    table.add_column("DCENT_OS installable")
    table.add_column("Notes")
    for row in rows:
        native_sd = row.get("signed_native_sd")
        table.add_row(
            row["model"],
            row["board_target"],
            row["family"],
            "Signed development SD" if native_sd else row.get("install_tier_label", row["install_authorization"]),
            "SD preview" if native_sd else _installable_text(row),
            row["notes"],
        )
    console = Console()
    console.print(table)
    if rows and rows[0].get("ambiguous_model"):
        console.print(
            "[yellow]This model shipped on more than one control-board family. A model "
            "name alone never picks a board: observe the family first with "
            "`dcent fingerprint <ip>`.[/yellow]"
        )
    previews = [row["signed_native_sd"]["plan_command"] for row in rows if "signed_native_sd" in row]
    if previews:
        console.print("Confirm the exact controller target before using a signed SD preview.")
        for command in previews:
            console.print(command, markup=False)
    for row in rows:
        if stock_inputs := row.get("stock_boot_inputs"):
            _print_stock_boot_inputs(console, stock_inputs)
        if stock_recovery := row.get("stock_recovery"):
            _print_stock_recovery(console, stock_recovery)
        if management_model := row.get("signed_management_model"):
            for key in ("verify_command", "prepare_command"):
                if command := management_model.get(key):
                    console.print(command, markup=False)
        if model_media := row.get("signed_s23e_model") or row.get("signed_bbctrl_model"):
            for command in model_media["commands"]:
                console.print(command, markup=False)
        if held_sd := row.get("held_vendor_sd"):
            console.print(held_sd["analysis_command"], markup=False)


def _print_stock_boot_inputs(console: Console, preview: Mapping[str, Any]) -> None:
    console.print(f"Exact stock boot inputs for {preview['board_target']}", style="bold", markup=False)
    if selectors := preview.get("stock_hashboard_selectors"):
        console.print("Stock hashboard selectors  " + ", ".join(selectors), markup=False)
    elif selector := preview.get("stock_hashboard_selector"):
        console.print(f"Stock hashboard selector  {selector}", markup=False)
    for source in preview["source_artifacts"]:
        console.print(f"  {source}", markup=False)
    for key in ("plan_command", "inspect_command", "export_command", "verify_command", "resume_command"):
        if command := preview.get(key):
            console.print(command, markup=False)
    for command in preview.get("model_commands", ()):
        console.print(command, markup=False)
    console.print("This preview verifies ordinary files. Physical SD boot and persistent installation require separate qualification.")


def _stock_recovery_commands(preview: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        command
        for release in preview.get("releases", (preview,))
        for key in ("plan_command", "prepare_command", "resume_plan_command", "verify_command")
        if (command := release.get(key))
    )


def _print_stock_recovery(console: Console, preview: Mapping[str, Any]) -> None:
    console.print(f"Local stock recovery kit for {preview['board_target']}", style="bold", markup=False)
    for command in _stock_recovery_commands(preview):
        console.print(command, markup=False)
    console.print(preview["scope"], markup=False)


def _print_installer_parity(payload: Mapping[str, Any]) -> None:
    console = Console()
    console.print(
        "[bold]Reference-installer parity (held RE corpus, release 0.16.4) — evidence: "
        + payload["evidence_corpus"]
        + "[/bold]"
    )
    console.print(payload["summary"]["headline"] + "\n", style="dim")
    table = Table(title=f"Parity: {payload['summary']}")
    table.add_column("Ability")
    table.add_column("DCENT", justify="center")
    table.add_column("Reference mechanism (evidence-tagged)")
    table.add_column("DCENT gap")
    color = {"have": "green", "partial": "yellow", "missing": "red"}
    for row in payload["abilities"]:
        status = row["dcent_status"]
        table.add_row(
            row["ability"],
            f"[{color[status]}]{status}[/{color[status]}]",
            row["reference_how"],
            row["gap"] or "—",
        )
    console.print(table)
    console.print(
        payload["foreign_payload_policy"]
        + "\nOffline and plan-only; nothing here authorizes a write."
    )


def _print_ota_coverage(payload: Mapping[str, Any]) -> None:
    console = Console()
    summary = payload["summary"]
    console.print(
        "[bold]Stock → DCENT_OS OTA coverage (all Antminer readiness rows; "
        "offline, plan-only):[/bold]"
    )
    scoreboard = Table(title=None)
    scoreboard.add_column("Coverage class")
    scoreboard.add_column("Rows", justify="right")
    scoreboard.add_column("Models")
    for ota_class, entry in summary.items():
        if entry["rows"]:
            scoreboard.add_row(
                entry["label"], str(entry["rows"]), ", ".join(entry["models"])
            )
    console.print(scoreboard)
    console.print(
        payload["parity_note"] + " Missing piece per class:\n",
        style="dim",
    )
    table = Table(title="Per-model coverage")
    table.add_column("Model")
    table.add_column("Board target")
    table.add_column("Family")
    table.add_column("OTA class")
    table.add_column("Missing for OTA")
    for row in payload["rows"]:
        table.add_row(
            row["model"],
            row["board_target"],
            row["advisor_family"] or row["board_family"],
            row["ota_class"],
            row["missing_for_ota"].split(".")[0] + ".",
        )
    console.print(table)
    console.print(
        "Every row above is derived from the flash-readiness roster, the "
        "install-route registry, and the hardware-enablement matrix — no "
        "hand-maintained verdicts. Plan-only; nothing here authorizes a write."
    )


def _print_playbook(playbook: Mapping[str, Any]) -> None:
    console = Console()
    console.rule(f"[bold]{playbook['label']}[/bold]")
    console.print("  device contact: none   plan-only: true   authorizes execution: false")
    if management_model := playbook.get("signed_management_model"):
        console.print(management_model["proof_ceiling"])
        return
    if held_sd := playbook.get("held_vendor_sd"):
        console.print(held_sd["scope"], markup=False)
        console.print(held_sd["archive_name"], markup=False)
        console.print(f"SHA-256 {held_sd['archive_sha256']}")
        return
    if stock_recovery := playbook.get("stock_recovery"):
        _print_stock_recovery(console, stock_recovery)
        return
    if model_media := playbook.get("signed_s23e_model"):
        console.print("Signed S23e U2H QEMU model media", style="bold", markup=False)
        for command in model_media["commands"]:
            console.print(command, markup=False)
    if stock_inputs := playbook.get("stock_boot_inputs"):
        _print_stock_boot_inputs(console, stock_inputs)
        if not (playbook["install_paths"] or playbook["ssh_access_ladder"]):
            return
    console.print(f"  stock SSH state: {playbook['stock_ssh_state']}")
    if native_sd := playbook.get("signed_native_sd"):
        console.print("[bold]Signed native SD development image[/bold]")
        console.print(native_sd["proof_ceiling"])
        console.print(native_sd["plan_command"], markup=False)
        console.print("Use the independently trusted release key for this image. Physical SD boot and stock OTA remain pending.")
    if playbook.get("external_media_inspection_hint"):
        console.print("[bold]Review the exact signed SD image locally:[/bold]")
        console.print(playbook["external_media_inspection_hint"])

    ladder = Table(title="SSH / root access ladder (workarounds included)")
    ladder.add_column("#", justify="right")
    ladder.add_column("Kind")
    ladder.add_column("Step")
    ladder.add_column("Plan command")
    ladder.add_column("State")
    ladder.add_column("Applies to")
    for step in playbook["ssh_access_ladder"]:
        ladder.add_row(
            str(step["step"]),
            step["kind"],
            step["name"],
            step["plan_command"] or "—",
            step["state"],
            step["applies_to"],
        )
    console.print(ladder)

    if playbook["install_paths"]:
        routes = Table(title=f"DCENT_OS install routes ({len(playbook['install_paths'])})")
        routes.add_column("route_id")
        routes.add_column("class")
        routes.add_column("target")
        routes.add_column("outcome")
        for route in playbook["install_paths"]:
            routes.add_row(
                route["route_id"],
                route["route_class"],
                route["board_target"],
                route["planner_outcome"],
            )
        console.print(routes)
    else:
        console.print(
            "[red]No DCENT_OS install routes exist for this family "
            "(registry-level refusal).[/red]"
        )

    targets = playbook.get("dcentos_package_targets") or []
    if targets:
        pkgs = Table(title="DCENT_OS package targets (hardware-enablement matrix)")
        pkgs.add_column("board_target")
        pkgs.add_column("tier")
        pkgs.add_column("artifact")
        pkgs.add_column("mechanism")
        pkgs.add_column("public beta")
        for row in targets:
            pkgs.add_row(
                row["board_target"],
                row.get("install_tier_label", row["install_authorization"]),
                row["artifact_kind"],
                row["update_mechanism"],
                "yes" if row["public_beta_install"] else "no",
            )
        console.print(pkgs)

    if playbook.get("swap_options"):
        swap = Table(title="Control-board swap options (same miner model)")
        swap.add_column("Board target")
        swap.add_column("Family")
        swap.add_column("Tier")
        swap.add_column("DCENT_OS installable")
        swap.add_column("Notes")
        for row in playbook["swap_options"]:
            swap.add_row(
                row["board_target"],
                row["family"],
                row.get("install_tier_label", row["install_authorization"]),
                _installable_text(row),
                row["notes"],
            )
        console.print(swap)

    if playbook["blocked_lanes"]:
        console.print("[bold]Blocked lanes and honest workarounds:[/bold]")
        for lane in playbook["blocked_lanes"]:
            console.print(f"  [red]blocked:[/red] {lane['lane']}")
            console.print(f"    reason: {lane['reason']}")
            console.print(f"    [yellow]workaround:[/yellow] {lane['workaround']}")

    side = playbook.get("dcentos_side") or {}
    if side:
        console.print("[bold]DCENT_OS firmware side:[/bold]")
        if side.get("build_targets"):
            console.print(f"  build targets: {', '.join(side['build_targets'])}")
        console.print(f"  artifact: {side.get('artifact', '')}")
        for gap in side.get("gaps", ()):
            console.print(f"  [yellow]gap:[/yellow] {gap}")


def _playbook_csv_rows(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for playbook in payload["families"]:
        if stock_recovery := playbook.get("stock_recovery"):
            for release in stock_recovery.get("releases", (stock_recovery,)):
                detail = release.get("source_artifact", ", ".join(stock_recovery["source_artifacts"]))
                for section, key in (
                    ("stock_recovery_prepare_preview", "plan_command"),
                    ("stock_recovery_prepare", "prepare_command"),
                    ("stock_recovery_resume_preview", "resume_plan_command"),
                    ("stock_recovery_verify", "verify_command"),
                ):
                    if command := release.get(key):
                        rows.append({
                            "section": section, "family": playbook["family"], "key": stock_recovery["board_target"],
                            "plan_command": command, "state": "local_artifact_only", "detail": detail,
                        })
        if stock_inputs := playbook.get("stock_boot_inputs"):
            rows.append({
                "section": "stock_boot_input_preview", "family": playbook["family"],
                "key": stock_inputs["board_target"], "plan_command": stock_inputs["plan_command"],
                "state": "local_artifact_only", "detail": ", ".join(stock_inputs["source_artifacts"]),
            })
        if native_sd := playbook.get("signed_native_sd"):
            rows.append({
                "section": "signed_sd_inspection", "family": playbook["family"],
                "key": playbook["board_target"], "plan_command": native_sd["plan_command"],
                "state": "model_qualified", "detail": native_sd["proof_ceiling"],
            })
        if management_model := playbook.get("signed_management_model"):
            rows.append({
                "section": "signed_management_model", "family": playbook["family"],
                "key": playbook["board_target"], "plan_command": management_model["verify_command"],
                "state": "model_qualified", "detail": management_model["proof_ceiling"],
            })
        if model_media := playbook.get("signed_s23e_model"):
            rows.extend({
                "section": "signed_s23e_model", "family": playbook["family"], "key": playbook["board_target"],
                "plan_command": command, "state": "model_qualified", "detail": model_media["proof_ceiling"],
            } for command in model_media["commands"])
        if held_sd := playbook.get("held_vendor_sd"):
            rows.append({
                "section": "held_vendor_sd", "family": playbook["family"],
                "key": held_sd["archive_target"], "plan_command": held_sd["analysis_command"],
                "state": "local_artifact_only", "detail": held_sd["archive_sha256"],
            })
        if playbook.get("external_media_inspection_hint"):
            rows.append({
                "section": "signed_sd_local_inspection" if native_sd else "signed_sd_inspection",
                "family": playbook["family"],
                "key": playbook["board_target"], "plan_command": "",
                "state": "local_artifact_only",
                "detail": playbook["external_media_inspection_hint"],
            })
        for step in playbook["ssh_access_ladder"]:
            rows.append(
                {
                    "section": "ssh_ladder",
                    "family": playbook["family"],
                    "key": step["name"],
                    "plan_command": step["plan_command"],
                    "state": step["state"],
                    "detail": step["applies_to"],
                }
            )
        for route in playbook["install_paths"]:
            rows.append(
                {
                    "section": "install_route",
                    "family": playbook["family"],
                    "key": route["route_id"],
                    "plan_command": "",
                    "state": route["planner_outcome"],
                    "detail": route["route_class"],
                }
            )
        for lane in playbook["blocked_lanes"]:
            rows.append(
                {
                    "section": "blocked_lane",
                    "family": playbook["family"],
                    "key": lane["lane"],
                    "plan_command": "",
                    "state": "blocked",
                    "detail": lane["workaround"],
                }
            )
    return rows


def _write_csv(payload: Mapping[str, Any]) -> str:
    rows = _playbook_csv_rows(payload)
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=("section", "family", "key", "plan_command", "state", "detail"),
    )
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.list_families:
        rows = _list_families_payload()
        if output_format == "json":
            print(json.dumps(rows, indent=2))
        elif output_format == "csv":
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=("family", "label", "ssh_summary"))
            writer.writeheader()
            writer.writerows(rows)
            sys.stdout.write(output.getvalue())
        else:
            _print_families(rows)
        return 0

    try:
        if getattr(args, "installer_parity", False):
            payload = build_installer_parity()
            if output_format == "json":
                print(json.dumps(payload, indent=2))
            elif output_format == "csv":
                output = io.StringIO()
                writer = csv.DictWriter(
                    output,
                    fieldnames=(
                        "ability",
                        "reference_how",
                        "evidence",
                        "dcent_status",
                        "dcent_where",
                        "gap",
                    ),
                )
                writer.writeheader()
                for row in payload["abilities"]:
                    writer.writerow({field: row[field] for field in writer.fieldnames})
                sys.stdout.write(output.getvalue())
            else:
                _print_installer_parity(payload)
            return 0

        if getattr(args, "ota_coverage", False):
            payload = build_stock_ota_coverage()
            if output_format == "json":
                print(json.dumps(payload, indent=2))
            elif output_format == "csv":
                output = io.StringIO()
                writer = csv.DictWriter(
                    output,
                    fieldnames=(
                        "model",
                        "board_target",
                        "advisor_family",
                        "ota_class",
                        "ota_class_label",
                        "matrix_target",
                        "install_authorization",
                        "missing_for_ota",
                        "plan_command",
                    ),
                )
                writer.writeheader()
                for row in payload["rows"]:
                    writer.writerow({field: row[field] for field in writer.fieldnames})
                sys.stdout.write(output.getvalue())
            else:
                _print_ota_coverage(payload)
            return 0

        if args.model:
            rows = advisor_families_for_model(args.model)
            if output_format == "json":
                print(json.dumps(rows, indent=2))
            elif output_format == "csv":
                output = io.StringIO()
                writer = csv.DictWriter(
                    output,
                    fieldnames=(
                        "model",
                        "board_target",
                        "family",
                        "install_authorization",
                        "dcentos_installable",
                        "notes",
                    ),
                    # Additive tier fields (install_tier_label,
                    # installable_with_risk_ack) stay JSON-only so the CSV
                    # header contract is unchanged.
                    extrasaction="ignore",
                )
                writer.writeheader()
                for row in rows:
                    if preview := row.get("stock_boot_inputs"):
                        row = {**row, "notes": f"{row['notes']} Local preview: {preview['plan_command']}"}
                    if preview := row.get("stock_recovery"):
                        plans = " / ".join(release["plan_command"] for release in preview.get("releases", (preview,)))
                        row = {**row, "notes": f"{row['notes']} Local preview: {plans}"}
                    if preview := row.get("signed_management_model"):
                        row = {**row, "notes": f"{row['notes']}. Verify locally with {preview['verify_command']}"}
                    if preview := row.get("signed_s23e_model") or row.get("signed_bbctrl_model"):
                        row = {**row, "notes": f"{row['notes']}. {' / '.join(preview['commands'])}"}
                    if preview := row.get("held_vendor_sd"):
                        row = {**row, "notes": f"{row['notes']}. Verify locally with {preview['analysis_command']}"}
                    writer.writerow(row)
                sys.stdout.write(output.getvalue())
            else:
                _print_model_rows(rows)
            return 0

        if args.board_target:
            payload = advisor_report_for_board_target(args.board_target)
        else:
            payload = build_advisor_report(families=[args.family])
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not payload.get("swap_table_consistent", True):
        print(
            "error: control-board swap table is inconsistent with the enablement "
            f"matrix: {payload.get('swap_table_problems')}",
            file=sys.stderr,
        )
        return 2

    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        sys.stdout.write(_write_csv(payload))
    else:
        console = Console()
        shown_stock_commands = set()
        for playbook in payload["families"]:
            _print_playbook(playbook)
            if stock_recovery := playbook.get("stock_recovery"):
                shown_stock_commands.update(_stock_recovery_commands(stock_recovery))
        next_steps = [step for step in payload.get("next_steps", ()) if step not in shown_stock_commands]
        if next_steps:
            console.print(
                "\n[bold]Next steps:[/bold] "
                + " · ".join(next_steps)
            )
        console.print(
            "This advisor is offline and plan-only; it never authorizes execution. "
            "Support DCENT development: https://d-central.tech/fund/"
        )
    return 0
