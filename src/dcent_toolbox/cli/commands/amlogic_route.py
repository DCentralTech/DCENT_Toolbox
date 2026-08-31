# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline, exact-identity Amlogic installation route selection."""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
import sys
from typing import Any, Mapping

from rich.console import Console

from dcent_toolbox.core.amlogic_first_install_evidence import (
    inspect_amlogic_first_install_source,
)
from dcent_toolbox.core.amlogic_install_probe import (
    AmlogicInstallEvidence,
    probe_amlogic_install,
)
from dcent_toolbox.core.amlogic_package_evidence import assess_amlogic_package_model
from dcent_toolbox.core.amlogic_signed_handler_evidence import (
    AMLOGIC_SIGNED_HANDLER_PROFILES,
    inspect_amlogic_signed_handler,
)
from dcent_toolbox.core.amlogic_offline_transaction import (
    load_amlogic_transaction_spec,
    plan_amlogic_offline_transaction,
)


MAX_EVIDENCE_BYTES = 1024 * 1024

EVIDENCE_TEMPLATE: dict[str, Any] = {
    "_instructions": (
        "Record independently observed values from one control board. "
        "Do not infer PCB or storage geometry from the miner model."
    ),
    "_model_coverage": {
        "experimental_package_targets": {
            "S19j Pro": "am3-s19jpro-aml",
            "S19 XP": "am3-s19xp",
            "S19j XP": "am3-s19jxp",
            "S19k Pro": "am3-s19k",
            "S21": "am3-s21",
            "S21 Pro": "am3-s21pro",
            "S21 XP": "am3-s21xp",
            "T21": "am3-t21",
        },
        "exact_refusals": {
            "S19": "ambiguous: collect exact S19 (88) or S19 (126) identity",
            "S19 Pro": "exact encrypted controller image; plaintext runtime proof missing",
            "S19j": "no exact plain-S19j A113D runtime",
            "S19j Pro+": (
                "exact AMLCtrl_BHB42XXX and runtime held; exact hashboard geometry and "
                "DCENT package target missing"
            ),
            "S21+": (
                "exact BM1370/55 topology; stale BM1368 derivative rejected; exact "
                "revision, PIC, PSU, and storage target unresolved"
            ),
        },
        "wrong_controller_lane": {
            "S9": "Zynq AM1; delegate to the AM1 selector",
        },
    },
    "_lock_epoch_guidance": {
        "pre_lock": (
            "before 2024-03-01; still requires an observed root shell or exact signed handler"
        ),
        "usb_window": ("2024-03-01 through 2025-08-31; date alone never proves handler acceptance"),
        "usb_blocked": (
            "2025-09-01+; generic web/USB recovery refused unless an already-held root "
            "shell or exact model-matched accepted signed handler is observed"
        ),
        "package_target_is_not_lock_override": True,
    },
    "model_observations": [],
    "pcb_observations": [],
    "soc_observations": [],
    "source_firmware_observations": [],
    "stock_firmware_dates": [],
    "lock_epoch_observations": [],
    "dcent_package_target_observations": [],
    "vendor_package_target_observations": [],
    "storage_observations": [
        {
            "_instructions": "Replace with observed values; these are the required DCENT layout.",
            "mtd_device": "/dev/mtd5",
            "rootfs_offset": "0x05100000",
            "rootfs_window": "0x02800000",
            "erase_size": "0x00020000",
            "erase_count": 320,
            "recovery_flag_offset": "0x04D00000",
        }
    ],
    "root_shell_observations": [],
    "rootfs_window_observations": [],
    "sd_slot_observations": [],
    "sd_handler_observations": [],
    "micro_usb_observations": [],
    "usb_world_mode_handler_observations": [],
    "recovery_media_signed_observations": [],
    "recovery_model_observations": [],
    "evidence_refs": [],
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "amlogic-route",
        help="Select an exact Amlogic install route from offline evidence; no device contact",
        description=(
            "Consume observations already collected for one Antminer A113D control board. "
            "The selector refuses identity, layout, package, access, and recovery gaps. "
            "It never contacts a miner and never authorizes or performs a flash. "
            "S19k Pro: Lab tryable beta — not customer install / not stock (see "
            "internal development notes)."
        ),
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--evidence",
        metavar="FILE",
        help="JSON evidence object for exactly one control board",
    )
    source.add_argument(
        "--template",
        action="store_true",
        help="Print a JSON evidence template and exit",
    )
    source.add_argument(
        "--assess-model",
        metavar="MODEL",
        help=(
            "Explain the bounded held-evidence ceiling for an exact A113D model target; "
            "no model-to-PCB inference"
        ),
    )
    source.add_argument(
        "--transaction",
        metavar="FILE",
        help=(
            "Prepare a package/backup/restore-bound Experimental transaction offline; "
            "never contacts hardware or authorizes a write"
        ),
    )
    source.add_argument(
        "--inspect-source",
        metavar="PATH",
        help=(
            "Inspect one local BMU or extracted Amlogic bundle for exact model, "
            "lock, erase, backup, and package evidence; never extracts or executes"
        ),
    )
    source.add_argument(
        "--inspect-signed-handler",
        metavar="ARTIFACT",
        help=(
            "Inspect a hash-pinned stock BMU and optional recovery/handler assets; "
            "requires --package-target, --observed-pcb, and --observed-subtype"
        ),
    )
    parser.add_argument(
        "--package-target",
        choices=tuple(sorted(AMLOGIC_SIGNED_HANDLER_PROFILES)),
        help="Explicit DCENT_OS package target for --inspect-signed-handler",
    )
    parser.add_argument(
        "--observed-pcb",
        metavar="PCB",
        help="Directly observed C76/C81/C83/CBE marking; never inferred from model",
    )
    parser.add_argument(
        "--observed-subtype",
        metavar="SUBTYPE",
        help="Exact runtime /etc/subtype value for the signed-handler dispatch gate",
    )
    parser.add_argument(
        "--fileparser",
        metavar="FILE",
        help="Optional local FileParser binary to hash and classify without executing it",
    )
    parser.add_argument(
        "--recovery-bundle",
        metavar="DIR",
        help="Optional local Amlogic world-mode/card-burn directory to inventory",
    )
    parser.set_defaults(func=run)


def _load_evidence(path: Path) -> Mapping[str, Any]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_EVIDENCE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read evidence file: {exc}") from exc
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"evidence file is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("evidence JSON must be one object, not a list or scalar")
    return value


def _error_payload(message: str) -> dict[str, Any]:
    return {
        "status": "refused",
        "admitted": False,
        "prepared": False,
        "execution_authorized": False,
        "install_authorized": False,
        "first_install_authorized": False,
        "recovery_authorized": False,
        "persistent_update_authorized": False,
        "handler_acceptance_proven": False,
        "device_contact": "none",
        "destructive_execution": False,
        "blockers": [message],
    }


def _csv(payload: Mapping[str, Any]) -> str:
    identity = payload.get("identity") or {}
    route = payload.get("route") or {}
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=(
            "status",
            "admitted",
            "device_contact",
            "destructive_execution",
            "model",
            "pcb",
            "dcent_package_target",
            "route_id",
            "blockers",
            "required_evidence",
        ),
    )
    writer.writeheader()
    writer.writerow(
        {
            "status": payload.get("status", "refused"),
            "admitted": payload.get("admitted", False),
            "device_contact": payload.get("device_contact", "none"),
            "destructive_execution": payload.get("destructive_execution", False),
            "model": identity.get("model", payload.get("model_id", "")),
            "pcb": identity.get("pcb", ""),
            "dcent_package_target": identity.get("dcent_package_target", ""),
            "route_id": route.get("route_id", ""),
            "blockers": "; ".join(payload.get("blockers", [])),
            "required_evidence": "; ".join(payload.get("required_evidence", [])),
        }
    )
    return output.getvalue()


def _print_table(payload: Mapping[str, Any]) -> None:
    console = Console()
    identity = payload.get("identity") or {}
    route = payload.get("route") or {}
    admitted = bool(payload.get("admitted"))
    prepared = bool(payload.get("prepared"))
    color = "yellow" if admitted or prepared else "red"
    console.print(f"[{color}]Amlogic route: {payload.get('status', 'refused')}[/{color}]")
    console.print("  device contact: none")
    console.print("  destructive execution: false")
    if "execution_authorized" in payload:
        console.print("  execution authorized: false")
    if payload.get("transaction_id"):
        console.print(f"  transaction: {payload.get('transaction_id')}")
    if payload.get("model_id"):
        console.print(
            f"  package assessment: {payload.get('marketing_name')} ({payload.get('model_id')})"
        )
        console.print(f"  package target: {payload.get('package_target') or 'none'}")
        console.print(f"  PCB inferred: {str(bool(payload.get('pcb_inferred'))).lower()}")
    if identity:
        console.print(
            f"  identity: {identity.get('model')} / {identity.get('pcb')} / {identity.get('soc')}"
        )
        console.print(f"  package target: {identity.get('dcent_package_target')}")
    if route:
        console.print(f"  experimental plan: {route.get('route_id')}")
        for phase in route.get("phases", []):
            console.print(f"    - {phase}")
    for blocker in payload.get("blockers", []):
        console.print(f"  [red]blocked:[/red] {blocker}")
    for requirement in payload.get("required_evidence", []):
        console.print(f"  [yellow]needs evidence:[/yellow] {requirement}")


def run(args: argparse.Namespace) -> int:
    if args.template:
        print(json.dumps(EVIDENCE_TEMPLATE, indent=2))
        return 0

    output_format = getattr(args, "output_format", "table")
    assess_model = getattr(args, "assess_model", None)
    transaction = getattr(args, "transaction", None)
    inspect_source = getattr(args, "inspect_source", None)
    inspect_signed_handler = getattr(args, "inspect_signed_handler", None)
    handler_options = (
        getattr(args, "package_target", None),
        getattr(args, "observed_pcb", None),
        getattr(args, "observed_subtype", None),
        getattr(args, "fileparser", None),
        getattr(args, "recovery_bundle", None),
    )
    if inspect_signed_handler:
        package_target, observed_pcb, observed_subtype, fileparser, recovery = handler_options
        missing = [
            flag
            for flag, value in (
                ("--package-target", package_target),
                ("--observed-pcb", observed_pcb),
                ("--observed-subtype", observed_subtype),
            )
            if not value
        ]
        if missing:
            payload = _error_payload(
                "--inspect-signed-handler requires explicit " + ", ".join(missing)
            )
        else:
            try:
                payload = inspect_amlogic_signed_handler(
                    Path(inspect_signed_handler).expanduser(),
                    package_target=package_target,
                    observed_pcb=observed_pcb,
                    observed_subtype=observed_subtype,
                    fileparser_path=(Path(fileparser).expanduser() if fileparser else None),
                    recovery_bundle=(Path(recovery).expanduser() if recovery else None),
                ).to_dict()
            except (OSError, TypeError, ValueError) as exc:
                payload = _error_payload(str(exc))
    elif any(handler_options):
        payload = _error_payload("signed-handler options require --inspect-signed-handler ARTIFACT")
    elif inspect_source:
        try:
            payload = inspect_amlogic_first_install_source(inspect_source).to_dict()
        except (OSError, TypeError, ValueError) as exc:
            payload = _error_payload(str(exc))
    elif transaction:
        try:
            transaction_path = Path(transaction).expanduser()
            specification = load_amlogic_transaction_spec(transaction_path)
            payload = plan_amlogic_offline_transaction(
                specification, base_dir=transaction_path.parent
            ).to_dict()
        except (TypeError, ValueError) as exc:
            payload = _error_payload(str(exc))
    elif assess_model:
        payload = assess_amlogic_package_model(assess_model).to_dict()
        # P0 S19k honesty overlay on assess surfaces.
        try:
            from dcent_toolbox.core.s19k_honesty import (
                is_s19k_model_token,
                merge_honesty_into_dict,
                s19k_honesty_flags,
            )

            if is_s19k_model_token(str(assess_model)) or is_s19k_model_token(
                str(payload.get("model_id") or "")
            ):
                flags = s19k_honesty_flags(
                    board_target="amlogic-s19k",
                    firmware="stock",
                    route_id="stock-bitmain-first-install",
                    planner_outcome="supported",
                )
                payload = merge_honesty_into_dict(payload, flags)
                # Customer-facing must not read as stock_go even if package
                # assessment marks install_authorized for lab package builds.
                payload["customer_facing_label"] = flags.customer_facing_label
                payload["route_status"] = flags.route_status
                payload["flash_allowed"] = False
                payload["customer_writable"] = False
                payload["mining_claimed"] = False
        except Exception as exc:  # noqa: BLE001
            payload = dict(payload)
            payload.setdefault("honesty_overlay_error", str(exc))
    else:
        try:
            mapping = _load_evidence(Path(args.evidence).expanduser())
            evidence = AmlogicInstallEvidence.from_mapping(mapping)
            payload = probe_amlogic_install(evidence).to_dict()
        except (TypeError, ValueError) as exc:
            payload = _error_payload(str(exc))

    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        sys.stdout.write(_csv(payload))
    else:
        _print_table(payload)
    return 0 if payload.get("admitted") or payload.get("prepared") else 2
