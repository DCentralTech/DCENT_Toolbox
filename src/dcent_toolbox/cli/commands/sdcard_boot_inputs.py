# SPDX-License-Identifier: GPL-3.0-only
"""Expose exact, ordinary-file stock boot-input custody."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import sys

from dcent_toolbox.core import (
    am3_bb_merged_stock_boot_inputs, am3_bb_stock_boot_inputs, amlogic_s19_stock_boot_inputs,
    cv1835_stock_boot_inputs, s23e_sd_inputs,
)
from dcent_toolbox.core.zynq_stock_boot_inputs import (
    BootInputExportError,
    SUPPORTED_TARGETS,
    process_stock_boot_inputs,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "boot-inputs", help="Inspect, export, resume or verify exact stock boot inputs",
        description="Verify exact Zynq, Cvitek, BBCtrl and Amlogic stock BMUs or BBCtrl stock recovery ZIPs on Linux.",
    )
    actions = parser.add_subparsers(dest="boot_inputs_action", required=True)
    for action, help_text in (("inspect", "Check the original release and authenticate its boot roles"),
                              ("export", "Export authenticated boot roles to a new ordinary directory"),
                              ("resume", "Complete an interrupted export after checking all existing bytes"),
                              ("verify", "Recheck the original release and verify every exported byte")):
        child = actions.add_parser(action, help=help_text)
        child.add_argument(
            "--board-target",
            choices=(SUPPORTED_TARGETS + cv1835_stock_boot_inputs.SUPPORTED_TARGETS
                     + am3_bb_stock_boot_inputs.SUPPORTED_TARGETS + am3_bb_merged_stock_boot_inputs.SUPPORTED_TARGETS
                     + amlogic_s19_stock_boot_inputs.SUPPORTED_TARGETS
                     + (s23e_sd_inputs.TARGET,)),
            required=True,
        )
        child.add_argument("--stock-bmu", "--stock-archive", type=Path, required=True,
                           help="Exact original stock BMU or BBCtrl recovery ZIP")
        if action != "inspect":
            child.add_argument("--directory", type=Path, required=True,
                               help="New ordinary directory for export or existing export for resume or verify")
        child.set_defaults(func=run)


def _emit(payload, output_format):
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    summary = {"board_target": payload["board_target"], "action": payload["action"], "state": payload["state"],
               "scope": payload["proof_scope"], "output_created": payload["output_created"]}
    if "receipt" in payload:
        receipt = payload["receipt"]
        source = receipt["source_archive"] if "source_archive" in receipt else receipt["source_bmu"]
        summary.update(stock_release=receipt.get("stock_release", receipt.get("stock_version")), stock_subtype=receipt["stock_subtype"],
                       bundled_root=receipt.get("bundled_root"), sha256=source["sha256"],
                       role_files=len(receipt["files"]), directory=payload["directory"],
                       output_readback_matches=payload["output_readback_matches"])
        if receipt.get("stock_recovery_can_write_nand_on_boot"):
            summary["stock_recovery_can_write_nand_on_boot"] = True
        if "selected_inner_bmu" in receipt:
            family = receipt.get("stock_control_family")
            if family is None:
                family = "Cvitek" if payload["board_target"] in cv1835_stock_boot_inputs.SUPPORTED_TARGETS else "Zynq"
            summary.update(selected_inner_sha256=receipt["selected_inner_bmu"]["sha256"],
                           issuer_scope=f"selected {family} inner BMU and its components")
        if "existing_output_reused" in payload:
            summary.update(existing_output_reused=payload["existing_output_reused"],
                           already_complete=payload["already_complete"],
                           retained_prefix_bytes=payload["retained_prefix_bytes"])
    else:
        summary["reason"] = payload["reason"]
        if "next_action" in payload:
            summary["next_action"] = payload["next_action"]
    if output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
        return
    stream = sys.stderr if "reason" in payload else sys.stdout
    for name, value in summary.items():
        if value is not None:
            print(f"{name.replace('_', ' ').capitalize()}  {value}", file=stream)


def run(args: argparse.Namespace) -> int:
    action, target = args.boot_inputs_action, args.board_target
    scope = {"board_target": target, "action": action, "proof_scope": "authenticated ordinary stock boot inputs",
             "boot_or_install_authority": False, "device_write_performed": False,
             "physical_boot_verified": False, "resident_loader_admission_verified": False,
             "device_contact": "none", "network_contact": "none"}
    try:
        process = process_stock_boot_inputs
        if target in am3_bb_stock_boot_inputs.SUPPORTED_TARGETS:
            scope["proof_scope"] = "exact held stock recovery input custody"
            process = am3_bb_stock_boot_inputs.process_stock_boot_inputs
        elif target in am3_bb_merged_stock_boot_inputs.SUPPORTED_TARGETS:
            process = am3_bb_merged_stock_boot_inputs.process_stock_boot_inputs
        elif target in cv1835_stock_boot_inputs.SUPPORTED_TARGETS:
            process = cv1835_stock_boot_inputs.process_stock_boot_inputs
        elif target in amlogic_s19_stock_boot_inputs.SUPPORTED_TARGETS:
            scope["proof_scope"] = "authenticated ordinary Amlogic stock package and opaque datafile"
            process = amlogic_s19_stock_boot_inputs.process_stock_boot_inputs
        elif target == s23e_sd_inputs.TARGET:
            process = s23e_sd_inputs.process_stock_boot_inputs
        result = process(target, args.stock_bmu, action, getattr(args, "directory", None))
    except (OSError, ValueError) as error:
        created = isinstance(error, BootInputExportError) and error.output_created
        retry = {"next_action": "boot-inputs resume using the same board target, original release, and directory"} if created else {}
        _emit({**scope, "state": "stock_boot_inputs_refused", "reason": str(error), "output_created": created,
               "output_readback_matches": False, **retry}, args.output_format)
        return 2
    _emit({**scope, **result, "output_created": action == "export"}, args.output_format)
    return 0
