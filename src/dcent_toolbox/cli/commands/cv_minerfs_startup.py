# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Consumed host-only CV full-p3 startup artifact preparation and verification."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from dcent_toolbox.core.cv_minerfs_startup_artifact import (
    CvMinerfsArtifactError, load_cv_minerfs_artifact, prepare_cv_minerfs_artifact,
)
from dcent_toolbox.core.cv_diagnostic_runtime_package import (
    ARCHIVE_FILE, RUNTIME_BINDING_FILE, CvDiagnosticRuntimeError,
    prepare_cv_minerfs_diagnostic_artifact, load_cv_minerfs_diagnostic_artifact,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "cv-minerfs-startup", help="Prepare or inspect CV startup payload files from a full p3 before-image",
        description="Offline host files only. Requires the exact full captured minerfs partition; optional CIMG corroborates its first member. No miner/device contact or installation.",
        epilog="Support DCENT_: https://d-central.tech/fund/",
    )
    commands = parser.add_subparsers(dest="cv_minerfs_action", required=True)
    for action in ("prepare", "inspect"):
        command = commands.add_parser(action, help=action.capitalize() + " full-p3-bound host artifact files")
        command.add_argument("--before-image", type=Path, required=True, help="Complete captured p3 regular host file")
        command.add_argument("--expected-before-sha256", required=True, help="Exact lowercase SHA-256 of the full before-image")
        command.add_argument("--capacity-bytes", type=int, required=True, help="Independently admitted p3 capacity in bytes")
        command.add_argument("--stock-cimg", type=Path, help="Optional original minerfs CIMG component to corroborate the first gzip member")
        command.add_argument("--replace-existing-tail", action="store_true", help="Explicitly replace any nonpadding suffix in the before-image or optional component")
        command.add_argument("--diagnostic-daemon", type=Path, help="Actual static AArch64 daemon for diagnostic-only startup, never a marker substitute")
        command.add_argument("--diagnostic-daemon-sha256", help="Required exact SHA-256 of the selected daemon")
        command.add_argument("--fan-diagnostic", type=Path, help="Optional static AArch64 read-only diagnostic, packaged for manual use only")
        command.add_argument("--fan-diagnostic-sha256", help="Exact SHA-256 of the optional manual diagnostic")
        command.add_argument("--fan-profile", type=Path, help="Explicit five-field manual diagnostic profile JSON; no default channel/provider mapping")
        command.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        if action == "prepare":
            command.add_argument("--output", type=Path, required=True, help="Fresh host directory; existing paths are never overwritten")
            command.add_argument("--model-key", required=True)
            command.add_argument("--board-target", choices=sorted(tx.BOARD_TARGETS), required=True)
            command.add_argument("--subtype", required=True)
            command.add_argument("--expected-dcent-fingerprint", required=True)
        else:
            command.add_argument("path", type=Path, help="Prepared artifact directory to reproduce and verify")
        command.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    common = {
        "before_image": args.before_image,
        "original_minerfs_sha256": args.expected_before_sha256,
        "admitted_capacity_bytes": args.capacity_bytes,
        "stock_cimg": args.stock_cimg,
        "replace_existing_tail": args.replace_existing_tail,
    }
    try:
        diagnostic = args.diagnostic_daemon is not None or args.diagnostic_daemon_sha256 is not None
        manual = any(value is not None for value in
                     (args.fan_diagnostic, args.fan_diagnostic_sha256, args.fan_profile))
        if diagnostic:
            if args.diagnostic_daemon is None or args.diagnostic_daemon_sha256 is None:
                raise CvDiagnosticRuntimeError("diagnostic daemon and explicit SHA-256 are both required")
            common.update(diagnostic_daemon=args.diagnostic_daemon,
                          diagnostic_daemon_sha256=args.diagnostic_daemon_sha256,
                          fan_diagnostic=args.fan_diagnostic,
                          fan_diagnostic_sha256=args.fan_diagnostic_sha256,
                          fan_profile=args.fan_profile)
        elif manual:
            raise CvDiagnosticRuntimeError("manual diagnostic requires the diagnostic daemon package route")
        elif args.cv_minerfs_action == "inspect" and any(
                (args.path / name).exists() or (args.path / name).is_symlink()
                for name in (ARCHIVE_FILE, RUNTIME_BINDING_FILE)):
            raise CvDiagnosticRuntimeError("saved diagnostic runtime needs its pinned inputs for joint inspection")
        if args.cv_minerfs_action == "prepare":
            prepare = prepare_cv_minerfs_diagnostic_artifact if diagnostic else prepare_cv_minerfs_artifact
            artifact, binding = prepare(
                **common, output_dir=args.output, model_key=args.model_key,
                board_target=args.board_target, subtype=args.subtype,
                expected_dcent_fingerprint=args.expected_dcent_fingerprint,
            )
            directory = args.output
        else:
            load = load_cv_minerfs_diagnostic_artifact if diagnostic else load_cv_minerfs_artifact
            artifact, binding = load(args.path, **common)
            directory = args.path
        result = {
            "state": "offline-artifact-verified", "operation": args.cv_minerfs_action,
            "artifact_dir": str(directory), "manifest": artifact.manifest(),
            "manifest_sha256": artifact.manifest_sha256, "binding": binding,
            "device_contact": "none", "network_contact": "none",
            "authorizes_execution": False, "authorizes_native_installation": False,
            "device_write_performed": False,
        }
        if diagnostic:
            result.update(state="offline-diagnostic-runtime-verified",
                          runtime_archive=str(directory / ARCHIVE_FILE),
                          extraction_root="/nvdata", stage_root="/nvdata/dcentos",
                          automatic_mode="diagnostic-only", mining_started=False)
    except (CvMinerfsArtifactError, OSError) as error:
        if getattr(args, "output_format", "table") == "json":
            print(json.dumps({"state": "offline-artifact-refused", "error": str(error),
                              "device_contact": "none", "network_contact": "none",
                              "authorizes_native_installation": False}, sort_keys=True))
        else:
            print("CV minerfs artifact: " + str(error), file=sys.stderr)
        return 2
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps(result, sort_keys=True))
    else:
        print("Verified offline CV minerfs artifact: " + str(directory))
        print("Transaction manifest SHA-256: " + artifact.manifest_sha256)
    return 0
