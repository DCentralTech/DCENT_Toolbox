# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Explicit Experimental CV1835 already-open-runtime staging command."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import re
import secrets
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from dcent_toolbox.cli.commands.ssh import resolve_password
from dcent_toolbox.core.cv1835_nvdata_prep import (
    ADMITTED_RUNTIME_HELPER,
    ADMITTED_SOURCE_RUNTIME,
    Cv1835OpenRuntimeEvidence,
    prepare_cv1835_nvdata_runtime_bundle,
)
from dcent_toolbox.core.cv1835_nvdata_runtime import (
    Cv1835ReinjectionAuthorization,
    Cv1835RuntimeAuthorization,
    Cv1835RuntimeRemoteError,
    plan_cv1835_external_reinjection,
    plan_cv1835_runtime_staging,
    reinjection_confirmation_token,
    result_as_dict,
    rollback_confirmation_token,
    rollback_cv1835_runtime_candidate,
    stage_confirmation_token,
    stage_cv1835_runtime_candidate,
    trigger_cv1835_external_reinjection,
    verify_cv1835_external_reinjection,
)
from dcent_toolbox.transport.ssh import SSHHostKeyMismatchError
from dcent_toolbox.transport.ssh_session import NodeSSHSession, SSHSession


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "cv1835-runtime",
        help="Experimental CV1835 /nvdata candidate staging (already-open runtime only)",
        description=(
            "Prepare, plan, stage, roll back, or externally reinject a verified "
            "regular-file candidate below "
            "/nvdata on the exact held S19j Pro CV1835/VNish 1.2.6 runtime. Stage and "
            "rollback default to NO CONTACT. Reinjection is an explicit one-shot external "
            "janitor using only the exact hash-pinned vendor helper; it may mutate the "
            "volatile runtime and start the vendor miner. It does not start DCENT_OS, "
            "install a local boot hook, or rewrite eMMC/GPT/FIP/boot."
        ),
    )
    commands = parser.add_subparsers(dest="cv1835_runtime_command", required=True)

    prepare = commands.add_parser(
        "prepare", help="Build an exact local-only runtime candidate bundle"
    )
    prepare.add_argument("--payload", type=Path, required=True, help="Local dcentrald payload")
    prepare.add_argument("--config", type=Path, help="Optional local runtime JSON")
    prepare.add_argument("--output", type=Path, required=True, help="New or empty output directory")
    prepare.set_defaults(func=_run_prepare)

    plan = commands.add_parser(
        "plan", help="Validate a local bundle and print a no-contact staging plan"
    )
    _add_target_bundle(plan)
    plan.set_defaults(func=_run_plan)

    stage = commands.add_parser(
        "stage",
        help="Default no-contact; explicitly publish verified persistent candidate bytes",
    )
    _add_target_bundle(stage)
    _add_remote_args(stage)
    _add_write_gates(stage)
    stage.add_argument(
        "--deployment-id",
        help="Optional 16-lowercase-hex transaction ID (random when omitted)",
    )
    stage.set_defaults(func=_run_stage)

    rollback = commands.add_parser(
        "rollback",
        help="Default no-contact; withdraw one deployment and restore its verified backup",
    )
    rollback.add_argument("target", help="One explicit miner IP or hostname")
    rollback.add_argument("--deployment-id", required=True, help="Exact 16-hex transaction ID")
    _add_remote_args(rollback)
    _add_write_gates(rollback)
    rollback.set_defaults(func=_run_rollback)

    reinject = commands.add_parser(
        "reinject",
        help=(
            "Default no-contact; one exact Phoenix-style external vendor-overlay pass"
        ),
    )
    reinject.add_argument("target", help="One explicit miner IP or hostname")
    reinject.add_argument(
        "--deployment-id", required=True, help="Exact managed 16-hex deployment ID"
    )
    reinject.add_argument(
        "--verify-delay-seconds",
        type=int,
        default=60,
        help="Bounded delay before pinned reconnect/readback (1-60; default 60)",
    )
    _add_remote_args(reinject)
    _add_reinjection_gates(reinject)
    reinject.set_defaults(func=_run_reinject)


def _add_target_bundle(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", help="One explicit miner IP or hostname")
    parser.add_argument("--bundle", type=Path, required=True, help="Prepared local bundle directory")


def _add_remote_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--user", default="root", help="SSH user (exact runtime requires uid 0)")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--password-file", help="Read SSH password from the first line")
    parser.add_argument("--credentials-key", help="Credential-store key used by the shared resolver")


def _add_write_gates(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Permit contact only when every other explicit write gate also matches",
    )
    parser.add_argument(
        "--allow-nvdata-candidate-write",
        action="store_true",
        help="Authorize only the managed /nvdata candidate transaction",
    )
    parser.add_argument(
        "--acknowledge-external-reinjection-required",
        action="store_true",
        help="Acknowledge that no automatic on-device power-cycle hook is proven",
    )
    parser.add_argument(
        "--acknowledge-first-contact-host-key",
        action="store_true",
        help=(
            "Permit the shared SSH layer to pin a previously unseen host key; "
            "an existing changed key still refuses"
        ),
    )
    parser.add_argument(
        "--confirm-token",
        help="Exact target- and operation-bound token printed by the default plan",
    )


def _add_reinjection_gates(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Permit contact only when every reinjection gate also matches",
    )
    parser.add_argument(
        "--allow-vendor-overlay-reinjection",
        action="store_true",
        help="Authorize only the exact hash-pinned vendor boot helper",
    )
    parser.add_argument(
        "--acknowledge-vendor-helper-volatile-mutations",
        action="store_true",
        help="Acknowledge volatile root, mount, service, and GPIO mutation",
    )
    parser.add_argument(
        "--acknowledge-vendor-miner-may-start",
        action="store_true",
        help="Acknowledge that the vendor helper may start its mining service",
    )
    parser.add_argument(
        "--acknowledge-no-local-boot-hook",
        action="store_true",
        help="Acknowledge this remains an external one-shot, not a local boot hook",
    )
    parser.add_argument(
        "--acknowledge-first-contact-host-key",
        action="store_true",
        help=(
            "Permit first-contact pinning; the verification reconnect must match the pin"
        ),
    )
    parser.add_argument(
        "--confirm-token",
        help="Exact target-, deployment-, and operation-bound token from the plan",
    )


def _exact_preparation_evidence() -> Cv1835OpenRuntimeEvidence:
    return Cv1835OpenRuntimeEvidence(
        board_target="cv1835-s19jpro",
        soc="cv1835",
        source_runtime=ADMITTED_SOURCE_RUNTIME,
        root_shell=True,
        emmc_device="/dev/mmcblk0",
        config_partition="/dev/mmcblk0p5",
        nvdata_partition="/dev/mmcblk0p7",
        nvdata_mount="/nvdata",
        nvdata_filesystem="ext4",
        anthillos_runtime_helper=ADMITTED_RUNTIME_HELPER,
    )


def _run_prepare(args: argparse.Namespace) -> int:
    result = prepare_cv1835_nvdata_runtime_bundle(
        payload_path=args.payload,
        config_path=args.config,
        output_dir=args.output,
        evidence=_exact_preparation_evidence(),
    )
    _emit(
        args,
        {
            **asdict(result),
            "output_dir": str(result.output_dir),
            "manifest_path": str(result.manifest_path),
            "external_reinjection_required": True,
            "payload_started": False,
        },
    )
    return 0


def _run_plan(args: argparse.Namespace) -> int:
    _emit(args, plan_cv1835_runtime_staging(target=args.target, bundle_dir=args.bundle))
    return 0


def _run_stage(args: argparse.Namespace) -> int:
    plan = plan_cv1835_runtime_staging(target=args.target, bundle_dir=args.bundle)
    if not getattr(args, "execute", False):
        _emit(args, plan)
        return 0
    expected = stage_confirmation_token(args.target)
    _require_cli_gates(args, expected)
    deployment_id = args.deployment_id or secrets.token_hex(8)
    if not re.fullmatch(r"[0-9a-f]{16}", deployment_id):
        raise Cv1835RuntimeRemoteError(
            "contact refused: deployment id must be 16 lowercase hex characters"
        )
    authorization = Cv1835RuntimeAuthorization(
        operation="stage",
        target=args.target,
        board_target="cv1835-s19jpro",
        allow_nvdata_candidate_write=True,
        acknowledge_external_reinjection_required=True,
        confirmation_token=args.confirm_token,
    )
    result = asyncio.run(
        _execute_stage(
            args=args,
            authorization=authorization,
            deployment_id=deployment_id,
        )
    )
    _emit(args, result_as_dict(result))
    return 0


def _run_rollback(args: argparse.Namespace) -> int:
    expected = rollback_confirmation_token(args.target, args.deployment_id)
    if not getattr(args, "execute", False):
        _emit(
            args,
            {
                "schema": 1,
                "operation_kind": "cv1835-open-runtime-nvdata-rollback",
                "target": args.target,
                "deployment_id": args.deployment_id,
                "device_contact": "none",
                "execution_state": "not_started",
                "default_action": "refuse_contact",
                "required_confirmation_token": expected,
                "external_reinjection_required": True,
                "payload_start_authorized": False,
                "raw_storage_write_authorized": False,
            },
        )
        return 0
    _require_cli_gates(args, expected)
    authorization = Cv1835RuntimeAuthorization(
        operation="rollback",
        target=args.target,
        board_target="cv1835-s19jpro",
        allow_nvdata_candidate_write=True,
        acknowledge_external_reinjection_required=True,
        confirmation_token=args.confirm_token,
    )
    result = asyncio.run(
        _execute_rollback(
            args=args,
            authorization=authorization,
            deployment_id=args.deployment_id,
        )
    )
    _emit(args, result_as_dict(result))
    return 0


def _run_reinject(args: argparse.Namespace) -> int:
    try:
        plan = plan_cv1835_external_reinjection(
            target=args.target, deployment_id=args.deployment_id
        )
    except ValueError as exc:
        raise Cv1835RuntimeRemoteError(
            "contact refused: invalid reinjection target or deployment id"
        ) from exc
    if not getattr(args, "execute", False):
        _emit(args, plan)
        return 0
    if not 1 <= args.verify_delay_seconds <= 60:
        raise Cv1835RuntimeRemoteError(
            "contact refused: --verify-delay-seconds must be between 1 and 60"
        )
    expected = reinjection_confirmation_token(args.target, args.deployment_id)
    _require_reinjection_cli_gates(args, expected)
    authorization = Cv1835ReinjectionAuthorization(
        operation="reinject",
        target=args.target,
        board_target="cv1835-s19jpro",
        deployment_id=args.deployment_id,
        allow_vendor_overlay_reinjection=True,
        acknowledge_vendor_helper_volatile_mutations=True,
        acknowledge_vendor_miner_may_start=True,
        acknowledge_no_local_boot_hook=True,
        confirmation_token=args.confirm_token,
    )
    trigger, result = asyncio.run(
        _execute_reinjection(args=args, authorization=authorization)
    )
    _emit(
        args,
        {
            **result_as_dict(result),
            "trigger_started": trigger.trigger_started,
            "already_active": trigger.already_active,
            "trigger_log_path": trigger.log_path,
        },
    )
    return 0


def _require_cli_gates(args: argparse.Namespace, expected_token: str) -> None:
    if (
        not getattr(args, "yes", False)
        or not getattr(args, "allow_nvdata_candidate_write", False)
        or not getattr(args, "acknowledge_external_reinjection_required", False)
        or not getattr(args, "acknowledge_first_contact_host_key", False)
        or getattr(args, "confirm_token", None) != expected_token
    ):
        raise Cv1835RuntimeRemoteError(
            "contact refused: require --execute --yes --allow-nvdata-candidate-write "
            "--acknowledge-external-reinjection-required "
            "--acknowledge-first-contact-host-key and the exact confirmation token"
        )


def _require_reinjection_cli_gates(
    args: argparse.Namespace, expected_token: str
) -> None:
    if (
        not getattr(args, "yes", False)
        or not getattr(args, "allow_vendor_overlay_reinjection", False)
        or not getattr(args, "acknowledge_vendor_helper_volatile_mutations", False)
        or not getattr(args, "acknowledge_vendor_miner_may_start", False)
        or not getattr(args, "acknowledge_no_local_boot_hook", False)
        or not getattr(args, "acknowledge_first_contact_host_key", False)
        or getattr(args, "confirm_token", None) != expected_token
    ):
        raise Cv1835RuntimeRemoteError(
            "contact refused: require --execute --yes "
            "--allow-vendor-overlay-reinjection "
            "--acknowledge-vendor-helper-volatile-mutations "
            "--acknowledge-vendor-miner-may-start "
            "--acknowledge-no-local-boot-hook "
            "--acknowledge-first-contact-host-key and the exact confirmation token"
        )


async def _connect_session(args: argparse.Namespace):
    password = resolve_password(args)
    primary = SSHSession(
        args.target,
        user=args.user,
        password=password,
        port=args.port,
        timeout=getattr(args, "timeout", 30.0),
    )
    try:
        await primary.connect()
        return primary
    except SSHHostKeyMismatchError as exc:
        primary.close()
        raise Cv1835RuntimeRemoteError("SSH host-key identity check failed") from exc
    except Exception:
        primary.close()
    if args.port != 22:
        raise Cv1835RuntimeRemoteError("SSH session could not be established on the explicit port")
    fallback = NodeSSHSession(
        args.target,
        user=args.user,
        password=password,
        port=args.port,
        timeout=getattr(args, "timeout", 30.0),
    )
    try:
        await fallback.connect()
        return fallback
    except SSHHostKeyMismatchError as exc:
        fallback.close()
        raise Cv1835RuntimeRemoteError("SSH host-key identity check failed") from exc
    except Exception as exc:
        fallback.close()
        raise Cv1835RuntimeRemoteError("SSH session could not be established") from exc


async def _execute_stage(
    *, args: argparse.Namespace, authorization: Cv1835RuntimeAuthorization, deployment_id: str
):
    session = await _connect_session(args)
    try:
        return await stage_cv1835_runtime_candidate(
            session=session,
            target=args.target,
            bundle_dir=args.bundle,
            authorization=authorization,
            deployment_id=deployment_id,
        )
    finally:
        session.close()


async def _execute_rollback(
    *, args: argparse.Namespace, authorization: Cv1835RuntimeAuthorization, deployment_id: str
):
    session = await _connect_session(args)
    try:
        return await rollback_cv1835_runtime_candidate(
            session=session,
            target=args.target,
            authorization=authorization,
            deployment_id=deployment_id,
        )
    finally:
        session.close()


async def _execute_reinjection(
    *, args: argparse.Namespace, authorization: Cv1835ReinjectionAuthorization
):
    session = await _connect_session(args)
    try:
        trigger = await trigger_cv1835_external_reinjection(
            session=session,
            target=args.target,
            deployment_id=args.deployment_id,
            authorization=authorization,
        )
    finally:
        session.close()

    if trigger.trigger_started:
        await asyncio.sleep(args.verify_delay_seconds)

    # The second connection is deliberate: Phoenix's vendor helper restarts
    # dropbear.  The shared SSH layer must match the host key pinned by the
    # first connection before any postcondition is trusted.
    verification_session = await _connect_session(args)
    try:
        result = await verify_cv1835_external_reinjection(
            session=verification_session,
            target=args.target,
            deployment_id=args.deployment_id,
            expected_rollback_present=trigger.pretrigger_rollback_present,
            expected_rollback_deployment_id=(
                trigger.pretrigger_rollback_deployment_id
            ),
        )
    finally:
        verification_session.close()
    return trigger, result


def _emit(args: argparse.Namespace, payload: dict[str, Any]) -> None:
    output_format = getattr(args, "output_format", "table")
    normalized = {
        key: str(value) if isinstance(value, Path) else value for key, value in payload.items()
    }
    if output_format == "json":
        print(json.dumps(normalized, indent=2, sort_keys=True))
        return
    if output_format == "csv":
        row = {
            key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
            for key, value in normalized.items()
        }
        writer = csv.DictWriter(sys.stdout, fieldnames=list(row))
        writer.writeheader()
        writer.writerow(row)
        return
    for key, value in normalized.items():
        rendered = json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
        print(f"{key}: {rendered}")


__all__ = ["register"]
