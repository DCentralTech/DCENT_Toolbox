# SPDX-License-Identifier: GPL-3.0-only
"""``dcent firstlight-census`` — bounded ASIC census/work + checked idle restore.

L04 runtime first light. Distinct from ``dcent firstlight`` (the C2 beta-journey
enrollment command): this operates an ALREADY-INSTALLED DCENT_OS unit.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import uuid

from dcent_toolbox.core import beta_enrollment
from dcent_toolbox.core.firstlight import FirstlightError, bounded_seconds
from dcent_toolbox.core.firstlight_executor import FirstlightSshTransport, execute_firstlight, restore_firstlight


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("firstlight-census", help="Run bounded ASIC census/work, checked shutdown and idle restore")
    parser.add_argument("ip", help="One explicitly selected installed DCENT_OS miner")
    parser.add_argument("--known-hosts", required=True, type=Path, help="Pinned SSH host-key file")
    parser.add_argument("--identity-file", type=Path)
    parser.add_argument("--password-env", default="DCENT_MINER_PASSWORD")
    parser.add_argument("--pool-url", help="Tester's one Stratum V1 pool, with port")
    parser.add_argument("--worker")
    parser.add_argument("--pool-password-env", default="DCENT_TEST_POOL_PASSWORD")
    parser.add_argument("--seconds", type=int, default=60, help="Work bound including startup, 1..300 seconds")
    parser.add_argument("--workspace", type=Path, help="New private directory for original config and recovery state")
    parser.add_argument("--restore", action="store_true", help="Retry only original idle restore from --workspace; run no work")
    parser.add_argument("--yes", action="store_true", help="Authorize this bounded census/work operation")
    parser.add_argument("--upload", action="store_true", help="Upload only the redacted bundle after successful restore")
    parser.add_argument("--upload-url", help="Explicit HTTPS upload destination; requires --upload")
    parser.set_defaults(func=run)


def _upload_destination(args):
    if bool(args.upload) != bool(args.upload_url):
        raise FirstlightError("diagnostic upload requires both --upload and --upload-url")
    if not args.upload:
        return None
    try:
        parsed = urlsplit(args.upload_url)
        port = parsed.port
    except ValueError as error:
        raise FirstlightError("invalid upload destination") from error
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or (port is not None and not 1 <= port <= 65535)
            or any(ord(c) < 32 for c in args.upload_url)):
        raise FirstlightError("upload destination must be explicit HTTPS without URL credentials")
    return args.upload_url


def _output(args, value):
    mode = getattr(args, "output_format", "table")
    if mode == "json":
        print(json.dumps(value, indent=2))
    elif mode == "csv":
        text = io.StringIO()
        writer = csv.DictWriter(text, fieldnames=("state", "board_target", "software_closeout", "config_restore", "upload"))
        writer.writeheader()
        writer.writerow({key: value.get(key, "") for key in writer.fieldnames})
        print(text.getvalue(), end="")
    else:
        print("Firstlight: " + value["state"])
        if "error" in value:
            print(value["error"])
        else:
            print("Original idle configuration restored; software closeout checked.")
            print("Physical rail state: unmeasured. Upload: " + value["upload"])


def run(args) -> None:
    result = {}
    try:
        bounded_seconds(args.seconds)
        destination = _upload_destination(args)
        if not args.restore and not beta_enrollment.status():
            raise FirstlightError("Enroll once with dcent beta enroll --accept-risk before beta firstlight")
        if args.yes is not True:
            raise FirstlightError("Pass --yes to authorize this bounded census/work operation")
        if args.restore:
            if args.workspace is None or args.pool_url or args.worker or destination:
                raise FirstlightError("--restore requires --workspace and forbids work inputs or upload")
        elif not args.pool_url or not args.worker:
            raise FirstlightError("bounded work requires --pool-url and --worker")
        workspace = args.workspace or (beta_enrollment.enrollment_path().parent / "firstlight" / uuid.uuid4().hex)
        transport = FirstlightSshTransport(
            args.ip, args.known_hosts, password=os.environ.get(args.password_env),
            key_filename=str(args.identity_file) if args.identity_file else None,
        )
        result = (restore_firstlight(transport, workspace=workspace, confirm=True) if args.restore else
            execute_firstlight(transport, workspace=workspace, pool_url=args.pool_url,
                worker=args.worker, pool_password=os.environ.get(args.pool_password_env, "x"),
                seconds=args.seconds, confirm=True))
        result["state"] = "restored_idle"
        result["upload"] = "not_requested"
        if destination:
            import httpx
            payload = json.dumps(result, sort_keys=True, allow_nan=False).encode()
            if len(payload) > 256 * 1024:
                raise FirstlightError("redacted bundle exceeds upload bound")
            # No redirects or implicit proxy environment can change the
            # operator-selected upload destination or expose credentials.
            with httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client:
                response = client.post(destination, content=payload, headers={"Content-Type": "application/json"})
                response.raise_for_status()
            result["upload"] = "completed"
    except Exception as error:
        # Remote output is intentionally excluded by the executor. Transport
        # errors are not copied into the optional upload bundle.
        result = {"state": "failed", "error": str(error), "upload": "not_completed"}
        _output(args, result)
        raise SystemExit(1)
    _output(args, result)
