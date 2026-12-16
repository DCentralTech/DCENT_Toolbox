# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""build command - build web-uploadable unlock packages.

Local-only (no network contact). Calls the in-tree payload builders
for the documented unlock chain (signature bypass, runme.sh patcher,
SSH enabler, CGMiner API enabler, VNish cleaner) and writes one .tar.gz
per package to the output directory.

Reports a top-level state plus a per-package row:

- packages_built — all builders succeeded.
- packages_partial — at least one succeeded, at least one raised.
- packages_failed — every builder raised.
- dry_run_ready — `--dry-run/--plan` only; no files written.

Per-package row: `built` (file written), `failed` (builder raised).

Proof scope: `local_artifact_only` for clean local processing,
`local_artifact_unreadable` if every build raised; `not_target_contacted`
for plan-only mode.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import os
import tempfile
import warnings
import io
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.unlocks.signature_bypass import (
    build_signature_bypass,
    build_july2019_bypass,
)
from dcent_toolbox.unlocks.ssh_enabler import build_ssh_enabler
from dcent_toolbox.unlocks.api_enabler import build_api_enabler
from dcent_toolbox.unlocks.vnish_cleaner import build_vnish_cleaner_payload


BUILD_STATE_DRY_RUN_READY = "dry_run_ready"
BUILD_STATE_ALL_BUILT = "packages_built"
BUILD_STATE_PARTIAL = "packages_partial"
BUILD_STATE_ALL_FAILED = "packages_failed"

BUILD_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
BUILD_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
BUILD_PROOF_LOCAL_ARTIFACT_PARTIAL = "local_artifact_partial"
BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"

PACKAGE_STATE_BUILT = "built"
PACKAGE_STATE_FAILED = "failed"

BUILD_OBSERVATION_CAVEAT = (
    "package contents reflect the in-tree builder output at the moment "
    "of run; a re-build after a code update may produce different bytes"
)

# Default package set (name + builder fn). The CLI surface keeps this
# stable; future builders are added here.
DEFAULT_PACKAGES: list[tuple[str, callable]] = [
    ("dcentos-signature-bypass.tar.gz", build_signature_bypass),
    ("dcentos-july2019-bypass.tar.gz", build_july2019_bypass),
    ("dcentos-ssh-enabler.tar.gz", build_ssh_enabler),
    ("dcentos-api-enabler.tar.gz", build_api_enabler),
    ("dcentos-vnish-cleaner.tar.gz", build_vnish_cleaner_payload),
]

_PACKAGE_FIELDNAMES = (
    "name",
    "package_state",
    "size_bytes",
    "output_path",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "build",
        help="Build web-uploadable unlock packages",
        description=(
            "Local-only unlock-package builder. Reports a top-level state "
            "(packages_built / packages_partial / packages_failed / "
            "dry_run_ready) plus a per-package row with built/failed and "
            "size_bytes. Proof scope local_artifact_only / "
            "local_artifact_partial / local_artifact_unreadable / "
            "not_target_contacted."
        ),
    )
    p.add_argument(
        "--output-dir", "-o", default=None,
        help="Output directory (default: packages/)",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write packages to disk",
    )
    p.add_argument(
        "--prompt-cleaner-password", action="store_true",
        help="Prompt privately for the replacement password when building the cleaner package",
    )
    p.set_defaults(func=run)


def _package_row(
    *,
    name: str,
    package_state: str,
    size_bytes: int,
    output_path: str,
    detail: str,
) -> dict[str, object]:
    return {
        "name": name,
        "package_state": package_state,
        "size_bytes": size_bytes,
        "output_path": output_path,
        "detail": detail,
    }


def _print_envelope(
    console: Console,
    *,
    fmt: str,
    build_state: str,
    proof_scope: str,
    output_dir: str,
    rows: list[dict[str, object]],
    detail: str,
) -> None:
    if fmt == "json":
        envelope = {
            "build_state": build_state,
            "proof_scope": proof_scope,
            "output_dir": output_dir,
            "packages_attempted": len(rows),
            "packages_built": sum(1 for r in rows if r["package_state"] == PACKAGE_STATE_BUILT),
            "packages_failed": sum(1 for r in rows if r["package_state"] == PACKAGE_STATE_FAILED),
            "detail": detail,
            "results": rows,
        }
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_PACKAGE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    # Table mode
    if build_state == BUILD_STATE_DRY_RUN_READY:
        console.print("[bold cyan]Build plan (dry-run)[/bold cyan]\n")
        for row in rows:
            if row["package_state"] == "input_required":
                console.print(f"  [yellow]Input required:[/yellow] {row['name']} — {row['detail']}")
            else:
                console.print(f"  [yellow]Would build:[/yellow] {row['name']}")
        console.print(f"\n[dim]No files would be written; planned output: {output_dir}/[/dim]")
        return
    console.print("[bold cyan]Building DCENTos Web Packages[/bold cyan]\n")
    for row in rows:
        if row["package_state"] == PACKAGE_STATE_BUILT:
            console.print(f"  [green]Built:[/green] {row['name']} ({row['size_bytes']} bytes)")
        else:
            console.print(f"  [red]Failed:[/red] {row['name']} - {row['detail']}")
    console.print(f"\n[dim]Packages saved to: {output_dir}[/dim]")


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    output_dir = Path(args.output_dir) if args.output_dir else Path("packages")

    if dry_run:
        rows = [
            _package_row(
                name=name,
                package_state=(
                    "input_required" if builder is build_vnish_cleaner_payload
                    else BUILD_STATE_DRY_RUN_READY
                ),
                size_bytes=0,
                output_path=str(output_dir / name),
                detail=(
                    "Supply the replacement password with --prompt-cleaner-password."
                    if builder is build_vnish_cleaner_payload else
                    f"Plan only; would build {name} via the in-tree payload "
                    f"builder. Caveat on execute: {BUILD_OBSERVATION_CAVEAT}."
                ),
            )
            for name, builder in DEFAULT_PACKAGES
        ]
        _print_envelope(
            console,
            fmt=fmt,
            build_state=BUILD_STATE_DRY_RUN_READY,
            proof_scope=BUILD_PROOF_NOT_TARGET_CONTACTED,
            output_dir=str(output_dir),
            rows=rows,
            detail=(
                f"Plan only; examined {len(DEFAULT_PACKAGES)} package(s). "
                "No files would be written."
            ),
        )
        return

    output_dir.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, object]] = []
    for name, builder in DEFAULT_PACKAGES:
        try:
            path = output_dir / name
            if builder is build_vnish_cleaner_payload:
                if not getattr(args, "prompt_cleaner_password", False):
                    raise ValueError("Cleaner requires --prompt-cleaner-password")
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("Replacement password for the cleaner package: ")
                data = builder(new_password=password)
                # The archive contains the replacement secret. Publish with private permissions.
                tmp = tempfile.NamedTemporaryFile(dir=output_dir, delete=False)
                try:
                    with tmp:
                        tmp.write(data)
                    os.replace(tmp.name, path)
                finally:
                    Path(tmp.name).unlink(missing_ok=True)
            else:
                data = builder()
                path.write_bytes(data)
            rows.append(_package_row(
                name=name,
                package_state=PACKAGE_STATE_BUILT,
                size_bytes=len(data),
                output_path=str(path),
                detail=f"Built {len(data)} bytes",
            ))
        except Exception as e:
            rows.append(_package_row(
                name=name,
                package_state=PACKAGE_STATE_FAILED,
                size_bytes=0,
                output_path="",
                detail=f"Builder raised: {e}",
            ))

    built_count = sum(1 for r in rows if r["package_state"] == PACKAGE_STATE_BUILT)
    failed_count = len(rows) - built_count

    if built_count == len(rows):
        build_state = BUILD_STATE_ALL_BUILT
        proof_scope = BUILD_PROOF_LOCAL_ARTIFACT_ONLY
        detail = (
            f"All {len(rows)} package(s) built successfully. "
            f"Caveat: {BUILD_OBSERVATION_CAVEAT}."
        )
    elif built_count == 0:
        build_state = BUILD_STATE_ALL_FAILED
        proof_scope = BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE
        detail = f"All {len(rows)} package builders raised."
    else:
        build_state = BUILD_STATE_PARTIAL
        proof_scope = BUILD_PROOF_LOCAL_ARTIFACT_PARTIAL
        detail = (
            f"{built_count}/{len(rows)} package(s) built; {failed_count} failed. "
            f"Caveat: {BUILD_OBSERVATION_CAVEAT}."
        )

    _print_envelope(
        console,
        fmt=fmt,
        build_state=build_state,
        proof_scope=proof_scope,
        output_dir=str(output_dir),
        rows=rows,
        detail=detail,
    )
