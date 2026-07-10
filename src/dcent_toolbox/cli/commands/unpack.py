# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""unpack command - analyze and extract firmware packages.

Local-only (no network contact). Three subcommands:
- `unpack analyze <file>` — read-only analysis of a firmware package
  (Bitmain stock / VNish / BraiinsOS shapes via firmware_unpacker).
- `unpack extract <file>` — write extracted files to a local directory.
- `unpack whatsminer <file>` — identify a MicroBT WhatsMiner CHIPSENIMA
  container generation (Gen-1 / Gen-2 fat / Gen-3 single-SoC / Gen-3
  fat-mixed) and optionally extract its sub-payloads.

`unpack analyze`:
- analysis_complete — package opened and parsed.
- file_not_found — input path doesn't exist.
- failed — analyze raised an exception.

`unpack extract`:
- extract_complete — output directory written (zero or more files).
- file_not_found — input path doesn't exist.
- failed — extract raised an exception.

`unpack whatsminer`:
- whatsminer_identified — magic + generation parsed (no extraction).
- whatsminer_extracted — extracted sub-payloads to disk (one for Gen-1,
  3 for Gen-2 fat, 4 for Gen-3 single-SoC). Encrypted Gen-2/Gen-3 sub-
  payloads are written as ciphertext-with-inner-header-stripped — we
  do not have the keys (see microbt_container.EncryptedPayloadError /
  BIBLE §11.2).
- whatsminer_unknown — file's first 4 bytes don't match any known
  CHIPSENIMA generation (or it's an Allwinner IMAGEWTY SD image which
  is a sibling format, not a stock upgrade .bin).
- file_not_found — input path doesn't exist.
- failed — parser raised an exception.

All subcommands use proof_scope `local_artifact_only` (no network
contact); `local_artifact_unreadable` for missing files; failure paths
report `local_artifact_unreadable` plus the exception detail. Table-mode
human banners no longer print before the JSON output, so consumers can
redirect stdout safely.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from dcent_toolbox.exploits.firmware_unpacker import (
    analyze_firmware, extract_firmware,
)
from dcent_toolbox.core.diff_engine import (
    compute_firmware_diff,
    render_firmware_diff_json,
    render_firmware_diff_md,
    render_firmware_diff_tree,
)


UNPACK_STATE_ANALYSIS_COMPLETE = "analysis_complete"
UNPACK_STATE_EXTRACT_COMPLETE = "extract_complete"
UNPACK_STATE_DIFF_COMPLETE = "diff_complete"
UNPACK_STATE_FILE_NOT_FOUND = "file_not_found"
UNPACK_STATE_FAILED = "failed"
UNPACK_STATE_WHATSMINER_IDENTIFIED = "whatsminer_identified"
UNPACK_STATE_WHATSMINER_EXTRACTED = "whatsminer_extracted"
UNPACK_STATE_WHATSMINER_UNKNOWN = "whatsminer_unknown"

UNPACK_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"

UNPACK_OBSERVATION_CAVEAT = (
    "analysis reflects the on-disk file at the moment of read; the firmware "
    "package may differ from what is currently running on any miner"
)

_ANALYZE_FIELDNAMES = (
    "firmware_path",
    "success",
    "unpack_state",
    "proof_scope",
    "filename",
    "firmware_type",
    "model",
    "version",
    "file_count",
    "total_size",
    "has_signature",
    "has_runme",
    "has_ubi_info",
    "warnings_count",
    "detail",
)

_EXTRACT_FIELDNAMES = (
    "firmware_path",
    "success",
    "unpack_state",
    "proof_scope",
    "output_dir",
    "files_extracted",
    "filter_types",
    "detail",
)

_WHATSMINER_FIELDNAMES = (
    "firmware_path",
    "success",
    "unpack_state",
    "proof_scope",
    "generation",
    "magic_hex",
    "entry_count",
    "build_unix",
    "total_payload_size",
    "output_dir",
    "files_extracted",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "unpack",
        help="Analyze and extract firmware packages (no miner needed)",
        description=(
            "Local-only firmware unpacker. `unpack analyze` reports "
            "analysis_complete / file_not_found / failed (proof_scope "
            "local_artifact_only / local_artifact_unreadable). "
            "`unpack extract` reports extract_complete / file_not_found / "
            "failed. Both subcommands use a unified JSON envelope and don't "
            "leak human-readable banners into structured output."
        ),
    )
    sub = p.add_subparsers(dest="unpack_action", help="Unpack action")

    analyze_p = sub.add_parser("analyze", help="Analyze firmware package contents")
    analyze_p.add_argument("firmware", help="Path to firmware file (.tar.gz)")
    analyze_p.set_defaults(func=run_analyze)

    extract_p = sub.add_parser("extract", help="Extract firmware files to directory")
    extract_p.add_argument("firmware", help="Path to firmware file (.tar.gz)")
    extract_p.add_argument("--output", "-o", default=None, help="Output directory")
    extract_p.add_argument(
        "--type", "-t", dest="filter_type", nargs="*",
        help="Only extract files of type: elf, script, gzip, cpio, etc.",
    )
    extract_p.set_defaults(func=run_extract)

    diff_p = sub.add_parser(
        "diff",
        help="Structural diff between two firmware artifacts (local-only)",
        description=(
            "Compute a structural diff between two firmware artifacts. "
            "Walks file trees (tar/tar.gz/zip), BMU partitions, and falls "
            "back to raw-binary SHA256. Runs config-text + ELF symbol-table "
            "engines on changed entries. Output formats: json / md / tree. "
            "Local-only — never contacts a miner."
        ),
    )
    diff_p.add_argument("left", help="Left (baseline) firmware artifact")
    diff_p.add_argument("right", help="Right (candidate) firmware artifact")
    diff_p.add_argument(
        "--output-format", "-f", dest="diff_format",
        choices=("json", "md", "tree"), default="tree",
        help="Diff renderer (default: tree)",
    )
    diff_p.add_argument(
        "--include-unchanged", action="store_true",
        help="Include unchanged tree entries in the rendered output",
    )
    diff_p.set_defaults(func=run_diff)
    whatsminer_p = sub.add_parser(
        "whatsminer",
        help="Identify / extract MicroBT WhatsMiner CHIPSENIMA containers",
        description=(
            "MicroBT WhatsMiner stock firmware container parser. Detects "
            "Gen-1 (XOR+gzip, fully recoverable), Gen-2 fat bundle (3-SoC, "
            "AES-ECB encrypted), Gen-3 single-SoC dual-A/B (chained AES, "
            "encrypted), and Gen-3 fat-mixed (ASICDip ALL-Models). With "
            "--extract-to <dir>, writes sub-payloads to disk; encrypted "
            "payloads are written as ciphertext (we don't have the keys)."
        ),
    )
    whatsminer_p.add_argument(
        "firmware",
        help="Path to WhatsMiner CHIPSENIMA container (.bin)",
    )
    whatsminer_p.add_argument(
        "--extract-to", dest="extract_to", default=None,
        help=(
            "Optional output directory; if set, sub-payloads are extracted. "
            "Encrypted Gen-2/Gen-3 payloads are written as ciphertext."
        ),
    )
    whatsminer_p.set_defaults(func=run_whatsminer)

    p.set_defaults(func=lambda args: p.print_help())


def _format_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f}MB"
    if size >= 1024:
        return f"{size / 1024:.1f}KB"
    return f"{size}B"


# ---------------------------------------------------------------------------
# unpack analyze
# ---------------------------------------------------------------------------


def _analyze_row(
    *,
    firmware_path: str,
    success: bool,
    unpack_state: str,
    proof_scope: str,
    filename: str,
    firmware_type: str,
    model: str,
    version: str,
    file_count: int,
    total_size: int,
    has_signature: bool,
    has_runme: bool,
    has_ubi_info: bool,
    warnings_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "firmware_path": firmware_path,
        "success": success,
        "unpack_state": unpack_state,
        "proof_scope": proof_scope,
        "filename": filename,
        "firmware_type": firmware_type,
        "model": model,
        "version": version,
        "file_count": file_count,
        "total_size": total_size,
        "has_signature": has_signature,
        "has_runme": has_runme,
        "has_ubi_info": has_ubi_info,
        "warnings_count": warnings_count,
        "detail": detail,
    }


def _print_analyze_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    analysis_payload: dict | None = None,
    analysis_obj=None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if analysis_payload is not None:
            envelope["result"]["analysis"] = analysis_payload
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_ANALYZE_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    if row["unpack_state"] != UNPACK_STATE_ANALYSIS_COMPLETE or analysis_obj is None:
        if row["unpack_state"] == UNPACK_STATE_FILE_NOT_FOUND:
            console.print(f"[red]File not found: {row['firmware_path']}[/red]")
        else:
            console.print(f"[red]{row['detail']}[/red]")
        return

    analysis = analysis_obj
    console.print(f"[bold]Analyzing: {row['filename']}[/bold]\n")
    console.print(Panel(
        f"File: [cyan]{analysis.filename}[/cyan] ({analysis.total_size:,} bytes)\n"
        f"Type: [bold]{analysis.firmware_type}[/bold]\n"
        f"Model: {analysis.model or 'unknown'} | Version: {analysis.version or 'unknown'}\n"
        f"Files: {analysis.file_count} | "
        f"Signature: {'[red]YES[/red]' if analysis.has_signature else '[green]NO[/green]'} | "
        f"runme.sh: {'YES' if analysis.has_runme else 'NO'} | "
        f"ubi_info: {'YES' if analysis.has_ubi_info else 'NO'} | "
        f"proof_scope: {row['proof_scope']}",
        title="[bold]Firmware Analysis[/bold]",
    ))

    table = Table(show_header=True, title="Contents")
    table.add_column("Path", width=40)
    table.add_column("Size", width=10, justify="right")
    table.add_column("Type", width=12)
    table.add_column("Flags")
    table.add_column("SHA256", width=16)
    for f in analysis.files:
        flags = []
        if f.is_executable:
            flags.append("[green]exec[/green]")
        if getattr(f, "is_upx_packed", False):
            flags.append("[red]UPX[/red]")
        table.add_row(
            f.path,
            _format_size(f.size),
            f.file_type,
            " ".join(flags),
            f.sha256[:16] + "...",
        )
    console.print(table)

    if analysis.partition_layout:
        console.print("\n[bold]Partition Layout (from scripts):[/bold]")
        for entry in analysis.partition_layout:
            console.print(f"  {entry}")
    if analysis.warnings:
        console.print("\n[bold yellow]Warnings:[/bold yellow]")
        for w in analysis.warnings:
            console.print(f"  [yellow]{w}[/yellow]")
    if analysis.scripts:
        console.print(f"\n[bold]Scripts ({len(analysis.scripts)}):[/bold]")
        for name, content in analysis.scripts.items():
            lines = content.split("\n")
            console.print(f"  [cyan]{name}[/cyan] ({len(lines)} lines)")


def run_analyze(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    firmware_path = Path(args.firmware)

    if not firmware_path.exists():
        row = _analyze_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FILE_NOT_FOUND,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            filename=firmware_path.name,
            firmware_type="",
            model="",
            version="",
            file_count=0,
            total_size=0,
            has_signature=False,
            has_runme=False,
            has_ubi_info=False,
            warnings_count=0,
            detail=f"File not found: {firmware_path}",
        )
        _print_analyze_envelope(console, fmt=fmt, row=row)
        return

    try:
        analysis = analyze_firmware(firmware_path)
    except Exception as e:
        row = _analyze_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            filename=firmware_path.name,
            firmware_type="",
            model="",
            version="",
            file_count=0,
            total_size=0,
            has_signature=False,
            has_runme=False,
            has_ubi_info=False,
            warnings_count=0,
            detail=f"Analyze failed: {e}",
        )
        _print_analyze_envelope(console, fmt=fmt, row=row)
        return

    row = _analyze_row(
        firmware_path=str(firmware_path),
        success=True,
        unpack_state=UNPACK_STATE_ANALYSIS_COMPLETE,
        proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
        filename=analysis.filename,
        firmware_type=analysis.firmware_type or "",
        model=analysis.model or "",
        version=analysis.version or "",
        file_count=analysis.file_count,
        total_size=analysis.total_size,
        has_signature=bool(analysis.has_signature),
        has_runme=bool(analysis.has_runme),
        has_ubi_info=bool(analysis.has_ubi_info),
        warnings_count=len(analysis.warnings or []),
        detail=(
            f"Analyzed {analysis.filename}: type={analysis.firmware_type or 'unknown'}, "
            f"files={analysis.file_count}. Caveat: {UNPACK_OBSERVATION_CAVEAT}."
        ),
    )
    _print_analyze_envelope(
        console, fmt=fmt, row=row,
        analysis_payload=analysis.to_dict(),
        analysis_obj=analysis,
    )


# ---------------------------------------------------------------------------
# unpack extract
# ---------------------------------------------------------------------------


def _extract_row(
    *,
    firmware_path: str,
    success: bool,
    unpack_state: str,
    proof_scope: str,
    output_dir: str,
    files_extracted: int,
    filter_types: list[str] | None,
    detail: str,
) -> dict[str, object]:
    return {
        "firmware_path": firmware_path,
        "success": success,
        "unpack_state": unpack_state,
        "proof_scope": proof_scope,
        "output_dir": output_dir,
        "files_extracted": files_extracted,
        "filter_types": ";".join(filter_types) if filter_types else "",
        "detail": detail,
    }


def _print_extract_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    extracted_paths: list[Path] | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if extracted_paths is not None:
            envelope["result"]["extracted_files"] = [str(p) for p in extracted_paths]
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_EXTRACT_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    if row["unpack_state"] != UNPACK_STATE_EXTRACT_COMPLETE:
        if row["unpack_state"] == UNPACK_STATE_FILE_NOT_FOUND:
            console.print(f"[red]File not found: {row['firmware_path']}[/red]")
        else:
            console.print(f"[red]{row['detail']}[/red]")
        return
    console.print(f"[bold]Extracting: {Path(row['firmware_path']).name}[/bold]")
    console.print(f"Output: {row['output_dir']}\n")
    for path in extracted_paths or []:
        console.print(f"  [green]Extracted:[/green] {path}")
    console.print(
        f"\n[bold]{row['files_extracted']} files extracted to {row['output_dir']}[/bold]"
    )


def run_extract(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    firmware_path = Path(args.firmware)
    output_dir = Path(args.output) if args.output else Path(f"extracted_{firmware_path.stem}")
    filter_types = args.filter_type if hasattr(args, "filter_type") and args.filter_type else None

    if not firmware_path.exists():
        row = _extract_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FILE_NOT_FOUND,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            output_dir=str(output_dir),
            files_extracted=0,
            filter_types=filter_types,
            detail=f"File not found: {firmware_path}",
        )
        _print_extract_envelope(console, fmt=fmt, row=row)
        return

    try:
        extracted = extract_firmware(firmware_path, output_dir, filter_types)
    except Exception as e:
        row = _extract_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            output_dir=str(output_dir),
            files_extracted=0,
            filter_types=filter_types,
            detail=f"Extract failed: {e}",
        )
        _print_extract_envelope(console, fmt=fmt, row=row)
        return

    row = _extract_row(
        firmware_path=str(firmware_path),
        success=True,
        unpack_state=UNPACK_STATE_EXTRACT_COMPLETE,
        proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
        output_dir=str(output_dir),
        files_extracted=len(extracted),
        filter_types=filter_types,
        detail=f"Extracted {len(extracted)} file(s) to {output_dir}.",
    )
    _print_extract_envelope(console, fmt=fmt, row=row, extracted_paths=extracted)


# ---------------------------------------------------------------------------
# unpack diff — structural firmware diff subcommand
# ---------------------------------------------------------------------------


_DIFF_FIELDNAMES = (
    "left_path",
    "right_path",
    "success",
    "unpack_state",
    "proof_scope",
    "left_engine",
    "right_engine",
    "added",
    "removed",
    "changed",
    "unchanged",
    "is_clean",
    "detail",
)


def _diff_row(
    *,
    left_path: str,
    right_path: str,
    success: bool,
    unpack_state: str,
    proof_scope: str,
    left_engine: str,
    right_engine: str,
    added: int,
    removed: int,
    changed: int,
    unchanged: int,
    is_clean: bool,
    detail: str,
) -> dict[str, object]:
    return {
        "left_path": left_path,
        "right_path": right_path,
        "success": success,
        "unpack_state": unpack_state,
        "proof_scope": proof_scope,
        "left_engine": left_engine,
        "right_engine": right_engine,
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "is_clean": is_clean,
        "detail": detail,
    }


# ---------------------------------------------------------------------------
# unpack whatsminer
# ---------------------------------------------------------------------------


def _whatsminer_row(
    *,
    firmware_path: str,
    success: bool,
    unpack_state: str,
    proof_scope: str,
    generation: str,
    magic_hex: str,
    entry_count: int,
    build_unix: int,
    total_payload_size: int,
    output_dir: str,
    files_extracted: int,
    detail: str,
) -> dict[str, object]:
    return {
        "firmware_path": firmware_path,
        "success": success,
        "unpack_state": unpack_state,
        "proof_scope": proof_scope,
        "generation": generation,
        "magic_hex": magic_hex,
        "entry_count": entry_count,
        "build_unix": build_unix,
        "total_payload_size": total_payload_size,
        "output_dir": output_dir,
        "files_extracted": files_extracted,
        "detail": detail,
    }


def run_diff(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    diff_fmt = getattr(args, "diff_format", "tree")
    include_unchanged = bool(getattr(args, "include_unchanged", False))
    left_path = Path(args.left)
    right_path = Path(args.right)

    if not left_path.exists() or not right_path.exists():
        missing = left_path if not left_path.exists() else right_path
        row = _diff_row(
            left_path=str(left_path),
            right_path=str(right_path),
            success=False,
            unpack_state=UNPACK_STATE_FILE_NOT_FOUND,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            left_engine="",
            right_engine="",
            added=0, removed=0, changed=0, unchanged=0,
            is_clean=False,
            detail=f"File not found: {missing}",
        )
        if fmt == "json":
            print(json.dumps({"result": row}, indent=2))
        elif fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_DIFF_FIELDNAMES)
            writer.writeheader()
            writer.writerow(row)
            print(out.getvalue().rstrip())
        else:
            console.print(f"[red]File not found: {missing}[/red]")
        return

    try:
        diff = compute_firmware_diff(left_path, right_path)
    except Exception as e:
        row = _diff_row(
            left_path=str(left_path),
            right_path=str(right_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            left_engine="",
            right_engine="",
            added=0, removed=0, changed=0, unchanged=0,
            is_clean=False,
            detail=f"Diff failed: {e}",
        )
        if fmt == "json":
            print(json.dumps({"result": row}, indent=2))
        elif fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_DIFF_FIELDNAMES)
            writer.writeheader()
            writer.writerow(row)
            print(out.getvalue().rstrip())
        else:
            console.print(f"[red]{row['detail']}[/red]")
        return

    row = _diff_row(
        left_path=str(left_path),
        right_path=str(right_path),
        success=True,
        unpack_state=UNPACK_STATE_DIFF_COMPLETE,
        proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
        left_engine=diff.left_engine,
        right_engine=diff.right_engine,
        added=diff.added,
        removed=diff.removed,
        changed=diff.changed,
        unchanged=diff.unchanged,
        is_clean=diff.is_clean(),
        detail=(
            f"engines: left={diff.left_engine}, right={diff.right_engine}; "
            f"+{diff.added} -{diff.removed} ~{diff.changed} ={diff.unchanged}. "
            f"Caveat: {UNPACK_OBSERVATION_CAVEAT}."
        ),
    )

    # Output: --output-format (global) controls the envelope shape;
    # --diff-format (subcommand-local) controls the diff renderer. JSON
    # / CSV envelopes carry the renderer body verbatim under `diff_body`.
    if fmt == "json":
        envelope = {"result": dict(row)}
        envelope["result"]["diff"] = diff.to_dict(include_unchanged=include_unchanged)
        if diff_fmt == "tree":
            envelope["result"]["diff_tree"] = render_firmware_diff_tree(
                diff, include_unchanged=include_unchanged,
            )
        elif diff_fmt == "md":
            envelope["result"]["diff_md"] = render_firmware_diff_md(
                diff, include_unchanged=include_unchanged,
            )
        # diff_fmt == "json" → already covered by the structural `diff`
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_DIFF_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return

    # table mode → render the chosen diff format directly.
    if diff_fmt == "json":
        print(render_firmware_diff_json(diff, include_unchanged=include_unchanged))
        return
    if diff_fmt == "md":
        print(render_firmware_diff_md(diff, include_unchanged=include_unchanged))
        return
    print(render_firmware_diff_tree(diff, include_unchanged=include_unchanged))


def _print_whatsminer_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    header_payload: dict | None = None,
    extracted_records: list[dict] | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if header_payload is not None:
            envelope["result"]["header"] = header_payload
        if extracted_records is not None:
            envelope["result"]["extracted"] = extracted_records
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WHATSMINER_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return

    # Table mode
    state = row["unpack_state"]
    if state == UNPACK_STATE_FILE_NOT_FOUND:
        console.print(f"[red]File not found: {row['firmware_path']}[/red]")
        return
    if state == UNPACK_STATE_FAILED:
        console.print(f"[red]{row['detail']}[/red]")
        return
    if state == UNPACK_STATE_WHATSMINER_UNKNOWN:
        console.print(
            f"[yellow]Unknown WhatsMiner container: magic={row['magic_hex']} "
            f"({Path(str(row['firmware_path'])).name})[/yellow]"
        )
        console.print(f"  detail: {row['detail']}")
        return

    console.print(Panel(
        f"File: [cyan]{Path(str(row['firmware_path'])).name}[/cyan]\n"
        f"Generation: [bold]{row['generation']}[/bold]\n"
        f"Magic: {row['magic_hex']}  |  entry_count: {row['entry_count']}  |  "
        f"build_unix: {row['build_unix']}  |  total_payload_size: {row['total_payload_size']}\n"
        f"proof_scope: {row['proof_scope']}",
        title="[bold]WhatsMiner CHIPSENIMA container[/bold]",
    ))
    if state == UNPACK_STATE_WHATSMINER_EXTRACTED and extracted_records:
        table = Table(show_header=True, title="Extracted sub-payloads")
        table.add_column("idx", width=4, justify="right")
        table.add_column("soc_tag", width=12)
        table.add_column("size", width=12, justify="right")
        table.add_column("encrypted", width=10)
        table.add_column("output_path")
        for i, rec in enumerate(extracted_records):
            enc = "[red]YES[/red]" if rec.get("encrypted") else "[green]NO[/green]"
            table.add_row(
                str(i),
                str(rec.get("soc_tag") or ""),
                _format_size(int(rec.get("payload_size") or 0)),
                enc,
                str(rec.get("output_path") or ""),
            )
        console.print(table)
        console.print(
            f"\n[bold]{row['files_extracted']} sub-payload(s) extracted to "
            f"{row['output_dir']}[/bold]"
        )


def run_whatsminer(args: argparse.Namespace) -> None:
    """Identify (or extract) a MicroBT WhatsMiner CHIPSENIMA container.

    Wraps ``dcent_toolbox.parsers.microbt_container``. The parser owns
    the 4-generation decision tree (Gen-1 / Gen-2 fat / Gen-3 single-SoC
    / Gen-3 fat-mixed); this function is the CLI surface only.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    firmware_path = Path(args.firmware)
    extract_to = getattr(args, "extract_to", None)

    if not firmware_path.exists():
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FILE_NOT_FOUND,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation="",
            magic_hex="",
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=f"File not found: {firmware_path}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return

    # Local import keeps the parser optional for users who only ever
    # invoke `unpack analyze` / `unpack extract`.
    try:
        from dcent_toolbox.parsers import microbt_container as mb
    except Exception as exc:  # pragma: no cover — defensive
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation="",
            magic_hex="",
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=f"microbt_container parser unavailable: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return

    # Identify generation (read at most 256 bytes for the head decision)
    try:
        with open(firmware_path, "rb") as fh:
            head = fh.read(max(256, mb.GEN2_OUTER_HEADER_SIZE))
        generation = mb.identify(head[:256])
    except Exception as exc:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation="",
            magic_hex="",
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=f"WhatsMiner identify failed: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return

    magic_hex = head[:4].hex() if len(head) >= 4 else ""

    if generation == mb.Generation.UNKNOWN:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_WHATSMINER_UNKNOWN,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
            generation=mb.Generation.UNKNOWN.value,
            magic_hex=magic_hex,
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=(
                f"first 4 bytes {magic_hex!r} don't match any known WhatsMiner "
                "CHIPSENIMA generation (gen1 / gen2_fat / gen3_single_soc / "
                "gen3_fat_mixed). If the file starts with IMAGEWTY this is an "
                "Allwinner LiveSuite SD image (sibling format, not a stock "
                "upgrade .bin)."
            ),
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return

    # Parse the header for first-class envelope fields.
    header_payload: dict | None = None
    entry_count = 0
    build_unix = 0
    total_payload_size = 0
    try:
        parsed = mb.parse_header(head)
        header_payload = mb.asdict(parsed)
        # All four shapes expose build_unix; gen-2/gen-3 expose
        # entry_count + total_payload_size.
        build_unix = int(getattr(parsed, "build_unix", 0) or 0)
        entry_count = int(getattr(parsed, "entry_count", 0) or 0)
        total_payload_size = int(getattr(parsed, "total_payload_size", 0) or 0)
    except mb.ContainerError as exc:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation=generation.value,
            magic_hex=magic_hex,
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=f"WhatsMiner header parse failed: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return
    except Exception as exc:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation=generation.value,
            magic_hex=magic_hex,
            entry_count=0,
            build_unix=0,
            total_payload_size=0,
            output_dir="",
            files_extracted=0,
            detail=f"WhatsMiner header parse raised: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row)
        return

    if extract_to is None:
        # Identify-only path.
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=True,
            unpack_state=UNPACK_STATE_WHATSMINER_IDENTIFIED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
            generation=generation.value,
            magic_hex=magic_hex,
            entry_count=entry_count,
            build_unix=build_unix,
            total_payload_size=total_payload_size,
            output_dir="",
            files_extracted=0,
            detail=(
                f"Identified {generation.value} container "
                f"(magic={magic_hex}, entry_count={entry_count}). "
                f"Pass --extract-to <dir> to extract sub-payload(s); "
                "encrypted Gen-2/Gen-3 payloads are written as ciphertext."
            ),
        )
        _print_whatsminer_envelope(
            console, fmt=fmt, row=row, header_payload=header_payload
        )
        return

    # Extraction path.
    output_dir = Path(extract_to)
    try:
        extracted = mb.extract_payloads(firmware_path, output_dir)
    except mb.ContainerError as exc:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation=generation.value,
            magic_hex=magic_hex,
            entry_count=entry_count,
            build_unix=build_unix,
            total_payload_size=total_payload_size,
            output_dir=str(output_dir),
            files_extracted=0,
            detail=f"WhatsMiner extract failed: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row, header_payload=header_payload)
        return
    except Exception as exc:
        row = _whatsminer_row(
            firmware_path=str(firmware_path),
            success=False,
            unpack_state=UNPACK_STATE_FAILED,
            proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            generation=generation.value,
            magic_hex=magic_hex,
            entry_count=entry_count,
            build_unix=build_unix,
            total_payload_size=total_payload_size,
            output_dir=str(output_dir),
            files_extracted=0,
            detail=f"WhatsMiner extract raised: {exc}",
        )
        _print_whatsminer_envelope(console, fmt=fmt, row=row, header_payload=header_payload)
        return

    extracted_records = [mb.asdict(x) for x in extracted]
    row = _whatsminer_row(
        firmware_path=str(firmware_path),
        success=True,
        unpack_state=UNPACK_STATE_WHATSMINER_EXTRACTED,
        proof_scope=UNPACK_PROOF_LOCAL_ARTIFACT_ONLY,
        generation=generation.value,
        magic_hex=magic_hex,
        entry_count=entry_count,
        build_unix=build_unix,
        total_payload_size=total_payload_size,
        output_dir=str(output_dir),
        files_extracted=len(extracted),
        detail=(
            f"Extracted {len(extracted)} sub-payload(s) from {generation.value} "
            f"container to {output_dir}. Encrypted Gen-2/Gen-3 payloads "
            "written as ciphertext."
        ),
    )
    _print_whatsminer_envelope(
        console,
        fmt=fmt,
        row=row,
        header_payload=header_payload,
        extracted_records=extracted_records,
    )
