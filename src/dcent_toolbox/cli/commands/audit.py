# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""audit command - security audit of miners (VNish backdoors, devfee, phone-home).

Read-only audit. Two modes:

- Live target mode (default): SSH/HTTP/cgminer-API checks against running
  miners. Detects DCENT-2026-001..007. Per-target proof scope:
  - target_observed_clean — audit completed; zero findings.
  - target_observed_findings_present — audit completed; at least one finding.
  - target_unreachable — audit did not complete (exception in op).
  - not_target_contacted — `--dry-run/--plan` only.

- Firmware artifact mode (`audit firmware <path>`): static inspection of
  an extracted firmware rootfs (or `.tar.gz` extracted to a temp dir).
  No live miner contact. Detects DCENT-2026-008..011 (W5-C); will be
  extended with 012..015 (W5-E). Per-artifact proof scope:
  - firmware_artifact_observed_clean — extraction succeeded; zero findings.
  - firmware_artifact_findings_present — extraction succeeded; >=1 finding.
  - firmware_artifact_unreadable — input path missing or extraction failed.
  - not_target_contacted — `--dry-run/--plan` only.
  Always paired with verification_state="not_attempted" since no live
  miner is contacted in this mode.

Note: a `clean` audit means no DETECTED findings. Absence of findings is
not absence of issues — it is the limit of what the documented detection
rules in `vnish_security_audit.py` cover.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import tarfile
import tempfile
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.env_registry import get_env_gates
from dcent_toolbox.core.image_posture import release_image_posture
from dcent_toolbox.core.install_package import (
    _decode_pubkey_bytes,
    get_pinned_release_pubkey_hex,
    is_placeholder_release_pubkey,
)
from dcent_toolbox.core.firmware_validator import get_default_esp_ota_pubkey_hex
from dcent_toolbox.unlocks.vnish_security_audit import (
    audit_miner,
    audit_firmware_artifact,
)


SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}


AUDIT_STATE_DRY_RUN_READY = "dry_run_ready"
AUDIT_STATE_CLEAN = "clean"
AUDIT_STATE_FINDINGS_PRESENT = "findings_present"
AUDIT_STATE_FAILED = "failed"

# Firmware-artifact mode states — distinct from live-target states so
# automation can tell the two surfaces apart by `audit_state` alone.
AUDIT_STATE_FIRMWARE_ARTIFACT_CLEAN = "firmware_artifact_observed_clean"
AUDIT_STATE_FIRMWARE_ARTIFACT_FINDINGS_PRESENT = "firmware_artifact_findings_present"
AUDIT_STATE_FIRMWARE_ARTIFACT_UNREADABLE = "firmware_artifact_unreadable"

AUDIT_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
AUDIT_PROOF_TARGET_OBSERVED_CLEAN = "target_observed_clean"
AUDIT_PROOF_TARGET_OBSERVED_FINDINGS_PRESENT = "target_observed_findings_present"
AUDIT_PROOF_TARGET_UNREACHABLE = "target_unreachable"

# Firmware-artifact proof scopes (canonical scope name per the wave-5
# plan: `firmware_artifact_only`, qualified for the three observable
# outcomes). verification_state stays `not_attempted` for all firmware
# rows because no live miner is contacted.
AUDIT_PROOF_FIRMWARE_ARTIFACT_CLEAN = "firmware_artifact_observed_clean"
AUDIT_PROOF_FIRMWARE_ARTIFACT_FINDINGS = "firmware_artifact_findings_present"
AUDIT_PROOF_FIRMWARE_ARTIFACT_UNREADABLE = "firmware_artifact_unreadable"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

AUDIT_OBSERVATION_CAVEAT = (
    "absence of findings is not absence of issues; this audit only covers "
    "the documented detection rules"
)

_FIELDNAMES = (
    "ip",
    "success",
    "audit_state",
    "proof_ladder_state",
    "proof_scope",
    "findings_total",
    "findings_critical",
    "findings_high",
    "firmware",
    "detail",
)

_FIRMWARE_FIELDNAMES = (
    "firmware_path",
    "success",
    "audit_state",
    "proof_ladder_state",
    "proof_scope",
    "verification_state",
    "findings_total",
    "findings_critical",
    "findings_high",
    "firmware",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "audit",
        help="Security audit - detect backdoors, devfee, phone-home",
        description=(
            "Read-only security audit. Two modes:\n"
            "  Live (default): `dcent audit <targets>` runs SSH/HTTP/cgminer "
            "checks for DCENT-2026-001..007. Per-target proof scope: "
            "target_observed_clean / target_observed_findings_present / "
            "target_unreachable / not_target_contacted (--dry-run).\n"
            "  Firmware artifact: `dcent audit firmware <path>` runs static "
            "rootfs checks for DCENT-2026-008..011 (no live miner contact). "
            "Per-artifact proof scope: firmware_artifact_observed_clean / "
            "firmware_artifact_findings_present / firmware_artifact_unreadable / "
            "not_target_contacted (--dry-run). verification_state is always "
            "not_attempted for firmware-artifact mode.\n"
            "  Self posture: `dcent audit self` runs a one-call local "
            "shipping-safety posture check (release pubkey configured? "
            "ESP OTA pubkey configured? dangerous lab/destructive env gates "
            "set? diag redaction on by default? dev no-auth posture gated "
            "behind DCENT_RELEASE_IMAGE?). "
            "No miner contact.\n"
            "'clean' means no detected findings, NOT a guarantee the miner "
            "is secure — only the documented detection rules ran."
        ),
    )
    # Legacy positional: live-mode targets. `nargs="+"` requires at least
    # one. When the first token is the literal string `firmware`, the
    # dispatcher in run() peels it off and forwards to run_firmware().
    # We can't use argparse subparsers here without breaking the existing
    # `dcent audit <ip>` calling convention (subparser names collide with
    # the first positional element when nargs is not fixed).
    p.add_argument(
        "targets",
        nargs="+",
        help=(
            "Live-mode: target IPs, CIDR ranges, or CSV files. To audit a "
            "firmware tarball/rootfs instead, run "
            "`dcent audit firmware <path>` — the first token `firmware` "
            "triggers tarball-mode; remaining tokens are the artifact path. "
            "Use `dcent audit self` for a local shipping-safety posture "
            "check (no miner contact)."
        ),
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show audit plan only; do not contact miners or extract tarballs",
    )
    p.set_defaults(func=run)


def _audit_state_from_report(report) -> str:
    if report is None:
        return AUDIT_STATE_FAILED
    if not report.findings:
        return AUDIT_STATE_CLEAN
    return AUDIT_STATE_FINDINGS_PRESENT


def _proof_scope_from_report(report) -> str:
    if report is None:
        return AUDIT_PROOF_TARGET_UNREACHABLE
    if not report.findings:
        return AUDIT_PROOF_TARGET_OBSERVED_CLEAN
    return AUDIT_PROOF_TARGET_OBSERVED_FINDINGS_PRESENT


def _audit_row(
    *,
    ip: str,
    success: bool,
    audit_state: str,
    proof_scope: str,
    findings_total: int,
    findings_critical: int,
    findings_high: int,
    firmware: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "audit_state": audit_state,
        "proof_ladder_state": audit_state,
        "proof_scope": proof_scope,
        "findings_total": findings_total,
        "findings_critical": findings_critical,
        "findings_high": findings_high,
        "firmware": firmware,
        "detail": detail,
    }


def _print_audit_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None:
                payload["report"] = result.data.to_dict()
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        if not r.data:
            console.print(f"[red]{r.miner.ip}: {row.get('detail', 'Audit failed')}[/red]")
            continue
        report = r.data
        if not report.findings:
            console.print(
                f"  [green]{report.ip}: No security issues found[/green] "
                f"(proof_scope: {row['proof_scope']})"
            )
            continue
        console.print(Panel(
            f"[bold]{report.ip}[/bold] ({report.firmware}) - "
            f"[red]{report.critical_count} critical[/red], "
            f"[yellow]{report.high_count} high[/yellow], "
            f"{len(report.findings)} total "
            f"(proof_scope: {row['proof_scope']})",
            title="[bold]Security Audit[/bold]",
        ))
        table = Table(show_header=True)
        table.add_column("ID", style="dim", width=16)
        table.add_column("Severity", width=10)
        table.add_column("Finding")
        table.add_column("Remediation", style="dim")
        for f in report.findings:
            sev_style = SEVERITY_COLORS.get(f.severity, "")
            table.add_row(
                f.id,
                f"[{sev_style}]{f.severity}[/{sev_style}]",
                f.title,
                f.remediation[:60] + "..." if len(f.remediation) > 60 else f.remediation,
            )
        console.print(table)
        console.print()


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run(args: argparse.Namespace) -> int:
    """Run the security audit (live-target, firmware-artifact, or self mode).

    REL-10 exit contract (process exit code, envelope contents unchanged):
    - 0 — at least one target/artifact was actually audited (clean OR
      findings_present — DETECTING findings is a successful audit, not a
      failure), a ``self`` posture check that ran, or a ``--dry-run/--plan``
      path.
    - 1 — no target could be audited: every live target was unreachable,
      no targets resolved, the firmware artifact was unreadable, or a
      usage error. A mixed live batch exits 0.
    """
    # Sub-mode dispatcher: `dcent audit firmware <path>` is implemented as
    # a first-token shim because argparse subparsers can't coexist with the
    # legacy `dcent audit <ip>` `targets` nargs='+' positional — the
    # `firmware`/`self` tokens are peeled off manually here before
    # get_targets() runs. See register() above.
    raw_targets = list(getattr(args, "targets", []) or [])
    if raw_targets and raw_targets[0] == "self":
        # `dcent audit self` — local shipping-safety posture check. No
        # miner contact, no path. Inherits the global output_format.
        self_args = argparse.Namespace(
            output_format=getattr(args, "output_format", "table"),
            verbose=getattr(args, "verbose", False),
            quiet=getattr(args, "quiet", False),
        )
        run_self(self_args)
        # The posture check itself always RUNS to completion; a
        # findings-present verdict is a result, not an operation failure,
        # so `audit self` exits 0. (Callers wanting a CI gate on posture
        # findings should parse proof_ladder_state from the JSON envelope.)
        return 0
    if raw_targets and raw_targets[0] == "firmware":
        if len(raw_targets) < 2:
            Console().print(
                "[red]Usage: dcent audit firmware <path-to-tarball-or-rootfs>[/red]"
            )
            return 1
        # Forward to the firmware-mode runner with a synthetic Namespace
        # carrying just the path + inherited global args (output_format,
        # dry_run, verbose, quiet).
        fw_args = argparse.Namespace(
            path=raw_targets[1],
            output_format=getattr(args, "output_format", "table"),
            dry_run=getattr(args, "dry_run", False),
            verbose=getattr(args, "verbose", False),
            quiet=getattr(args, "quiet", False),
        )
        return run_firmware(fw_args)

    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return 1
        console.print("[red]No targets specified[/red]")
        return 1

    if dry_run:
        rows = [
            _audit_row(
                ip=miner.ip,
                success=True,
                audit_state=AUDIT_STATE_DRY_RUN_READY,
                proof_scope=AUDIT_PROOF_NOT_TARGET_CONTACTED,
                findings_total=0,
                findings_critical=0,
                findings_high=0,
                firmware="",
                detail=(
                    "Plan only; would run the documented VNish/Bitmain detection rules. "
                    "No miner contact, no SSH commands, no findings produced. "
                    f"Caveat on execute: {AUDIT_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return 0
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return 0
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['audit_state']}[/yellow] - {row['detail']}")
        return 0

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def audit_op(miner):
        try:
            await detect_firmware(miner, password=password)
            report = await audit_miner(miner, password=password)
            return BatchResult(miner=miner, success=True, data=report)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, audit_op, concurrency=concurrency, label="Auditing miners",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        report = r.data
        audit_state = _audit_state_from_report(report)
        proof_scope = _proof_scope_from_report(report)
        if report is None:
            rows.append(_audit_row(
                ip=r.miner.ip,
                success=False,
                audit_state=audit_state,
                proof_scope=proof_scope,
                findings_total=0,
                findings_critical=0,
                findings_high=0,
                firmware="",
                detail=r.error or "Audit failed",
            ))
            continue
        rows.append(_audit_row(
            ip=r.miner.ip,
            success=True,
            audit_state=audit_state,
            proof_scope=proof_scope,
            findings_total=len(report.findings),
            findings_critical=report.critical_count,
            findings_high=report.high_count,
            firmware=report.firmware or "",
            detail=(
                "No detected findings" if not report.findings
                else f"{len(report.findings)} finding(s) detected "
                     f"({report.critical_count} CRITICAL, {report.high_count} HIGH); "
                     f"caveat: {AUDIT_OBSERVATION_CAVEAT}"
            ),
        ))

    _print_audit_rows(console, results, rows, fmt=fmt)

    # REL-10 exit code: 0 iff at least one target was actually audited —
    # a completed audit whether clean OR findings_present (detecting a
    # backdoor is a successful audit). Only target_unreachable (report
    # None, audit_state=failed) is a hard failure. All-failed → 1;
    # mixed → 0.
    reached_any = any(
        row["audit_state"] in (AUDIT_STATE_CLEAN, AUDIT_STATE_FINDINGS_PRESENT)
        for row in rows
    )
    return 0 if reached_any else 1


# ---------------------------------------------------------------------------
# Firmware-artifact mode (`dcent audit firmware <path>`)
# ---------------------------------------------------------------------------


def _firmware_audit_row(
    *,
    firmware_path: str,
    success: bool,
    audit_state: str,
    proof_scope: str,
    findings_total: int = 0,
    findings_critical: int = 0,
    findings_high: int = 0,
    firmware: str = "",
    detail: str = "",
) -> dict[str, object]:
    """Build a structured row for firmware-artifact mode.

    Distinct from `_audit_row()` because the identifier is a filesystem
    path (not an IP), and verification_state is always not_attempted (no
    live miner is contacted).
    """
    return {
        "firmware_path": firmware_path,
        "success": success,
        "audit_state": audit_state,
        "proof_ladder_state": audit_state,
        "proof_scope": proof_scope,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "findings_total": findings_total,
        "findings_critical": findings_critical,
        "findings_high": findings_high,
        "firmware": firmware,
        "detail": detail,
    }


def _firmware_audit_state_from_report(report) -> str:
    if report is None:
        return AUDIT_STATE_FIRMWARE_ARTIFACT_UNREADABLE
    if not report.findings:
        return AUDIT_STATE_FIRMWARE_ARTIFACT_CLEAN
    return AUDIT_STATE_FIRMWARE_ARTIFACT_FINDINGS_PRESENT


def _firmware_proof_scope_from_report(report) -> str:
    if report is None:
        return AUDIT_PROOF_FIRMWARE_ARTIFACT_UNREADABLE
    if not report.findings:
        return AUDIT_PROOF_FIRMWARE_ARTIFACT_CLEAN
    return AUDIT_PROOF_FIRMWARE_ARTIFACT_FINDINGS


def _emit_firmware_row(
    console: Console,
    row: dict[str, object],
    *,
    fmt: str,
    report=None,
) -> None:
    """Single-row envelope emitter for firmware-artifact mode.

    JSON envelope shape uses {"results": [<row>]} for parity with
    live-mode tooling (per CLI structured-output contract rule 1). CSV
    uses _FIRMWARE_FIELDNAMES so consumers can detect mode by header.
    """
    if fmt == "json":
        payload = dict(row)
        if report is not None:
            payload["report"] = report.to_dict()
        print(json.dumps({"results": [payload]}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIRMWARE_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    # Table mode.
    if not row["success"]:
        console.print(
            f"[red]{row['firmware_path']}: {row.get('detail', 'Audit failed')}[/red]"
        )
        return
    if report is None or not report.findings:
        console.print(
            f"  [green]{row['firmware_path']}: No security issues found[/green] "
            f"(proof_scope: {row['proof_scope']}, "
            f"verification_state: {row['verification_state']})"
        )
        return
    console.print(Panel(
        f"[bold]{row['firmware_path']}[/bold] ({report.firmware}) - "
        f"[red]{report.critical_count} critical[/red], "
        f"[yellow]{report.high_count} high[/yellow], "
        f"{len(report.findings)} total "
        f"(proof_scope: {row['proof_scope']}, "
        f"verification_state: {row['verification_state']})",
        title="[bold]Firmware Artifact Audit[/bold]",
    ))
    table = Table(show_header=True)
    table.add_column("ID", style="dim", width=16)
    table.add_column("Severity", width=10)
    table.add_column("Finding")
    table.add_column("Remediation", style="dim")
    for f in report.findings:
        sev_style = SEVERITY_COLORS.get(f.severity, "")
        table.add_row(
            f.id,
            f"[{sev_style}]{f.severity}[/{sev_style}]",
            f.title,
            f.remediation[:60] + "..." if len(f.remediation) > 60 else f.remediation,
        )
    console.print(table)
    console.print()


def run_firmware(args: argparse.Namespace) -> int:
    """Audit a firmware tarball or extracted rootfs (no live miner).

    Honors the CLI structured-output contract:
    - Single-row JSON envelope `{"results": [<row>]}`.
    - `verification_state` is always `not_attempted` (no live read-back).
    - `--dry-run/--plan` returns a `dry_run_ready` row with
      `proof_scope=not_target_contacted`; never extracts the tarball.
    - Failed-extraction rows surface as `firmware_artifact_unreadable`.
    - JSON/CSV mode emits NO banner text before the envelope (rule 7).

    REL-10 exit contract (process exit code): 0 when the artifact was
    audited (clean OR findings_present) or a ``--dry-run`` path; 1 when the
    artifact was unreadable (missing path / extraction failed) so the
    caller can fail closed.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)
    raw_path = getattr(args, "path", "") or ""

    # --- Dry-run path ---------------------------------------------------
    if dry_run:
        row = _firmware_audit_row(
            firmware_path=raw_path,
            success=True,
            audit_state=AUDIT_STATE_DRY_RUN_READY,
            proof_scope=AUDIT_PROOF_NOT_TARGET_CONTACTED,
            findings_total=0,
            findings_critical=0,
            findings_high=0,
            firmware="",
            detail=(
                "Plan only; would extract the firmware tarball (if a tarball) "
                "and run the documented DCENT-2026-008..011 detectors against "
                "the extracted rootfs. No filesystem extraction, no scan, no "
                "findings produced. "
                f"Caveat on execute: {AUDIT_OBSERVATION_CAVEAT}."
            ),
        )
        _emit_firmware_row(console, row, fmt=fmt, report=None)
        return 0

    # --- Resolve input path --------------------------------------------
    src = Path(raw_path)
    if not src.exists():
        row = _firmware_audit_row(
            firmware_path=raw_path,
            success=False,
            audit_state=AUDIT_STATE_FIRMWARE_ARTIFACT_UNREADABLE,
            proof_scope=AUDIT_PROOF_FIRMWARE_ARTIFACT_UNREADABLE,
            detail=f"Path does not exist: {raw_path}",
        )
        _emit_firmware_row(console, row, fmt=fmt, report=None)
        return 1

    # --- Extract tarball (if not a dir) into a TemporaryDirectory ------
    # Directory inputs are scanned in place; tarballs are extracted to a
    # temp dir for the duration of the run and discarded on exit.
    if src.is_dir():
        try:
            report = audit_firmware_artifact(
                src, firmware_label=_guess_firmware_label(src),
            )
        except Exception as exc:  # pragma: no cover - defensive
            row = _firmware_audit_row(
                firmware_path=raw_path,
                success=False,
                audit_state=AUDIT_STATE_FIRMWARE_ARTIFACT_UNREADABLE,
                proof_scope=AUDIT_PROOF_FIRMWARE_ARTIFACT_UNREADABLE,
                detail=f"Audit raised: {exc}",
            )
            _emit_firmware_row(console, row, fmt=fmt, report=None)
            return 1
    else:
        # File input — assume tar/tar.gz; bail with unreadable on errors.
        try:
            with tempfile.TemporaryDirectory(prefix="dcent-audit-fw-") as tmp:
                tmp_path = Path(tmp)
                with tarfile.open(src, "r:*") as tf:
                    # Untrusted firmware tarball: sanitize members so a
                    # crafted archive can't write outside tmp via absolute
                    # paths or `..` traversal (CWE-22). A rejected member is
                    # a TarError → caught below → firmware_artifact_unreadable.
                    # (Manual filter rather than filter='data' for 3.9 compat.)
                    members = tf.getmembers()
                    for m in members:
                        if os.path.isabs(m.name) or ".." in Path(m.name).parts:
                            raise tarfile.TarError(
                                f"unsafe path in tarball member: {m.name!r}"
                            )
                    tf.extractall(tmp_path, members=members)
                report = audit_firmware_artifact(
                    tmp_path, firmware_label=_guess_firmware_label(tmp_path),
                )
        except (tarfile.TarError, OSError) as exc:
            row = _firmware_audit_row(
                firmware_path=raw_path,
                success=False,
                audit_state=AUDIT_STATE_FIRMWARE_ARTIFACT_UNREADABLE,
                proof_scope=AUDIT_PROOF_FIRMWARE_ARTIFACT_UNREADABLE,
                detail=f"Tarball extraction failed: {exc}",
            )
            _emit_firmware_row(console, row, fmt=fmt, report=None)
            return 1

    # --- Build observation row ------------------------------------------
    audit_state = _firmware_audit_state_from_report(report)
    proof_scope = _firmware_proof_scope_from_report(report)
    if not report.findings:
        detail = (
            "No detected findings; "
            f"caveat: {AUDIT_OBSERVATION_CAVEAT}"
        )
    else:
        detail = (
            f"{len(report.findings)} finding(s) detected "
            f"({report.critical_count} CRITICAL, {report.high_count} HIGH); "
            f"caveat: {AUDIT_OBSERVATION_CAVEAT}"
        )
    row = _firmware_audit_row(
        firmware_path=raw_path,
        success=True,
        audit_state=audit_state,
        proof_scope=proof_scope,
        findings_total=len(report.findings),
        findings_critical=report.critical_count,
        findings_high=report.high_count,
        firmware=report.firmware or "",
        detail=detail,
    )
    _emit_firmware_row(console, row, fmt=fmt, report=report)
    # Artifact was audited (clean or findings_present) — success.
    return 0


def _guess_firmware_label(extracted_dir: Path) -> str:
    """Best-effort label for the extracted firmware tree.

    Looks for a few canonical files that hint at vendor/firmware. If
    none match, falls back to the literal `firmware-artifact`. Never
    contacts a live miner.
    """
    if (extracted_dir / "etc" / "factory" / "hotelfee.json").exists():
        return "vnish"
    if (extracted_dir / "etc" / "vnish-version").exists():
        return "vnish"
    if (extracted_dir / "etc" / "stock-version").exists():
        return "stock"
    if (extracted_dir / "etc" / "dcent-version").exists():
        return "dcentos"
    return "firmware-artifact"


# ---------------------------------------------------------------------------
# Self-posture mode (`dcent audit self`) — SEC-4
# ---------------------------------------------------------------------------
#
# A one-call shipping-safety posture check for the toolbox/host environment
# itself (not a miner). Surfaces the checks named in SEC-4:
#   1. Release pubkey configured (env override OR baked-in pin)?
#   2. Dangerous lab/destructive env gates currently SET in this process?
#   3. Diag-bundle redaction on by default (i.e. --no-redact is NOT the
#      default and not forced on via env)?
#   4. Dev no-auth posture: is DCENT_RELEASE_IMAGE set so a shipped image
#      locks down the dev no-auth MCP/SSH/dashboard-bypass posture?
#   5. ESP OTA pubkey configured (env override OR baked-in pin)?
#
# Severity vocabulary mirrors the live-audit findings (CRITICAL/HIGH/
# MEDIUM/LOW/INFO). The overall posture verdict is the worst severity seen,
# or `clean` when every check passes.

SELF_POSTURE_CLEAN = "posture_ok"
SELF_POSTURE_FINDINGS = "posture_findings_present"

# Severity → rank for "worst severity wins" verdict computation.
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

_SELF_FIELDNAMES = (
    "check_id",
    "severity",
    "title",
    "ok",
    "detail",
    "remediation",
)


def _self_finding(
    *, check_id: str, severity: str, title: str, ok: bool, detail: str,
    remediation: str = "",
) -> dict[str, object]:
    return {
        "check_id": check_id,
        "severity": severity if not ok else "INFO",
        "title": title,
        "ok": ok,
        "detail": detail,
        "remediation": remediation,
    }


def _normalize_env_pubkey_hex(value: str) -> tuple[str, str | None]:
    """Validate an inline-hex release-pubkey env value.

    Returns ``(lowercase_hex, error)``. ``error`` is ``None`` when the value
    is a well-formed 32-byte (64-hex-char) Ed25519 public key; otherwise it is
    a short human reason and the returned hex is the raw (lowercased) value for
    diagnostics only.
    """
    candidate = value.strip().lower()
    try:
        raw = bytes.fromhex(candidate)
    except ValueError:
        return candidate, "not valid hex"
    if len(raw) != 32:
        return candidate, f"expected 32 bytes (64 hex chars), got {len(raw)}"
    return candidate, None


def _read_env_pubkey_file(path: str) -> tuple[str, str | None]:
    """Read + decode a release-pubkey file env value (hex or PEM).

    Returns ``(lowercase_hex, error)``. ``error`` is ``None`` when the file
    decodes to a 32-byte Ed25519 key; otherwise a short human reason.
    """
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return "", f"unreadable: {exc}"
    raw = _decode_pubkey_bytes(data)
    if raw is None:
        return "", "not a valid 32-byte hex or PEM Ed25519 key"
    return raw.hex(), None


def _collect_self_findings(env: dict | None = None) -> list[dict[str, object]]:
    """Build the shipping-safety posture findings from the environment.

    Pure function over ``env`` (defaults to ``os.environ``) so it is fully
    unit-testable without monkeypatching globals.
    """
    if env is None:
        env = dict(os.environ)

    findings: list[dict[str, object]] = []

    # --- Check 1: release pubkey configured? --------------------------
    env_hex = (env.get("DCENT_RELEASE_PUBKEY_HEX") or "").strip()
    env_file = (env.get("DCENT_RELEASE_PUBKEY_FILE") or "").strip()
    pinned = get_pinned_release_pubkey_hex()
    if env_hex or env_file:
        if env_hex:
            source = "DCENT_RELEASE_PUBKEY_HEX"
            candidate_hex, key_err = _normalize_env_pubkey_hex(env_hex)
        else:
            source = "DCENT_RELEASE_PUBKEY_FILE"
            candidate_hex, key_err = _read_env_pubkey_file(env_file)

        if key_err is not None:
            # A non-empty BUT malformed env override is NOT a valid
            # "configured" positive. Without this check a typo'd / wrong-length
            # key would silently report ok=True here and only surface later as a
            # confusing "signature INVALID" — surface "no usable key" now.
            findings.append(_self_finding(
                check_id="SELF-001",
                severity="HIGH",
                title="Release pubkey override is malformed",
                ok=False,
                detail=(
                    f"{source} is set but is not a valid 32-byte Ed25519 "
                    f"public key ({key_err}). A malformed override does not "
                    "configure a trust anchor — signed packages would report "
                    "UNVERIFIABLE and the NAND-flash signature gates stay "
                    "unsatisfied."
                ),
                remediation=(
                    f"Set {source} to a valid 64-hex-char (or PEM) Ed25519 "
                    "release public key."
                ),
            ))
        elif is_placeholder_release_pubkey(candidate_hex):
            # SEC-PIN-1 via env: the placeholder/dev key in an env override
            # confers no production trust either. A package signed by its
            # holder would otherwise verify as 'signed' and clear the
            # NAND-flash signature gates — the exact vuln the baked-in branch
            # guards. FAIL it identically, regardless of source.
            findings.append(_self_finding(
                check_id="SELF-001",
                severity="HIGH",
                title="Placeholder/dev release pubkey in env override",
                ok=False,
                detail=(
                    f"{source} is set to the shipped PLACEHOLDER/dev key — a "
                    "package signed by its holder would verify as 'signed' and "
                    "satisfy the NAND-flash signature gates. An env override "
                    "must carry the real production release key, not the "
                    "placeholder."
                ),
                remediation=(
                    f"Set {source} to the real production release key (and "
                    "confirm the placeholder private key is rotated out)."
                ),
            ))
        else:
            findings.append(_self_finding(
                check_id="SELF-001",
                severity="INFO",
                title="Release pubkey configured (env override)",
                ok=True,
                detail=f"Package signatures verify against {source}.",
            ))
    elif pinned and is_placeholder_release_pubkey(pinned):
        # SEC-PIN-1: the placeholder/dev key is in the production trust slot.
        # A package signed by its holder would verify as "signed" and clear the
        # NAND-flash gates. This must FAIL the shipping-safety check until the
        # real production key replaces it (or an env override is set).
        findings.append(_self_finding(
            check_id="SELF-001",
            severity="HIGH",
            title="Placeholder/dev release pubkey in production trust slot",
            ok=False,
            detail=(
                "The baked-in DEFAULT_RELEASE_PUBKEY_HEX is still the shipped "
                "PLACEHOLDER/dev key — a package signed by its holder would "
                "verify as 'signed' and satisfy the NAND-flash signature gates. "
                "In a release image the placeholder no longer confers production "
                "trust (signed pkgs report UNVERIFIABLE), but it must be replaced "
                "before a signed release ships."
            ),
            remediation=(
                "Replace DEFAULT_RELEASE_PUBKEY_HEX in core/install_package.py "
                "with the real production release key (and confirm the "
                "placeholder private key is not committed / is rotated out), or "
                "set DCENT_RELEASE_PUBKEY_HEX/FILE to the production key."
            ),
        ))
    elif pinned:
        findings.append(_self_finding(
            check_id="SELF-001",
            severity="INFO",
            title="Release pubkey configured (baked-in pin)",
            ok=True,
            detail=(
                "Package signatures verify against the baked-in pinned "
                "D-Central release key (no env override set)."
            ),
        ))
    else:
        findings.append(_self_finding(
            check_id="SELF-001",
            severity="HIGH",
            title="No release pubkey configured",
            ok=False,
            detail=(
                "No DCENT_RELEASE_PUBKEY_HEX/FILE override AND the baked-in "
                "pin is empty — signed packages will report UNVERIFIABLE."
            ),
            remediation=(
                "Set DCENT_RELEASE_PUBKEY_HEX/FILE or restore the baked-in "
                "DEFAULT_RELEASE_PUBKEY_HEX pin in core/install_package.py."
            ),
        ))

    # --- Check 2: dangerous lab/destructive env gates set? ------------
    risky = []
    for gate in get_env_gates():
        if gate.safety not in ("lab", "destructive"):
            continue
        val = (env.get(gate.name) or "").strip()
        # A gate is "engaged" when set to anything truthy (non-empty,
        # not literal "0"/"false"/"no"). Path/value gates count as engaged
        # whenever they carry any non-empty value.
        if val and val.lower() not in ("0", "false", "no", "off"):
            risky.append((gate.name, gate.safety, gate.effect))
    if risky:
        destructive_set = [n for n, s, _ in risky if s == "destructive"]
        severity = "CRITICAL" if destructive_set else "HIGH"
        names = ", ".join(n for n, _, _ in risky)
        findings.append(_self_finding(
            check_id="SELF-002",
            severity=severity,
            title=f"{len(risky)} lab/destructive env gate(s) engaged",
            ok=False,
            detail=(
                f"These bypass safety/proof guards and must not be set in a "
                f"shipped/production environment: {names}."
            ),
            remediation=(
                "Unset these env vars before shipping. Run `dcent env-vars "
                "--safety destructive` / `--safety lab` for context."
            ),
        ))
    else:
        findings.append(_self_finding(
            check_id="SELF-002",
            severity="INFO",
            title="No lab/destructive env gates engaged",
            ok=True,
            detail="No safety-bypassing DCENT_* gates are set in this environment.",
        ))

    # --- Check 3: diag redaction on by default? -----------------------
    # The diag bundle defaults to redact=True (argparse default). The only
    # way to ship an unsafe default is to wire --no-redact in a script or
    # force it via an env var. We confirm no env var forces it off.
    force_no_redact = (env.get("DCENT_DIAG_NO_REDACT") or "").strip()
    if force_no_redact and force_no_redact.lower() not in ("0", "false", "no", "off"):
        findings.append(_self_finding(
            check_id="SELF-003",
            severity="HIGH",
            title="Diag-bundle redaction disabled via env",
            ok=False,
            detail=(
                "DCENT_DIAG_NO_REDACT is set — diag bundles would ship the "
                "operator's wallet/credentials in cleartext by default."
            ),
            remediation="Unset DCENT_DIAG_NO_REDACT; --no-redact is lab-only.",
        ))
    else:
        findings.append(_self_finding(
            check_id="SELF-003",
            severity="INFO",
            title="Diag-bundle redaction on by default",
            ok=True,
            detail=(
                "`dcent diag bundle` redacts by default; --no-redact is an "
                "explicit, loudly-warned lab-only opt-out."
            ),
        ))

    # --- Check 4: dev no-auth posture gated behind the image posture -
    # The DEV firmware's no-auth MCP/SSH/dashboard-bypass posture is
    # INTENTIONAL but MUST be locked down in a release image. We report
    # whether the effective image posture is RELEASE so a shipping operator
    # can confirm prod lockdown.
    #
    # WS-A4 (2026-09-01): RELEASE is the DEFAULT posture
    # (core/image_posture.py mirrors scripts/lib/release_posture.sh); the
    # lockdown is "not engaged" only on an explicit DEV/LAB opt-out
    # (DCENT_DEV_IMAGE=1 / DCENT_RELEASE_IMAGE=0).
    if release_image_posture(env):
        findings.append(_self_finding(
            check_id="SELF-004",
            severity="INFO",
            title="Release-image lockdown engaged",
            ok=True,
            detail=(
                "Effective image posture is RELEASE (WS-A4 default; "
                "DCENT_RELEASE_IMAGE resolves truthy) — the dev no-auth "
                "MCP/SSH/dashboard-proxy-bypass posture is locked down "
                "for prod."
            ),
        ))
    else:
        findings.append(_self_finding(
            check_id="SELF-004",
            severity="MEDIUM",
            title="Release-image lockdown not engaged",
            ok=False,
            detail=(
                "Explicit DEV/LAB image opt-out in effect "
                "(DCENT_DEV_IMAGE=1 or DCENT_RELEASE_IMAGE=0). The dev "
                "no-auth MCP(3000)/SSH/dashboard-proxy-bypass posture is "
                "INTENTIONAL for DEV firmware. This is expected on a "
                "dev/bench host; do not ship this posture to customers."
            ),
            remediation=(
                "Build customer images on the RELEASE posture (the "
                "default since WS-A4): unset DCENT_DEV_IMAGE and "
                "DCENT_RELEASE_IMAGE, or set DCENT_RELEASE_IMAGE=1, so "
                "prod firmware locks the no-auth surfaces."
            ),
        ))

    # --- Check 5: ESP OTA pubkey configured? -------------------------
    # DCENT_axe / Bitaxe release packages use a distinct Ed25519 trust
    # anchor from the Antminer NAND/sysupgrade package key. The signed
    # ESP flash/OTA gate already fails closed without a key; this posture
    # check makes that release blocker visible before an operator reaches
    # a flashing path.
    esp_env_hex = (env.get("DCENT_OTA_PUBLIC_KEY_HEX") or "").strip()
    esp_env_file = (env.get("DCENT_OTA_PUBLIC_KEY_FILE") or "").strip()
    esp_baked = get_default_esp_ota_pubkey_hex()
    if esp_env_hex or esp_env_file:
        if esp_env_hex:
            source = "DCENT_OTA_PUBLIC_KEY_HEX"
            candidate_hex, key_err = _normalize_env_pubkey_hex(esp_env_hex)
        else:
            source = "DCENT_OTA_PUBLIC_KEY_FILE"
            candidate_hex, key_err = _read_env_pubkey_file(esp_env_file)

        if key_err is not None:
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="HIGH",
                title="ESP OTA pubkey override is malformed",
                ok=False,
                detail=(
                    f"{source} is set but is not a valid 32-byte Ed25519 "
                    f"public key ({key_err}). Signed DCENT_axe packages "
                    "would fail verification and public Bitaxe OTA/USB "
                    "release routes stay blocked."
                ),
                remediation=(
                    f"Set {source} to the real ESP OTA release public key "
                    "(64-hex-char or PEM file)."
                ),
            ))
        elif is_placeholder_release_pubkey(candidate_hex):
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="HIGH",
                title="Placeholder/dev ESP OTA pubkey in env override",
                ok=False,
                detail=(
                    f"{source} is set to the shipped placeholder/dev key. "
                    "The ESP OTA trust anchor must be the real DCENT_axe "
                    "release key, not the Antminer package placeholder."
                ),
                remediation=f"Set {source} to the real ESP OTA release public key.",
            ))
        else:
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="INFO",
                title="ESP OTA pubkey configured (env override)",
                ok=True,
                detail=f"DCENT_axe OTA/factory signatures verify against {source}.",
            ))
    elif esp_baked:
        candidate_hex, key_err = _normalize_env_pubkey_hex(esp_baked)
        if key_err is not None:
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="HIGH",
                title="Baked-in ESP OTA pubkey is malformed",
                ok=False,
                detail=(
                    "DEFAULT_ESP_OTA_PUBKEY_HEX is set but is not a valid "
                    f"32-byte Ed25519 public key ({key_err})."
                ),
                remediation=(
                    "Replace DEFAULT_ESP_OTA_PUBKEY_HEX in "
                    "core/firmware_validator.py with the real ESP OTA "
                    "release public key, or set DCENT_OTA_PUBLIC_KEY_HEX/FILE."
                ),
            ))
        elif is_placeholder_release_pubkey(candidate_hex):
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="HIGH",
                title="Placeholder/dev ESP OTA pubkey in production trust slot",
                ok=False,
                detail=(
                    "DEFAULT_ESP_OTA_PUBKEY_HEX is the shipped placeholder/dev "
                    "key. Signed DCENT_axe packages must not verify against a "
                    "placeholder trust anchor."
                ),
                remediation=(
                    "Replace DEFAULT_ESP_OTA_PUBKEY_HEX with the real ESP OTA "
                    "release public key, or set DCENT_OTA_PUBLIC_KEY_HEX/FILE."
                ),
            ))
        else:
            findings.append(_self_finding(
                check_id="SELF-005",
                severity="INFO",
                title="ESP OTA pubkey configured (baked-in pin)",
                ok=True,
                detail=(
                    "DCENT_axe OTA/factory signatures verify against the "
                    "baked-in ESP OTA release key."
                ),
            ))
    else:
        findings.append(_self_finding(
            check_id="SELF-005",
            severity="HIGH",
            title="No ESP OTA pubkey configured",
            ok=False,
            detail=(
                "No DCENT_OTA_PUBLIC_KEY_HEX/FILE override and the baked-in "
                "DEFAULT_ESP_OTA_PUBKEY_HEX is empty. The signed ESP package "
                "gate fails closed, so public Bitaxe OTA/USB release routes "
                "cannot verify official packages on this host."
            ),
            remediation=(
                "Set DCENT_OTA_PUBLIC_KEY_HEX/FILE to the real DCENT_axe "
                "release public key, or bake it into DEFAULT_ESP_OTA_PUBKEY_HEX "
                "during the release-key ceremony."
            ),
        ))

    return findings


def _self_verdict(findings: list[dict[str, object]]) -> tuple[str, str]:
    """Return (proof_ladder_state, worst_severity) for the posture run."""
    worst = "INFO"
    any_fail = False
    for f in findings:
        if not f["ok"]:
            any_fail = True
            sev = str(f["severity"])
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(worst, 0):
                worst = sev
    state = SELF_POSTURE_FINDINGS if any_fail else SELF_POSTURE_CLEAN
    return state, worst


def run_self(args: argparse.Namespace) -> None:
    """Run the local shipping-safety posture check (SEC-4).

    No miner contact. Honors --json / --csv. The overall verdict is the
    worst severity across the posture checks, or `posture_ok` when clean.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    findings = _collect_self_findings()
    state, worst = _self_verdict(findings)

    if fmt == "json":
        print(json.dumps({
            "audit_self": {
                "proof_ladder_state": state,
                "proof_scope": "local_posture_only",
                "device_contact": "none",
                "worst_severity": worst,
                "findings": findings,
            }
        }, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_SELF_FIELDNAMES)
        writer.writeheader()
        for f in findings:
            writer.writerow({k: f.get(k, "") for k in _SELF_FIELDNAMES})
        print(out.getvalue().rstrip())
        return

    # Table mode.
    verdict_color = "green" if state == SELF_POSTURE_CLEAN else "red"
    console.print(Panel(
        f"[bold]Shipping-safety posture[/bold] — "
        f"[{verdict_color}]{state}[/{verdict_color}] "
        f"(worst severity: {worst}, device_contact: none)",
        title="[bold]dcent audit self[/bold]",
    ))
    table = Table(show_header=True)
    table.add_column("Check", style="dim", width=10)
    table.add_column("Status", width=8)
    table.add_column("Severity", width=10)
    table.add_column("Finding")
    for f in findings:
        ok = bool(f["ok"])
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"
        sev_style = SEVERITY_COLORS.get(str(f["severity"]), "")
        table.add_row(
            str(f["check_id"]),
            status,
            f"[{sev_style}]{f['severity']}[/{sev_style}]",
            str(f["title"]),
        )
    console.print(table)
    for f in findings:
        if not f["ok"]:
            console.print(f"  [dim]{f['check_id']}:[/dim] {f['detail']}")
            if f["remediation"]:
                console.print(f"    [dim]fix:[/dim] {f['remediation']}")
