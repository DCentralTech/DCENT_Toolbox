# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Batch fleet conversion: orchestrate ``dcent-migrate`` across many devices.

Wave-17 fleet-gui lane (install-surface parity pass 3, the wave-16 census
#1 gap, weight 147). Competitors batch-install whole fleets from one
command (Braiins Toolbox single-click batch install, ePIC RigRunner fleet
installs, VNish HashCore batch updates, Luxor Commander whole-fleet
installs). Our batch surface integrates the wave-16 ``dcent-migrate``
converter (scan/classify/plan/ssh-push-convert, PTY-twin-proven) instead
of reimplementing it: this module schedules one ``dcent-migrate``
subprocess per device and never weakens a single tool-side gate.

SEPARATION OF CONCERNS (the toolbox test law: no network, no root):

* The PURE CORE below — target parsing, plan-matrix parsing, verdict
  mapping, wave scheduling, report building/rendering — consumes only
  injected strings/callables. Unit-testable without a subprocess.
* The IMPURE EXECUTOR (bottom) shells out to the real tool. Its gates
  are the tool's own: ``--yes``, sidecar sha256 verify, the /tmp
  staging law, readback verify-or-refuse, route admission. The batch
  layer adds NO bypass and no alternative code path.

ISOLATION LAW (binding operator semantics): one device's failure NEVER
aborts another device. Failures are quarantined into a per-batch list
and reported at the end. There is no stop-on-failure mode by design;
``--continue-on-error`` exists on the CLI as an explicit affirmation of
the default, not as a switch.

DRY-RUN LAW: ``dry_run=True`` prints the plan matrix per device from
records/pinned classes only and NEVER touches a device — not even a
passive banner probe. A dry-run without classification input (no
``--records`` and no pinned firmware class per target) is a usage
refusal, not an implicit probe.

ABORT SEMANTICS: SIGINT sets an abort event. The scheduler stops
LAUNCHING new devices; devices already converting are allowed to finish
(interrupting an in-flight install is the dangerous move; the tool's own
stage machine is the safe unit of interruption). Unlaunched devices are
recorded as ``aborted_not_started``. The batch still writes its report.

Exit codes (batch-level, distinct from the per-device tool codes 10-29):

* 0   every device converted (readback-verified) or honestly refused
      pre-contact in dry-run planning
* 50  partial: at least one success AND at least one quarantine
* 51  no device succeeded
* 52  aborted before completion (unlaunched devices remain)
"""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import signal
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

# ---------------------------------------------------------------------------
# Batch-level exit codes (documented in the module docstring)
# ---------------------------------------------------------------------------

BATCH_EXIT_FULL_SUCCESS = 0
BATCH_EXIT_PARTIAL = 50
BATCH_EXIT_ALL_FAILED = 51
BATCH_EXIT_ABORTED = 52

# ---------------------------------------------------------------------------
# dcent-migrate exit-code -> verdict vocabulary (mirrors the tool's header
# table; single home stays the tool — this is a presentation mapping)
# ---------------------------------------------------------------------------

MIGRATE_EXIT_NAMES: dict[int, str] = {
    0: "converted",
    1: "internal_failure",
    2: "usage_error",
    3: "confirmation_required",
    10: "scan_unauthorized",
    11: "scan_too_large",
    20: "artifact_unreadable",
    21: "sidecar_missing_or_mismatched",
    22: "staging_refused",
    23: "capsule_shape_refused",
    24: "ssh_failed",
    25: "device_verify_mismatch",
    26: "install_failed",
    27: "readback_mismatch",
    28: "route_refused",
    29: "stock_route_pending",
}

# Verdicts that mean "the device was never contacted with a conversion
# attempt" (host-side / policy refusals) — used by the report to split
# "quarantined before contact" from "quarantined mid-journey".
PRE_CONTACT_VERDICTS = frozenset({
    "confirmation_required",
    "scan_unauthorized",
    "scan_too_large",
    "artifact_unreadable",
    "sidecar_missing_or_mismatched",
    "capsule_shape_refused",
    "route_refused",
    "usage_error",
    "internal_failure",
})

VERDICT_DRY_RUN_PLANNED = "dry_run_planned"
VERDICT_DRY_RUN_REFUSED = "dry_run_refused"
VERDICT_ABORTED_NOT_STARTED = "aborted_not_started"
VERDICT_MIGRATE_BIN_MISSING = "migrate_bin_missing"

READBACK_VERIFIED = "readback_verified"
READBACK_MISMATCH = "readback_mismatch"
READBACK_NOT_REACHED = "readback_not_reached"

DEFAULT_MAX_PARALLEL = 3
DEFAULT_DEVICE_TIMEOUT_S = 600

# The SEVEN-stage convert journey headers dcent-migrate prints (header()
# renders "=== Config capture (2/7) ===" — seven stages since the wave-17
# config-capture rail was inserted as stage 2). The tool emits them with
# ANSI color prefixes ("\x1b[1;36m\x1b[1m=== ... ===\x1b[0m"), so the raw
# log is ANSI-stripped before matching (the wave-17 line-anchor fix broke
# live parsing exactly here: fixtures were clean text, the farm output was
# not — found by the wave-19 farm re-run). Line-anchored after stripping:
# a stage header starts at the beginning of a line (a trailing "==="
# closer on the previous line must not seed a match).
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_STAGE_RE = re.compile(r"^===\s+(.*?)\s*\((\d)/7\)", re.MULTILINE)


# ---------------------------------------------------------------------------
# Pure core: targets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BatchTarget:
    """One device in a batch: where to reach it and what we already know."""

    ip: str
    ssh_port: int = 22
    http_port: int = 80
    firmware_class: str = ""   # pinned class ("" = let dcent-migrate classify)
    board: str = ""            # pinned board_target ("" = unpinned)
    label: str = ""            # free-form operator label (reports only)
    artifact: str = ""         # per-device capsule override (mixed fleets:
                               # different control boards need different capsules)

    def with_label(self) -> str:
        return self.label or self.ip


def _parse_target_row(row: Sequence[str], lineno: int) -> BatchTarget:
    """Parse one CSV row.

    Columns: ip[,ssh_port][,http_port][,firmware_class][,board][,label]
    [,artifact] — a per-device capsule override for mixed fleets (the
    same fleet can carry am2/am3 boards needing different capsules).
    """
    cells = [c.strip() for c in row]
    if not cells or not cells[0]:
        raise ValueError(f"target line {lineno}: missing ip")
    ip = cells[0]
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip) and not ip.startswith("127."):
        raise ValueError(f"target line {lineno}: '{ip}' is not an IPv4 address")
    kwargs: dict[str, Any] = {}
    optional = (
        "ssh_port", "http_port", "firmware_class", "board", "label", "artifact",
    )
    for name, raw in zip(optional, cells[1:]):
        if raw == "":
            continue
        if name in ("ssh_port", "http_port"):
            if not raw.isdigit() or not (1 <= int(raw) <= 65535):
                raise ValueError(f"target line {lineno}: {name} '{raw}' not a port")
            kwargs[name] = int(raw)
        else:
            kwargs[name] = raw
    return BatchTarget(ip=ip, **kwargs)


def parse_targets(spec: str) -> list[BatchTarget]:
    """Parse a targets spec: comma-separated IPs OR a file path.

    File format: one target per line, CSV fields
    ``ip[,ssh_port][,http_port][,firmware_class][,board][,label]``.
    A header line starting with ``ip`` is tolerated and skipped. ``#``
    comments and blank lines are skipped. (Pure: file read only.)
    """
    spec = (spec or "").strip()
    if not spec:
        return []
    as_path = Path(spec)
    if as_path.is_file():
        targets: list[BatchTarget] = []
        with open(as_path, encoding="utf-8") as fh:
            for lineno, row in enumerate(csv.reader(fh), start=1):
                if not row or all(not c.strip() for c in row):
                    continue
                first = row[0].strip()
                if first.startswith("#"):
                    continue
                if first.lower() in ("ip", "address") and lineno == 1:
                    continue
                targets.append(_parse_target_row(row, lineno))
        return targets
    # Comma-separated IP list (no file). Only IPs — no ports/classes here.
    out: list[BatchTarget] = []
    for idx, item in enumerate(spec.split(","), start=1):
        item = item.strip()
        if not item:
            continue
        out.append(_parse_target_row([item], idx))
    return out


def dedupe_targets(targets: Iterable[BatchTarget]) -> list[BatchTarget]:
    """Drop duplicate IPs (first wins), preserving order. (Pure.)"""
    seen: set[str] = set()
    out: list[BatchTarget] = []
    for t in targets:
        if t.ip in seen:
            continue
        seen.add(t.ip)
        out.append(t)
    return out


# ---------------------------------------------------------------------------
# Pure core: scan records (the dcent-migrate `ip|field|payload` format)
# ---------------------------------------------------------------------------


def load_scan_records(records_path: str | Path) -> dict[str, dict[str, str]]:
    """Read a dcent-migrate ``--records`` file into {ip: {field: payload}}.

    Payloads containing ``|`` were sanitized upstream by the tool; a
    malformed line is skipped (the tool's own classifier has the same
    tolerance). (Pure: file read only.)
    """
    records: dict[str, dict[str, str]] = {}
    path = Path(records_path)
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("|")
        if len(parts) < 3:
            continue
        ip, fld = parts[0].strip(), parts[1].strip().lower()
        payload = "|".join(parts[2:])
        records.setdefault(ip, {})[fld] = payload
    return records


# ---------------------------------------------------------------------------
# Pure core: plan-matrix parsing (dcent-migrate --plan output -> rows)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlanRow:
    """The honest per-device plan, parsed from dcent-migrate's own render."""

    ip: str
    firmware_class: str = "unknown"
    shell_class: str = "unknown"
    board: str = ""
    board_state: str = "unknown"          # present|not_in_matrix|unknown
    ssh_push_state: str = "unknown"       # AVAILABLE|PENDING|REFUSED|...
    ssh_push_maturity: str = "unknown"
    stock_upgrade_state: str = "none"
    sd_handoff_state: str = "unknown"
    sd_handoff_maturity: str = "unknown"
    unreachable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "firmware_class": self.firmware_class,
            "shell_class": self.shell_class,
            "board": self.board,
            "board_state": self.board_state,
            "ssh_push_state": self.ssh_push_state,
            "ssh_push_maturity": self.ssh_push_maturity,
            "stock_upgrade_state": self.stock_upgrade_state,
            "sd_handoff_state": self.sd_handoff_state,
            "sd_handoff_maturity": self.sd_handoff_maturity,
            "unreachable": self.unreachable,
        }


_FW_CLASS_RE = re.compile(r"device firmware class\s*:\s*(\S+)\s*\(shell:\s*(\S+?)\)")
_BOARD_RE = re.compile(r"board target\s*:\s*(.*)")
_ROUTE_SSH_RE = re.compile(r"ROUTE ssh-push\s*\|\s*state:\s*([A-Z]+)")
_ROUTE_STOCK_RE = re.compile(r"ROUTE stock-upgrade\s*\|\s*state:\s*([A-Z]+)")
_ROUTE_SD_RE = re.compile(r"ROUTE sd-handoff\s*\|\s*state:\s*([A-Z]+)")
_MATURITY_RE = re.compile(r"maturity:\s*(\S+)")
_UNREACHABLE_RE = re.compile(r"state:\s*UNREACHABLE")


def parse_plan_text(ip: str, plan_text: str) -> PlanRow:
    """Parse one ``dcent-migrate --plan`` render into a PlanRow. (Pure.)

    Every field falls back to ``unknown``/``none`` — a malformed or
    partial plan never fabricates a green state.
    """
    row = PlanRow(ip=ip)
    if _UNREACHABLE_RE.search(plan_text):
        return PlanRow(ip=ip, unreachable=True)
    new = {"unreachable": False}
    m = _FW_CLASS_RE.search(plan_text)
    if m:
        new["firmware_class"] = m.group(1)
        new["shell_class"] = m.group(2).rstrip(")")
    m = _BOARD_RE.search(plan_text)
    if m:
        rest = m.group(1).strip()
        board, state = "", "unknown"
        if rest.startswith("unknown"):
            board, state = "", "unknown"
        elif "NOT in the install matrix" in rest:
            board = rest.split("--", 1)[0].strip()
            state = "not_in_matrix"
        else:
            board = rest.split("(", 1)[0].strip()
            state = "present" if "install matrix row present" in rest else "unknown"
        if board.lower() == "unknown" or not board:
            board, state = "", "unknown"
        new["board"], new["board_state"] = board, state
    m = _ROUTE_SSH_RE.search(plan_text)
    if m:
        new["ssh_push_state"] = m.group(1)
        # The first maturity line after the ssh-push route is its own.
        tail = plan_text[m.end():]
        mm = _MATURITY_RE.search(tail)
        if mm:
            new["ssh_push_maturity"] = mm.group(1)
    m = _ROUTE_STOCK_RE.search(plan_text)
    if m:
        new["stock_upgrade_state"] = m.group(1)
    m = _ROUTE_SD_RE.search(plan_text)
    if m:
        new["sd_handoff_state"] = m.group(1)
        tail = plan_text[m.end():]
        mm = _MATURITY_RE.search(tail)
        if mm:
            new["sd_handoff_maturity"] = mm.group(1)
    return PlanRow(ip=ip, **new)


def build_plan_matrix(
    targets: Sequence[BatchTarget],
    plan_provider: Callable[[BatchTarget], str],
) -> list[PlanRow]:
    """Build the per-device plan matrix via an injected plan-text provider.

    ``plan_provider`` returns the ``dcent-migrate --plan`` text for one
    target (the CLI wiring shells out; tests inject fixtures). A provider
    that raises records an unreachable row, never a fabricated green one.
    """
    rows: list[PlanRow] = []
    for target in targets:
        try:
            text = plan_provider(target)
        except Exception:  # noqa: BLE001 — a planning failure is data
            rows.append(PlanRow(ip=target.ip, unreachable=True))
            continue
        rows.append(parse_plan_text(target.ip, text))
    return rows


def route_state(row: PlanRow) -> str:
    """One word per device for the matrix + report: what this batch will do."""
    if row.unreachable:
        return "unreachable"
    if row.ssh_push_state == "AVAILABLE":
        return "convert"
    if row.ssh_push_state == "PENDING":
        return "pending"
    if row.ssh_push_state == "REFUSED":
        return "refused"
    return row.ssh_push_state.lower() or "unknown"


# ---------------------------------------------------------------------------
# Pure core: per-device results + report
# ---------------------------------------------------------------------------


def verdict_for_exit_code(rc: int | None) -> str:
    """Map a dcent-migrate exit code to the batch verdict word."""
    if rc is None:
        return "timeout"
    return MIGRATE_EXIT_NAMES.get(rc, f"exit_{rc}")


def readback_verdict_for(verdict: str) -> str:
    """The honest readback verdict per outcome word."""
    if verdict == "converted":
        return READBACK_VERIFIED
    if verdict == "readback_mismatch":
        return READBACK_MISMATCH
    return READBACK_NOT_REACHED


def parse_stage_reached(convert_log: str) -> str | None:
    """The furthest ``=== ... (n/7) ===`` stage header in a convert log.

    dcent-migrate prints seven stages since wave 17 (preflight, config
    capture, staging, device-side verify, install, readback, teardown),
    each color-wrapped in ANSI codes; the codes are stripped first (the
    real captured output always carries them — a clean-text regex
    silently matches nothing live). ``None`` when no stage header matched
    (verdicts never depend on this).
    """
    best: str | None = None
    best_n = -1
    for m in _STAGE_RE.finditer(_ANSI_RE.sub("", convert_log or "")):
        n = int(m.group(2))
        if n > best_n:
            best_n, best = n, m.group(1)
    return best


@dataclass
class DeviceResult:
    """One device's outcome in the batch (executed or not)."""

    ip: str
    label: str = ""
    firmware_class: str = ""
    board: str = ""
    artifact: str = ""               # capsule actually used (per-target override wins)
    executed: bool = False           # False = never launched (dry-run/abort)
    dry_run: bool = False
    route: str = "unknown"           # route_state() word at plan time
    exit_code: int | None = None
    duration_s: float = 0.0
    verdict: str = "not_run"
    readback: str = READBACK_NOT_REACHED
    stage_reached: str | None = None
    detail: str = ""                 # last line of the tool output (refusal reason)
    started_at: str = ""
    finished_at: str = ""

    @property
    def success(self) -> bool:
        return self.verdict == "converted"

    @property
    def quarantined(self) -> bool:
        """Failed live attempts only; dry-run rows are never quarantined."""
        return self.executed and not self.success

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "label": self.label,
            "firmware_class": self.firmware_class,
            "board": self.board,
            "artifact": self.artifact,
            "executed": self.executed,
            "dry_run": self.dry_run,
            "route": self.route,
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 3),
            "verdict": self.verdict,
            "readback": self.readback,
            "stage_reached": self.stage_reached,
            "detail": self.detail,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "success": self.success,
            "quarantined": self.quarantined,
        }


@dataclass
class BatchReport:
    """The whole batch: targets, per-device results, summary, quarantine."""

    batch_id: str
    started_at: str
    finished_at: str = ""
    dry_run: bool = False
    max_parallel: int = DEFAULT_MAX_PARALLEL
    artifact: str = ""
    migrate_bin: str = ""
    aborted: bool = False
    plan_rows: list[PlanRow] = field(default_factory=list)
    results: list[DeviceResult] = field(default_factory=list)

    @property
    def converted(self) -> list[DeviceResult]:
        return [r for r in self.results if r.success]

    @property
    def quarantine(self) -> list[DeviceResult]:
        return [r for r in self.results if r.quarantined]

    @property
    def not_started(self) -> list[DeviceResult]:
        return [r for r in self.results if not r.executed]

    def summary(self) -> dict[str, Any]:
        n = len(self.results)
        converted = len(self.converted)
        quarantined = len(self.quarantine)
        not_started = len(self.not_started)
        return {
            "batch_id": self.batch_id,
            "dry_run": self.dry_run,
            "aborted": self.aborted,
            "total": n,
            "converted": converted,
            "quarantined": quarantined,
            "not_started": not_started,
            "all_succeeded": n > 0 and converted == n and not self.aborted,
            "exit_code": batch_exit_code(self),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "dcent-toolbox fleet convert",
            "kind": "batch-conversion-report",
            "batch_id": self.batch_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "dry_run": self.dry_run,
            "max_parallel": self.max_parallel,
            "artifact": self.artifact,
            "migrate_bin": self.migrate_bin,
            "aborted": self.aborted,
            "summary": self.summary(),
            "plan_matrix": [r.to_dict() for r in self.plan_rows],
            "results": [r.to_dict() for r in self.results],
            "quarantine": [r.ip for r in self.quarantine],
        }


def batch_exit_code(report: BatchReport) -> int:
    """Batch-level exit code (see module docstring).

    Computes its own counts — calling :meth:`BatchReport.summary` here
    would recurse forever (``summary`` embeds ``exit_code`` via this
    function). For a dry run, "success" is planning: rc 0 when every
    target is plannable, 50 when some cannot be planned, 51 when none.
    """
    total = len(report.results)
    if report.dry_run:
        planned = sum(
            1 for r in report.results if r.verdict == VERDICT_DRY_RUN_PLANNED
        )
        if total and planned == total:
            return BATCH_EXIT_FULL_SUCCESS
        if planned > 0:
            return BATCH_EXIT_PARTIAL
        return BATCH_EXIT_ALL_FAILED
    converted = sum(1 for r in report.results if r.success)
    not_started = sum(1 for r in report.results if not r.executed)
    if report.aborted and not_started > 0:
        return BATCH_EXIT_ABORTED
    if total == 0:
        return BATCH_EXIT_ALL_FAILED
    if converted == total:
        return BATCH_EXIT_FULL_SUCCESS
    if converted > 0:
        return BATCH_EXIT_PARTIAL
    return BATCH_EXIT_ALL_FAILED


def render_report_table(report: BatchReport) -> str:
    """The human table (plain text, no rich dependency at this layer)."""
    lines: list[str] = []
    title = "Fleet batch conversion (DRY RUN)" if report.dry_run else "Fleet batch conversion"
    lines.append(f"=== {title} — {report.batch_id} ===")
    lines.append(
        f"{'device':<16} {'class':<13} {'route':<10} {'verdict':<26} "
        f"{'rc':>3} {'readback':<18} {'dur':>7}  stage/detail"
    )
    for r in report.results:
        rc = "" if r.exit_code is None else str(r.exit_code)
        stage = r.stage_reached or "-"
        detail = r.detail[:48] if not r.stage_reached else ""
        lines.append(
            f"{(r.label or r.ip):<16} {r.firmware_class:<13} {r.route:<10} "
            f"{r.verdict:<26} {rc:>3} {r.readback:<18} {r.duration_s:>6.1f}s "
            f"{stage} {detail}".rstrip()
        )
    s = report.summary()
    lines.append("")
    lines.append(
        f"total={s['total']} converted={s['converted']} "
        f"quarantined={s['quarantined']} not_started={s['not_started']} "
        f"aborted={str(report.aborted).lower()}"
    )
    q = report.quarantine
    if q:
        lines.append("QUARANTINE (failed devices; all others completed independently):")
        for r in q:
            pre = "pre-contact" if r.verdict in PRE_CONTACT_VERDICTS else "mid-journey"
            lines.append(
                f"  - {r.ip} [{r.firmware_class or 'unknown'}] {r.verdict} "
                f"({pre}, stage: {r.stage_reached or 'n/a'}): {r.detail[:100]}"
            )
    return "\n".join(lines)


def write_report(report: BatchReport, output_dir: str | Path) -> tuple[Path, Path]:
    """Write batch-report.json + batch-report.txt into output_dir. Returns paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "batch-report.json"
    txt_path = out / "batch-report.txt"
    json_path.write_text(
        json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    txt_path.write_text(render_report_table(report) + "\n", encoding="utf-8")
    return json_path, txt_path


# ---------------------------------------------------------------------------
# Pure core: wave scheduling
# ---------------------------------------------------------------------------


def plan_waves(
    targets: Sequence[BatchTarget], max_parallel: int
) -> list[list[BatchTarget]]:
    """Split targets into execution waves of at most ``max_parallel``.

    Pure; the executor runs one wave at a time so abort checks land
    between launches. Order is preserved (deterministic reports).
    """
    if max_parallel < 1:
        raise ValueError("max_parallel must be >= 1")
    return [
        list(targets[i : i + max_parallel])
        for i in range(0, len(targets), max_parallel)
    ]


# ---------------------------------------------------------------------------
# Impure executor: locate + drive the real dcent-migrate
# ---------------------------------------------------------------------------

_REPO_RELATIVE_MIGRATE = ("projects", "dcentos", "tools", "dcent-migrate")


def resolve_migrate_bin() -> str | None:
    """Locate dcent-migrate: $DCENT_MIGRATE_BIN > repo-relative > PATH."""
    env = os.environ.get("DCENT_MIGRATE_BIN", "").strip()
    if env and os.access(env, os.X_OK):
        return env
    # Repo-relative:.../src/dcent_toolbox/core/x.py
    # -> up 5 = workspace root. Also tolerate a pip-installed location by
    # checking the standard worktree layout only.
    here = Path(__file__).resolve()
    for up in range(3, 8):
        candidate = here.parents[up] if up < len(here.parents) else None
        if candidate is None:
            break
        migrate = candidate.joinpath(*_REPO_RELATIVE_MIGRATE)
        if migrate.is_file() and os.access(migrate, os.X_OK):
            return str(migrate)
    found = shutil.which("dcent-migrate")
    if found and os.access(found, os.X_OK):
        return found
    return None


def build_plan_command(
    target: BatchTarget,
    migrate_bin: str,
    records_file: str | None,
) -> list[str]:
    """The ``--plan`` argv for one device (records-first: no device contact)."""
    cmd = [migrate_bin, "--plan", target.ip]
    if records_file:
        cmd += ["--records", records_file]
    elif target.firmware_class:
        cmd += ["--firmware", target.firmware_class]
    if target.board:
        cmd += ["--board", target.board]
    return cmd


def build_convert_command(
    target: BatchTarget,
    migrate_bin: str,
    artifact: str,
    identity: str | None,
    ssh_user: str,
) -> list[str]:
    """The ``--convert`` argv for one device. Every tool gate stays on.

    A per-target ``artifact`` override wins over the batch default
    (mixed fleets: different control boards need different capsules).
    """
    capsule = target.artifact or artifact
    cmd = [
        migrate_bin,
        "--convert", target.ip,
        "--artifact", capsule,
        "--yes",
        "--ssh-port", str(target.ssh_port),
        "--ssh-user", ssh_user,
        # The tool's own classify probe runs inside --convert; point it at
        # THIS device's banner/http ports (not the 22,80 default) WITH
        # EXPLICIT ROLE SUFFIXES. The tool resolves an unsuffixed port's
        # role from its probe-role table and treats non-table ports as ssh
        # (zero-byte banner read) — so a twin/device bound on a non-table
        # HTTP port (e.g. 18480) would never have its title read and would
        # classify unknown → exit 28. The batch layer knows which port is
        # which; the suffixes say so (found by the wave-18 luxos
        # inheritance test, fixed here in wave 19).
        "--ports", f"{target.ssh_port}:ssh,{target.http_port}:http",
    ]
    if identity:
        cmd += ["--identity", identity]
    if target.board:
        cmd += ["--board", target.board]
    return cmd


class AbortEvent(threading.Event):
    """A threading.Event named for its role (SIGINT sets it)."""


def _run_one_convert(
    target: BatchTarget,
    cmd: list[str],
    timeout_s: int,
    plan_row: PlanRow | None,
    now: Callable[[], str],
) -> DeviceResult:
    """Execute one dcent-migrate convert subprocess -> DeviceResult."""
    started = now()
    t0 = datetime.now(timezone.utc)
    try:
        proc = subprocess.run(  # noqa: S603 — our own tool, fixed argv
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        rc, out = proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        rc, out = None, (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        out = f"batch timeout after {timeout_s}s"
    except FileNotFoundError:
        rc, out = None, "dcent-migrate binary vanished mid-batch"
    except Exception as exc:  # noqa: BLE001 — one device's crash is data
        rc, out = None, f"executor error: {exc!r}"
    finished_at = datetime.now(timezone.utc)
    verdict = verdict_for_exit_code(rc)
    tail = ""
    for line in reversed((out or "").strip().splitlines()):
        line = line.strip()
        if line:
            tail = line
            break
    return DeviceResult(
        ip=target.ip,
        label=target.label,
        firmware_class=plan_row.firmware_class if plan_row else target.firmware_class,
        board=target.board or (plan_row.board if plan_row else ""),
        artifact=target.artifact or cmd[cmd.index("--artifact") + 1],
        executed=True,
        route=route_state(plan_row) if plan_row else "convert",
        exit_code=rc,
        duration_s=(finished_at - t0).total_seconds(),
        verdict=verdict,
        readback=readback_verdict_for(verdict),
        stage_reached=parse_stage_reached(out or ""),
        detail=tail,
        started_at=started,
        finished_at=now(),
    )


def run_batch_convert(
    targets: Sequence[BatchTarget],
    *,
    migrate_bin: str,
    artifact: str,
    identity: str | None = None,
    ssh_user: str = "root",
    max_parallel: int = DEFAULT_MAX_PARALLEL,
    timeout_s: int = DEFAULT_DEVICE_TIMEOUT_S,
    records_file: str | None = None,
    dry_run: bool = False,
    abort_event: AbortEvent | None = None,
    plan_provider: Callable[[BatchTarget], str] | None = None,
    convert_runner: Callable[..., DeviceResult] | None = None,
    now: Callable[[], str] | None = None,
) -> BatchReport:
    """Execute the batch. ONE device's failure never aborts another.

    ``plan_provider``/``convert_runner``/``now`` are injection seams for
    tests; production wiring uses the subprocess versions above.
    """
    now = now or (lambda: datetime.now(timezone.utc).isoformat())
    batch_id = f"fleet-convert-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    report = BatchReport(
        batch_id=batch_id,
        started_at=now(),
        dry_run=dry_run,
        max_parallel=max_parallel,
        artifact=str(artifact) if not dry_run else "",
        migrate_bin=migrate_bin,
    )

    # Phase 1 — plan matrix (records-first; never touches devices when
    # records or pinned classes exist; see the DRY-RUN LAW).
    def _default_plan_provider(target: BatchTarget) -> str:
        cmd = build_plan_command(target, migrate_bin, records_file)
        proc = subprocess.run(  # noqa: S603 — our own tool, fixed argv
            cmd, capture_output=True, text=True, timeout=60, check=False
        )
        return (proc.stdout or "") + (proc.stderr or "")

    provider = plan_provider or _default_plan_provider

    if dry_run:
        # DRY-RUN LAW (module-enforced, not just CLI-enforced): a device
        # with neither records coverage nor a pinned class would make
        # `dcent-migrate --plan` fall back to a LIVE passive probe (its
        # records check is a non-empty-file test). Never invoke the plan
        # subprocess for such a device in dry-run — record it unreachable
        # instead. Zero device contact, no exceptions.
        records_map = load_scan_records(records_file) if records_file else {}
        plan_targets = [
            t for t in targets
            if t.ip in records_map or t.firmware_class
        ]
        unreachable_targets = [t for t in targets if t not in plan_targets]
    else:
        plan_targets = list(targets)
        unreachable_targets = []

    report.plan_rows = build_plan_matrix(plan_targets, provider) + [
        PlanRow(ip=t.ip, unreachable=True) for t in unreachable_targets
    ]
    # Restore target order (report rows are per-target, deterministic).
    order = {t.ip: i for i, t in enumerate(targets)}
    report.plan_rows.sort(key=lambda r: order.get(r.ip, len(order)))
    plan_by_ip = {row.ip: row for row in report.plan_rows}

    if dry_run:
        for target in targets:
            row = plan_by_ip.get(target.ip, PlanRow(ip=target.ip, unreachable=True))
            # Dry-run verdict semantics: PLANNED = the batch WILL launch a
            # convert attempt on this device (the route column carries the
            # AVAILABLE/PENDING/REFUSED truth — admission itself stays the
            # TOOL's gate; the batch never duplicates it). REFUSED = no
            # classification input, the device cannot even be planned.
            refused = row.unreachable
            report.results.append(
                DeviceResult(
                    ip=target.ip,
                    label=target.label,
                    firmware_class=row.firmware_class,
                    board=target.board or row.board,
                    artifact=target.artifact or str(artifact),
                    executed=False,
                    dry_run=True,
                    route=route_state(row),
                    verdict=VERDICT_DRY_RUN_REFUSED if refused else VERDICT_DRY_RUN_PLANNED,
                    readback=READBACK_NOT_REACHED,
                    detail=(
                        "no classification input for this device (absent from records, no pinned class)"
                        if row.unreachable
                        else (
                            f"route state {row.ssh_push_state}; the batch will "
                            "attempt — admission is dcent-migrate's own gate"
                        )
                    ),
                    started_at=report.started_at,
                    finished_at=now(),
                )
            )
        report.finished_at = now()
        return report

    # Phase 2 — live conversion, wave-scheduled, isolated per device.
    abort = abort_event or AbortEvent()
    runner = convert_runner or _run_one_convert
    waves = plan_waves(targets, max_parallel)
    for wave in waves:
        if abort.is_set():
            report.aborted = True
            for target in wave:
                report.results.append(
                    DeviceResult(
                        ip=target.ip,
                        label=target.label,
                        firmware_class=(
                            plan_by_ip[target.ip].firmware_class
                            if target.ip in plan_by_ip
                            else target.firmware_class
                        ),
                        board=target.board,
                        artifact=target.artifact or str(artifact),
                        executed=False,
                        route=route_state(plan_by_ip[target.ip])
                        if target.ip in plan_by_ip
                        else "convert",
                        verdict=VERDICT_ABORTED_NOT_STARTED,
                        detail="SIGINT: batch stopped before this device launched",
                        started_at=now(),
                        finished_at=now(),
                    )
                )
            continue
        with ThreadPoolExecutor(max_workers=len(wave)) as pool:
            futures = []
            for target in wave:
                cmd = build_convert_command(
                    target, migrate_bin, str(artifact), identity, ssh_user
                )
                futures.append(
                    pool.submit(
                        runner, target, cmd, timeout_s, plan_by_ip.get(target.ip), now
                    )
                )
            # as_completed not needed: fixed wave, collect in target order
            # so reports are deterministic regardless of finish order. A
            # runner that RAISES is one device's failure — synthesized as a
            # quarantined result, never an abort of the batch (isolation law).
            for target, future in zip(wave, futures):
                try:
                    report.results.append(future.result())
                except Exception as exc:  # noqa: BLE001 — isolation law
                    report.results.append(
                        DeviceResult(
                            ip=target.ip,
                            label=target.label,
                            firmware_class=target.firmware_class,
                            board=target.board,
                            artifact=target.artifact or str(artifact),
                            executed=True,
                            route="convert",
                            verdict="executor_error",
                            detail=repr(exc),
                            started_at=now(),
                            finished_at=now(),
                        )
                    )
    report.finished_at = now()
    return report


# ---------------------------------------------------------------------------
# SIGINT wiring (best-effort; the CLI installs/uninstalls around the run)
# ---------------------------------------------------------------------------


class BatchAbortHandler:
    """Install a SIGINT handler that sets an AbortEvent (restores on exit)."""

    def __init__(self) -> None:
        self.event = AbortEvent()
        self._previous: Any = None

    def __enter__(self) -> "BatchAbortHandler":
        try:
            self._previous = signal.signal(signal.SIGINT, self._on_sigint)
        except ValueError:  # non-main thread: no signal handling
            self._previous = None
        return self

    def _on_sigint(self, signum: int, frame: Any) -> None:  # noqa: ANN401
        self.event.set()

    def __exit__(self, *exc: Any) -> None:
        if self._previous is not None:
            try:
                signal.signal(signal.SIGINT, self._previous)
            except ValueError:
                pass
