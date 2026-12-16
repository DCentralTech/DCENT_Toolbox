# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Batch fleet rollback: orchestrate the revert rail across many devices.

Wave-18 FLEET-ROLLBACK lane — the wave-17 fleet lane's own named
follow-up. Wave 17 landed two rails separately: (a) ``dcent fleet
convert`` batch orchestration (``fleet_batch.py`` — twin-farm-proven
with per-device isolation and quarantine) and (b) the never-destructive
rollback rail (``dcent-rollback`` host tool + device-side executors;
am2 twin A→B→A proven). This module composes them: the fleet surface
gets its symmetry — install AND uninstall at fleet scale.

SEPARATION OF CONCERNS (the toolbox test law: no network, no root):

* The PURE CORE below — eligibility parsing from the rail's own probe
  document, best-target selection, verdict mapping, wave scheduling
  (reused from :mod:`fleet_batch`, not duplicated), report
  building/rendering — consumes only injected strings/callables.
* The IMPURE EXECUTOR (bottom) shells out to the real
  ``dcent-rollback`` tool per device. Its gates are the rail's own:
  read-only probe, fresh plan at execute time, device-side executor
  re-verification (TOCTOU), fw_setenv-only mutation. The batch layer
  adds NO bypass and no alternative code path — it never writes to a
  device itself; every mutation stays device-side through the rail's
  executors (the never-destructive law at fleet scale).

ISOLATION LAW (binding operator semantics, inherited from fleet
convert): one device's failure NEVER aborts another device. Failures
are quarantined into a per-batch list and reported at the end. There
is no stop-on-failure mode by design; ``--continue-on-error`` exists
on the CLI as an explicit affirmation of the default.

DRY-RUN LAW: ``dry_run=True`` builds the eligibility matrix from
SAVED probe documents (``--states``) only and NEVER touches a device —
not even the read-only SSH probe. A dry-run without states coverage
for a target is a usage refusal, not an implicit probe. (This mirrors
fleet convert's records-first law; the states file is the rollback
grammar's ``--records``.)

UNKNOWN-STATE LAW: a device whose best rollback target is ``unknown``
(selector keys disagree / slot census absent) is NEVER given an
execute attempt — the plan the tool would build for such a target
carries null selector fields and its refusal would masquerade as
``plan_stale``. The honest move is to report ``unknown`` as-is with
the probe's reason. ``not_eligible`` devices ARE executed (with their
class's kind) so the TOOL's own gate delivers the refusal — admission
is never duplicated by the batch.

ABORT SEMANTICS (identical to fleet convert): SIGINT sets an abort
event. The scheduler stops LAUNCHING new devices; devices already
rolling back are allowed to finish (interrupting an in-flight env
commit is the dangerous move; the device executor's transaction is
the safe unit of interruption). Unlaunched devices are recorded as
``aborted_not_started``. The batch still writes its report.

Exit codes (batch-level, identical vocabulary to fleet convert;
distinct from the per-device tool codes 1-24):

* 0   every device rolled back (executor-committed), or every target
      plannable in dry-run
* 50  partial: at least one success AND at least one quarantine
* 51  no device succeeded
* 52  aborted before completion (unlaunched devices remain)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from .fleet_batch import (
    BATCH_EXIT_ABORTED,
    BATCH_EXIT_ALL_FAILED,
    BATCH_EXIT_FULL_SUCCESS,
    BATCH_EXIT_PARTIAL,
    AbortEvent,
    BatchAbortHandler,  # noqa: F401 — re-exported for CLI wiring
    BatchTarget,
    dedupe_targets,
    parse_targets,
    plan_waves,
)

# ---------------------------------------------------------------------------
# dcent-rollback exit-code -> verdict vocabulary (mirrors the tool's header
# table; single home stays the tool — this is a presentation mapping)
# ---------------------------------------------------------------------------

ROLLBACK_EXIT_NAMES: dict[int, str] = {
    0: "rolled_back",
    1: "internal_failure",
    2: "usage_error",
    3: "confirmation_required",
    10: "ssh_failed",
    11: "state_unreadable",
    20: "no_target",
    21: "not_eligible",
    22: "plan_stale",
    23: "executor_refused",
    24: "executor_unavailable",
}

# Verdicts that mean "the device was never asked to mutate anything"
# (probe-side / policy refusals) — the report splits these from
# mid-journey refusals. ``unknown`` is the UNKNOWN-STATE LAW verdict.
PRE_CONTACT_VERDICTS = frozenset({
    "confirmation_required",
    "usage_error",
    "internal_failure",
    "ssh_failed",
    "state_unreadable",
    "not_eligible",
    "no_target",
    "unknown",
    "probe_failed",
    "rollback_bin_missing",
})

VERDICT_DRY_RUN_PLANNED = "dry_run_planned"
VERDICT_DRY_RUN_REFUSED = "dry_run_refused"
VERDICT_ABORTED_NOT_STARTED = "aborted_not_started"

# The executor's own post-flip readback classification (parsed from its
# output — never inferred from a zero exit alone; a flip that cannot
# prove itself is not a success claim).
READBACK_COMMITTED = "committed"
READBACK_UNCHANGED = "unchanged"
READBACK_INDETERMINATE = "indeterminate"
READBACK_VERIFICATION_REFUSED = "verification_refused"
READBACK_NOT_REACHED = "not_reached"

DEFAULT_MAX_PARALLEL = 3
DEFAULT_DEVICE_TIMEOUT_S = 600
PROBE_TIMEOUT_S = 60

# Eligibility states the batch will hand to the tool's execute gate.
SELECTABLE_STATES = ("verified_previous", "eligible")


# ---------------------------------------------------------------------------
# Pure core: the eligibility matrix (dcent-rollback --targets document)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RollbackPlanRow:
    """The honest per-device rollback eligibility, from the rail's probe.

    Every field falls back to a refusal word — a malformed or partial
    document never fabricates an eligible state.
    """

    ip: str
    board: str = "(unreadable)"
    topology: str = "unknown"
    kind: str = ""                # best/executed target kind ("" = none)
    target_id: str = ""           # best/executed target id ("" = none)
    state: str = "unreachable"    # verified_previous|eligible|not_eligible|unknown|unreachable|no_state
    reason: str = ""              # the probe's own reason text
    env_key: str = ""
    env_value_current: str = ""
    env_value_target: str = ""
    # What the batch will submit to ``dcent-rollback --execute``:
    # None means NO execute attempt (UNKNOWN-STATE LAW, or dry-run refusal).
    submit: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "board": self.board,
            "storage_topology": self.topology,
            "kind": self.kind,
            "target_id": self.target_id,
            "state": self.state,
            "reason": self.reason,
            "env_key": self.env_key,
            "env_value_current": self.env_value_current,
            "env_value_target": self.env_value_target,
            "submit": self.submit,
        }


def _pick_best_target(
    targets: Sequence[dict[str, Any]], kind_pin: str = ""
) -> tuple[Optional[dict[str, Any]], str]:
    """Choose the target the batch will submit (None = do not submit).

    Priority: the rail's own ordering — ``verified_previous`` (a
    persisted, receipt-validated previous image) beats ``eligible``.
    A ``kind_pin`` restricts submission to that kind. ``not_eligible``
    targets are submitted so the TOOL refuses them itself (admission
    stays the tool's gate); ``unknown`` targets are never submitted
    (UNKNOWN-STATE LAW). Returns (target_or_None, state_word).
    """
    candidates = [
        t for t in targets
        if t.get("state") in SELECTABLE_STATES
        and (not kind_pin or t.get("kind") == kind_pin)
    ]
    if candidates:
        for want in SELECTABLE_STATES:
            for t in candidates:
                if t.get("state") == want:
                    return t, str(t.get("state"))
        return candidates[0], str(candidates[0].get("state"))
    # No selectable target: representative = first of the pinned kind
    # (or first overall) carries the honest state.
    rep = next(
        (t for t in targets if not kind_pin or t.get("kind") == kind_pin),
        targets[0] if targets else None,
    )
    if rep is None:
        return None, "no_target"
    state = str(rep.get("state") or "unknown")
    submit = state == "not_eligible"
    return (rep if submit else None), state


def parse_eligibility(
    ip: str, probe_json: str, kind_pin: str = ""
) -> RollbackPlanRow:
    """Parse one ``dcent-rollback --targets`` JSON document. (Pure.)

    A document that fails to parse records an ``unreachable`` row,
    never a fabricated green one (the probe-failure grammar).
    """
    try:
        doc = json.loads(probe_json)
        targets = doc.get("targets") or []
        if not isinstance(targets, list):
            raise ValueError("targets is not a list")
    except Exception:  # noqa: BLE001 — an unparsable probe is data
        return RollbackPlanRow(
            ip=ip, state="unreachable",
            reason="probe document unparsable (tool output was not the targets JSON)",
        )
    best, state = _pick_best_target(targets, kind_pin)
    common = {
        "board": str(doc.get("board_target") or "(unreadable)"),
        "topology": str(doc.get("storage_topology") or "unknown"),
    }
    if best is None:
        # unknown / no_target: never submitted; representative reason stays.
        rep = targets[0] if targets else {}
        return RollbackPlanRow(
            ip=ip, state=state,
            reason=str(rep.get("reason") or "no rollback target observed"),
            submit=False, **common,
        )
    return RollbackPlanRow(
        ip=ip,
        kind=str(best.get("kind") or ""),
        target_id=str(best.get("target_id") or ""),
        state=state,
        reason=str(best.get("reason") or ""),
        env_key=str(best.get("env_key") or ""),
        env_value_current=str(best.get("env_value_current") or ""),
        env_value_target=str(best.get("env_value_target") or ""),
        submit=True, **common,
    )


def build_eligibility_matrix(
    targets: Sequence[BatchTarget],
    probe_provider: Callable[[BatchTarget], str],
    kind_pin: str = "",
) -> list[RollbackPlanRow]:
    """Build the per-device eligibility matrix via an injected provider.

    ``probe_provider`` returns the ``dcent-rollback --targets`` JSON
    text for one target (the CLI wiring shells out; tests inject
    fixtures). A provider that raises records an unreachable row.
    """
    rows: list[RollbackPlanRow] = []
    for target in targets:
        try:
            text = probe_provider(target)
        except Exception:  # noqa: BLE001 — a probe failure is data
            rows.append(RollbackPlanRow(ip=target.ip, state="unreachable"))
            continue
        rows.append(parse_eligibility(target.ip, text, kind_pin))
    return rows


def rollback_state(row: RollbackPlanRow) -> str:
    """One word per device for the matrix + report: what this batch will do."""
    if row.state in ("verified_previous", "eligible"):
        return "rollback"
    return row.state  # not_eligible | unknown | unreachable | no_state ...


# ---------------------------------------------------------------------------
# Pure core: dry-run states input (the zero-contact eligibility source)
# ---------------------------------------------------------------------------


def load_states_documents(
    states_path: str | Path | None,
    targets: Iterable[BatchTarget],
) -> dict[str, str]:
    """Load saved probe documents: {ip: targets-JSON-text}.

    Accepts a DIRECTORY of ``<ip>.json`` files (each exactly what
    ``dcent-rollback --targets <ip>`` prints) or a single JSON file
    mapping ``ip`` → document. Missing path → empty map (the dry-run
    gate then refuses every target honestly). (Pure: file read only.)
    """
    out: dict[str, str] = {}
    if not states_path:
        return out
    path = Path(states_path)
    if path.is_dir():
        for child in sorted(path.glob("*.json")):
            out[child.stem] = child.read_text(encoding="utf-8")
        return out
    if path.is_file():
        try:
            mapping = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 — an unparsable states file is data
            return out
        if isinstance(mapping, dict):
            for ip, doc in mapping.items():
                if isinstance(doc, dict):
                    out[str(ip)] = json.dumps(doc)
                elif isinstance(doc, str):
                    out[str(ip)] = doc
    return out


# ---------------------------------------------------------------------------
# Pure core: per-device results + report
# ---------------------------------------------------------------------------


def verdict_for_exit_code(rc: int | None) -> str:
    """Map a dcent-rollback exit code to the batch verdict word."""
    if rc is None:
        return "timeout"
    return ROLLBACK_EXIT_NAMES.get(rc, f"exit_{rc}")


def parse_readback_classification(
    verdict: str, execute_output: str
) -> str:
    """The honest executor-classification verdict per outcome.

    Success (``rolled_back``) still requires the executor's own
    ``prepared``/``committed`` marker in its output — a bare rc 0
    with no marker is ``not_reached``, never a success claim.
    """
    text = (execute_output or "").lower()
    if verdict == "executor_refused":
        return READBACK_VERIFICATION_REFUSED
    if verdict == "plan_stale":
        return READBACK_NOT_REACHED
    if "rollback prepared" in text or "native rollback prepared" in text:
        return READBACK_COMMITTED
    if "was not committed" in text:
        return READBACK_UNCHANGED
    if "indeterminate" in text:
        return READBACK_INDETERMINATE
    return READBACK_NOT_REACHED


def readback_verdict_for(verdict: str, execute_output: str = "") -> str:
    """Back-compat alias used by the report builder."""
    if verdict == "rolled_back":
        return parse_readback_classification(verdict, execute_output)
    return READBACK_NOT_REACHED


def last_line(text: str) -> str:
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip()
        if line:
            return line
    return ""


@dataclass
class RollbackDeviceResult:
    """One device's outcome in the batch (executed or not)."""

    ip: str
    label: str = ""
    board: str = ""
    topology: str = ""
    kind: str = ""                  # rollback kind actually submitted
    target_id: str = ""             # target id actually submitted
    state: str = "unknown"          # plan-time eligibility state
    phase: str = "plan"             # plan | probe | execute (where it ended)
    executed: bool = False          # False = never submitted (dry-run/abort/unknown)
    dry_run: bool = False
    exit_code: int | None = None    # tool rc of the phase that ended it
    duration_s: float = 0.0
    verdict: str = "not_run"
    readback: str = READBACK_NOT_REACHED
    detail: str = ""
    started_at: str = ""
    finished_at: str = ""

    @property
    def success(self) -> bool:
        return self.verdict == "rolled_back" and self.readback == READBACK_COMMITTED

    @property
    def quarantined(self) -> bool:
        """Failed live attempts only; dry-run rows are never quarantined."""
        return (not self.dry_run) and not self.success

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "label": self.label,
            "board": self.board,
            "storage_topology": self.topology,
            "kind": self.kind,
            "target_id": self.target_id,
            "state": self.state,
            "phase": self.phase,
            "executed": self.executed,
            "dry_run": self.dry_run,
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 3),
            "verdict": self.verdict,
            "readback": self.readback,
            "detail": self.detail,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "success": self.success,
            "quarantined": self.quarantined,
        }


@dataclass
class RollbackBatchReport:
    """The whole batch: eligibility matrix, per-device results, quarantine."""

    batch_id: str
    started_at: str
    finished_at: str = ""
    dry_run: bool = False
    max_parallel: int = DEFAULT_MAX_PARALLEL
    rollback_bin: str = ""
    kind_pin: str = ""
    states_path: str = ""
    aborted: bool = False
    plan_rows: list[RollbackPlanRow] = field(default_factory=list)
    results: list[RollbackDeviceResult] = field(default_factory=list)

    @property
    def rolled_back(self) -> list[RollbackDeviceResult]:
        return [r for r in self.results if r.success]

    @property
    def quarantine(self) -> list[RollbackDeviceResult]:
        return [r for r in self.results if r.quarantined]

    @property
    def not_executed(self) -> list[RollbackDeviceResult]:
        return [r for r in self.results if not r.executed]

    def summary(self) -> dict[str, Any]:
        n = len(self.results)
        rolled = len(self.rolled_back)
        return {
            "batch_id": self.batch_id,
            "dry_run": self.dry_run,
            "aborted": self.aborted,
            "total": n,
            "rolled_back": rolled,
            "quarantined": len(self.quarantine),
            "not_executed": len(self.not_executed),
            "all_succeeded": n > 0 and rolled == n and not self.aborted,
            "exit_code": rollback_batch_exit_code(self),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "dcent-toolbox fleet rollback",
            "kind": "batch-rollback-report",
            "batch_id": self.batch_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "dry_run": self.dry_run,
            "max_parallel": self.max_parallel,
            "rollback_bin": self.rollback_bin,
            "kind_pin": self.kind_pin,
            "states_path": self.states_path,
            "aborted": self.aborted,
            "summary": self.summary(),
            "eligibility_matrix": [r.to_dict() for r in self.plan_rows],
            "results": [r.to_dict() for r in self.results],
            "quarantine": [r.ip for r in self.quarantine],
        }


def rollback_batch_exit_code(report: RollbackBatchReport) -> int:
    """Batch-level exit code (identical vocabulary to fleet convert).

    For a dry run, "success" is planning: rc 0 when every target is
    plannable, 50 when some cannot be planned, 51 when none.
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
    rolled = sum(1 for r in report.results if r.success)
    aborted_unlaunched = sum(
        1 for r in report.results if r.verdict == VERDICT_ABORTED_NOT_STARTED
    )
    if report.aborted and aborted_unlaunched > 0:
        return BATCH_EXIT_ABORTED
    if total == 0:
        return BATCH_EXIT_ALL_FAILED
    if rolled == total:
        return BATCH_EXIT_FULL_SUCCESS
    if rolled > 0:
        return BATCH_EXIT_PARTIAL
    return BATCH_EXIT_ALL_FAILED


def render_report_table(report: RollbackBatchReport) -> str:
    """The human table (plain text, no rich dependency at this layer)."""
    lines: list[str] = []
    title = "Fleet batch rollback (DRY RUN)" if report.dry_run else "Fleet batch rollback"
    lines.append(f"=== {title} — {report.batch_id} ===")
    lines.append(
        f"{'device':<16} {'kind':<24} {'state':<18} {'verdict':<20} "
        f"{'rc':>3} {'readback':<20} {'dur':>7}  detail"
    )
    for r in report.results:
        rc = "" if r.exit_code is None else str(r.exit_code)
        kind = r.kind or "-"
        lines.append(
            f"{(r.label or r.ip):<16} {kind:<24} {r.state:<18} "
            f"{r.verdict:<20} {rc:>3} {r.readback:<20} {r.duration_s:>6.1f}s "
            f"{r.detail[:60]}".rstrip()
        )
    s = report.summary()
    lines.append("")
    lines.append(
        f"total={s['total']} rolled_back={s['rolled_back']} "
        f"quarantined={s['quarantined']} not_executed={s['not_executed']} "
        f"aborted={str(report.aborted).lower()}"
    )
    q = report.quarantine
    if q:
        lines.append(
            "QUARANTINE (failed devices; all others completed independently):"
        )
        for r in q:
            pre = "pre-contact" if r.verdict in PRE_CONTACT_VERDICTS else "mid-journey"
            lines.append(
                f"  - {r.ip} [{r.kind or 'no-kind'}] {r.verdict} ({pre}, "
                f"phase: {r.phase}): {r.detail[:100]}"
            )
    return "\n".join(lines)


def write_report(
    report: RollbackBatchReport, output_dir: str | Path
) -> tuple[Path, Path]:
    """Write batch-report.json + batch-report.txt into output_dir."""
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
# Impure executor: locate + drive the real dcent-rollback
# ---------------------------------------------------------------------------

_REPO_RELATIVE_ROLLBACK = ("projects", "dcentos", "tools", "dcent-rollback")


def resolve_rollback_bin() -> str | None:
    """Locate dcent-rollback: $DCENT_ROLLBACK_BIN > repo-relative > PATH."""
    env = os.environ.get("DCENT_ROLLBACK_BIN", "").strip()
    if env and os.access(env, os.X_OK):
        return env
    here = Path(__file__).resolve()
    for up in range(3, 8):
        candidate = here.parents[up] if up < len(here.parents) else None
        if candidate is None:
            break
        tool = candidate.joinpath(*_REPO_RELATIVE_ROLLBACK)
        if tool.is_file() and os.access(tool, os.X_OK):
            return str(tool)
    found = shutil.which("dcent-rollback")
    if found and os.access(found, os.X_OK):
        return found
    return None


def build_probe_command(
    target: BatchTarget,
    rollback_bin: str,
    ssh_user: str,
    identity: str | None,
) -> list[str]:
    """The read-only ``--targets`` argv for one device."""
    cmd = [
        rollback_bin,
        "--targets", target.ip,
        "--ssh-port", str(target.ssh_port),
        "--ssh-user", ssh_user,
    ]
    if identity:
        cmd += ["--identity", identity]
    return cmd


def build_execute_command(
    target: BatchTarget,
    rollback_bin: str,
    kind: str,
    target_id: str,
    ssh_user: str,
    identity: str | None,
) -> list[str]:
    """The ``--execute`` argv for one device. Every rail gate stays on.

    ``--yes`` here is the BATCH's already-confirmed state (the CLI
    demanded ``--yes`` first); the device-side executor still
    re-verifies everything against actual state before any flip.
    """
    cmd = [
        rollback_bin,
        "--execute", target.ip,
        "--kind", kind,
        "--target-id", target_id,
        "--yes",
        "--ssh-port", str(target.ssh_port),
        "--ssh-user", ssh_user,
    ]
    if identity:
        cmd += ["--identity", identity]
    return cmd


def _run_subprocess(
    cmd: list[str], timeout_s: int
) -> tuple[int | None, str]:
    """Run one tool subprocess; (rc, combined output). Never raises."""
    try:
        proc = subprocess.run(  # noqa: S603 — our own tool, fixed argv
            cmd, capture_output=True, text=True, timeout=timeout_s, check=False
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return None, f"batch timeout after {timeout_s}s"
    except FileNotFoundError:
        return None, "dcent-rollback binary vanished mid-batch"
    except Exception as exc:  # noqa: BLE001 — one device's crash is data
        return None, f"executor error: {exc!r}"


def _run_one_device(
    target: BatchTarget,
    rollback_bin: str,
    ssh_user: str,
    identity: str | None,
    timeout_s: int,
    kind_pin: str,
    now: Callable[[], str],
) -> RollbackDeviceResult:
    """Probe + (if submittable) execute one device -> result.

    This whole function is one device's journey: a probe failure, an
    unknown state, or an execute refusal lands in THIS device's result
    and never propagates (isolation law).
    """
    started = now()
    t0 = datetime.now(timezone.utc)

    # Phase A — read-only probe (the rail's honest enumeration).
    rc, out = _run_subprocess(
        build_probe_command(target, rollback_bin, ssh_user, identity),
        PROBE_TIMEOUT_S,
    )
    if rc != 0:
        return RollbackDeviceResult(
            ip=target.ip, label=target.label, phase="probe",
            executed=False, exit_code=rc,
            duration_s=(datetime.now(timezone.utc) - t0).total_seconds(),
            verdict=verdict_for_exit_code(rc),
            readback=READBACK_NOT_REACHED,
            detail=f"probe: {last_line(out)}",
            started_at=started, finished_at=now(),
        )
    row = parse_eligibility(target.ip, out, kind_pin)
    if not row.submit:
        # UNKNOWN-STATE LAW: unknown/no-target rows are reported as-is.
        return RollbackDeviceResult(
            ip=target.ip, label=target.label, board=row.board,
            topology=row.topology, kind=row.kind, target_id=row.target_id,
            state=row.state, phase="plan", executed=False, exit_code=rc,
            duration_s=(datetime.now(timezone.utc) - t0).total_seconds(),
            verdict="unknown" if row.state == "unknown" else row.state,
            readback=READBACK_NOT_REACHED,
            detail=f"not submitted: {row.reason or row.state}",
            started_at=started, finished_at=now(),
        )

    # Phase B — confirmed execution through the rail (fresh plan,
    # device-side verification, fw_setenv-only mutation).
    cmd = build_execute_command(
        target, rollback_bin, row.kind, row.target_id, ssh_user, identity
    )
    erc, eout = _run_subprocess(cmd, timeout_s)
    verdict = verdict_for_exit_code(erc)
    return RollbackDeviceResult(
        ip=target.ip, label=target.label, board=row.board,
        topology=row.topology, kind=row.kind, target_id=row.target_id,
        state=row.state, phase="execute", executed=True, exit_code=erc,
        duration_s=(datetime.now(timezone.utc) - t0).total_seconds(),
        verdict=verdict,
        readback=parse_readback_classification(verdict, eout),
        detail=last_line(eout),
        started_at=started, finished_at=now(),
    )


def run_batch_rollback(
    targets: Sequence[BatchTarget],
    *,
    rollback_bin: str,
    max_parallel: int = DEFAULT_MAX_PARALLEL,
    timeout_s: int = DEFAULT_DEVICE_TIMEOUT_S,
    ssh_user: str = "root",
    identity: str | None = None,
    kind_pin: str = "",
    dry_run: bool = False,
    states_path: str | Path | None = None,
    abort_event: AbortEvent | None = None,
    device_runner: Callable[..., RollbackDeviceResult] | None = None,
    now: Callable[[], str] | None = None,
) -> RollbackBatchReport:
    """Execute the batch. ONE device's failure never aborts another.

    ``device_runner``/``now`` are injection seams for tests; production
    wiring uses the subprocess version above.
    """
    now = now or (lambda: datetime.now(timezone.utc).isoformat())
    batch_id = f"fleet-rollback-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    report = RollbackBatchReport(
        batch_id=batch_id,
        started_at=now(),
        dry_run=dry_run,
        max_parallel=max_parallel,
        rollback_bin=str(rollback_bin) if not dry_run else "",
        kind_pin=kind_pin,
        states_path=str(states_path) if states_path else "",
    )

    if dry_run:
        # DRY-RUN LAW (module-enforced, not just CLI-enforced): the
        # eligibility matrix comes EXCLUSIVELY from saved states
        # documents. No subprocess is spawned, no device is probed —
        # not even read-only. Targets without states coverage are
        # refused honestly.
        states = load_states_documents(states_path, targets)
        rows: list[RollbackPlanRow] = []
        for target in targets:
            doc = states.get(target.ip)
            if doc is None:
                rows.append(RollbackPlanRow(
                    ip=target.ip, state="no_state",
                    reason="no saved probe document for this device (pass "
                           "--states from 'dcent-rollback --targets')",
                ))
            else:
                rows.append(parse_eligibility(target.ip, doc, kind_pin))
        report.plan_rows = rows
        for target, row in zip(targets, rows):
            refused = not row.submit
            report.results.append(RollbackDeviceResult(
                ip=target.ip, label=target.label, board=row.board,
                topology=row.topology, kind=row.kind,
                target_id=row.target_id, state=row.state, phase="plan",
                executed=False, dry_run=True,
                verdict=(
                    VERDICT_DRY_RUN_REFUSED if refused else VERDICT_DRY_RUN_PLANNED
                ),
                readback=READBACK_NOT_REACHED,
                detail=(
                    row.reason
                    if refused
                    else f"route state {row.state}; the batch will submit "
                         f"{row.kind} {row.target_id} — admission and "
                         "verification stay dcent-rollback's own gates"
                ),
                started_at=report.started_at, finished_at=now(),
            ))
        report.finished_at = now()
        return report

    # Live mode: wave-scheduled, isolated per device (fleet-convert law).
    abort = abort_event or AbortEvent()
    runner = device_runner or _run_one_device
    waves = plan_waves(targets, max_parallel)
    for wave in waves:
        if abort.is_set():
            report.aborted = True
            for target in wave:
                report.results.append(RollbackDeviceResult(
                    ip=target.ip, label=target.label,
                    verdict=VERDICT_ABORTED_NOT_STARTED, phase="plan",
                    detail="SIGINT: batch stopped before this device launched",
                    started_at=now(), finished_at=now(),
                ))
            continue
        with ThreadPoolExecutor(max_workers=len(wave)) as pool:
            futures = []
            for target in wave:
                futures.append(pool.submit(
                    runner, target, rollback_bin, ssh_user, identity,
                    timeout_s, kind_pin, now,
                ))
            # Fixed wave, collect in target order so reports are
            # deterministic regardless of finish order. A runner that
            # RAISES is one device's failure — synthesized as a
            # quarantined result, never an abort of the batch.
            for target, future in zip(wave, futures):
                try:
                    report.results.append(future.result())
                except Exception as exc:  # noqa: BLE001 — isolation law
                    report.results.append(RollbackDeviceResult(
                        ip=target.ip, label=target.label, phase="execute",
                        executed=True, verdict="executor_error",
                        detail=repr(exc), started_at=now(), finished_at=now(),
                    ))
    report.finished_at = now()
    return report
