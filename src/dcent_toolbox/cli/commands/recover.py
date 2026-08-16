# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent recover <ip> — non-interactive recovery umbrella.

A single CLI invocation that chains the
read-only/plan-only steps a recovery technician runs by hand before any
destructive write. Mirrors :class:`tui.widgets.recovery_wizard.RecoveryWizard`
without the prompts.

Chain (all steps are read-only / plan-only by contract):

  1. ``dcent doctor <ip>``         — 8-check diagnostic orchestrator
  2. ``dcent fingerprint <ip>``    — control-board ID + applicable exploits
  3. ``dcent unlock <ip> --plan``  — OPTIONAL (``--allow-unlock``); PLAN only,
                                     never executes; just surfaces the proof
                                     ladder + suggests the explicit unlock
  4. ``dcent backup nand <ip> --plan`` — partition map plan (no SSH)
  5. ``dcent install <ip> --plan`` — JSON install plan

Output envelope
---------------
Per-step rows with::

    step / status / proof_ladder_state / proof_scope / detail /
        suggested_next_command / elapsed_s

plus a top-level ``aggregate.proof_ladder_state`` derived from the
**worst rung observed** across every step. The umbrella NEVER reports
``rollback_committed`` or ``mining_proof_observed`` — those are post-
flash rungs and ``recover`` never flashes.

Hard guarantees (do not regress)
--------------------------------
* PLAN ONLY. No NAND write, no pool change, no fan/voltage write, no
  unlock execution. Every step that has side effects is invoked with
  its existing ``--plan`` / ``--dry-run`` contract.
* No ``--yes`` is plumbed through. If the operator wants to flash they
  must switch to the exact signed package and model runbook; ``recover``
  never suggests a generic commit command.
* No banners, FX, or color escapes in JSON/CSV/Markdown paths.
* No eager top-of-module load of ``tools/*.py`` (regression guard).
* Only canonical RALPH 9H proof-ladder vocabulary:
  ``local_artifact_only`` / ``dry_run_ready`` / ``confirmation_required``
  / ``upload_accepted`` / ``device_online_after_upload``
  / ``expected_version_observed`` / ``rollback_committed``
  / ``mining_proof_observed``.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from rich.console import Console
from rich.table import Table


# Canonical RALPH 9H proof-ladder vocabulary. Ordered weakest -> strongest;
# the umbrella derives the aggregate as the WEAKEST rung observed.
PROOF_LADDER_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
PROOF_LADDER_DRY_RUN_READY = "dry_run_ready"
PROOF_LADDER_CONFIRMATION_REQUIRED = "confirmation_required"
PROOF_LADDER_UPLOAD_ACCEPTED = "upload_accepted"
PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"
PROOF_LADDER_EXPECTED_VERSION_OBSERVED = "expected_version_observed"
PROOF_LADDER_ROLLBACK_COMMITTED = "rollback_committed"
PROOF_LADDER_MINING_PROOF_OBSERVED = "mining_proof_observed"

# Ordered weakest -> strongest for the aggregate roll-up.
_LADDER_ORDER: tuple[str, ...] = (
    PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
    PROOF_LADDER_DRY_RUN_READY,
    PROOF_LADDER_CONFIRMATION_REQUIRED,
    PROOF_LADDER_UPLOAD_ACCEPTED,
    PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD,
    PROOF_LADDER_EXPECTED_VERSION_OBSERVED,
    PROOF_LADDER_ROLLBACK_COMMITTED,
    PROOF_LADDER_MINING_PROOF_OBSERVED,
)


def _plan_only_suggestion(cmd: str | None) -> str:
    """Recover never emits a generic ``--yes`` / ``--confirm-bricked`` commit."""

    from dcent_toolbox.core.doctor import sanitize_next_command

    return sanitize_next_command(cmd)


# Per-step status. PASS / WARN / FAIL / SKIPPED / ERROR map the CHAINED
# step's outcome regardless of the underlying command's own vocabulary.
STATUS_PASS = "pass"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_SKIPPED = "skipped"
STATUS_ERROR = "error"


@dataclass
class RecoverStepResult:
    """One step's outcome in the recover chain."""

    step: str
    status: str = STATUS_PASS
    proof_ladder_state: str = PROOF_LADDER_LOCAL_ARTIFACT_ONLY
    proof_scope: str = "not_target_contacted"
    detail: str = ""
    suggested_next_command: Optional[str] = None
    elapsed_s: float = 0.0
    error: Optional[str] = None
    # Internal carry-forward — not emitted in to_dict() / JSON output.
    # Fingerprint step sets this so the orchestrator can pass board family
    # context to downstream steps (e.g. unlock method selection).
    _board_type: Optional[str] = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "status": self.status,
            "proof_ladder_state": self.proof_ladder_state,
            "proof_scope": self.proof_scope,
            "detail": self.detail,
            "suggested_next_command": self.suggested_next_command or "",
            "elapsed_s": round(self.elapsed_s, 3),
            "error": self.error or "",
        }


@dataclass
class RecoverReport:
    """Full recover-chain envelope, one per target."""

    target_ip: str
    steps: list[RecoverStepResult] = field(default_factory=list)
    aggregate_proof_ladder_state: str = PROOF_LADDER_LOCAL_ARTIFACT_ONLY
    suggested_next_commands: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_ip": self.target_ip,
            "aggregate": {
                "proof_ladder_state": self.aggregate_proof_ladder_state,
                "suggested_next_commands": list(self.suggested_next_commands),
            },
            "steps": [s.to_dict() for s in self.steps],
        }


# ----------------------------------------------------------------------
# argparse registration
# ----------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse hook — wired in from ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "recover",
        help="One-shot recovery chain (doctor + fingerprint + plan-only backup/install)",
        description=(
            "Non-interactive recovery umbrella. Chains the read-only and "
            "plan-only steps that every recovery technician runs by hand "
            "before any destructive write: doctor, fingerprint, optional "
            "unlock --plan, backup nand (partition map), install --plan. "
            "Emits a per-step table or JSON envelope with proof-ladder "
            "vocabulary and an aggregate rolled up to the WEAKEST rung "
            "observed. NEVER flashes, NEVER writes NAND, NEVER bypasses "
            "any downstream command's --yes."
        ),
    )
    p.add_argument(
        "target",
        help="Target IP address (single target; recover is per-host)",
    )
    p.add_argument(
        "--plan", "--dry-run",
        action="store_true",
        dest="plan",
        default=True,
        help=(
            "Plan-only mode (default and only mode). "
            "Recover never executes destructive steps; this flag exists "
            "to make the contract explicit in shell history."
        ),
    )
    p.add_argument(
        "--allow-unlock",
        action="store_true",
        help=(
            "Include `dcent unlock <ip> --plan` in the chain when SSH is "
            "unavailable. Plan-only even when set; recover will never "
            "execute an unlock."
        ),
    )
    p.add_argument(
        "--no-backup-plan",
        action="store_true",
        help="Skip step 4 (backup nand partition map).",
    )
    p.add_argument(
        "--no-install-plan",
        action="store_true",
        help="Skip step 5 (install --plan --json).",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-step timeout in seconds (default 30).",
    )
    # Output format — local flags so `dcent recover <ip> --json` works
    # (flag after the subcommand), mirroring `dcent doctor`. The global
    # --json/--csv still work too via _infer_format's output_format fallback.
    fmt_group = p.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        dest="recover_format",
        action="store_const",
        const="json",
        help="Emit JSON envelope.",
    )
    fmt_group.add_argument(
        "--csv",
        dest="recover_format",
        action="store_const",
        const="csv",
        help="Emit CSV rows.",
    )
    fmt_group.add_argument(
        "--markdown",
        dest="recover_format",
        action="store_const",
        const="markdown",
        help="Emit Markdown report (overrides --json/--csv).",
    )
    p.set_defaults(func=run, recover_format=None)


# ----------------------------------------------------------------------
# Step runners — every one returns a RecoverStepResult, never raises
# ----------------------------------------------------------------------


def _worst_ladder(seen: list[str]) -> str:
    """Return the weakest (left-most in _LADDER_ORDER) rung in ``seen``."""
    if not seen:
        return PROOF_LADDER_LOCAL_ARTIFACT_ONLY
    indices = []
    for r in seen:
        if r in _LADDER_ORDER:
            indices.append(_LADDER_ORDER.index(r))
    if not indices:
        return PROOF_LADDER_LOCAL_ARTIFACT_ONLY
    return _LADDER_ORDER[min(indices)]


async def _safe_step(
    name: str,
    coro_factory,
    timeout: float,
) -> RecoverStepResult:
    """Run ``coro_factory()`` with a wall-clock budget; never raises."""
    start = time.monotonic()
    try:
        result: RecoverStepResult = await asyncio.wait_for(
            coro_factory(), timeout=timeout
        )
        # Defensive: caller is supposed to return a RecoverStepResult.
        if not isinstance(result, RecoverStepResult):
            result = RecoverStepResult(
                step=name,
                status=STATUS_ERROR,
                detail=f"step returned {type(result).__name__}, not RecoverStepResult",
                error="bad_return",
            )
        result.elapsed_s = time.monotonic() - start
        return result
    except asyncio.TimeoutError:
        return RecoverStepResult(
            step=name,
            status=STATUS_ERROR,
            proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            proof_scope="not_target_contacted",
            detail=f"step timed out after {timeout:.0f}s",
            error="timeout",
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return RecoverStepResult(
            step=name,
            status=STATUS_ERROR,
            proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            proof_scope="not_target_contacted",
            detail=f"{type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _step_doctor(
    target: str, password: Optional[str], timeout: float
) -> RecoverStepResult:
    """Step 1 — run the doctor orchestrator."""
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        doctor_exit_code,
        doctor_refuses_writes,
        run_doctor,
    )

    report = await run_doctor(
        target, mode="quick", password=password, timeout=timeout
    )
    # Consume the same fail-closed doctor_exit_code the CLI uses.
    # Write admission is stricter than process exit: ERROR on
    # preflight/fingerprint/credentials/verify_mining, unidentified
    # fingerprint WARNING, or fingerprint SKIPPED, refuses install
    # even when exit is 0.
    counts = report.severity_counts
    code = doctor_exit_code([report])
    if doctor_refuses_writes(report) or code == 2:
        status = STATUS_FAIL
    elif code == 1:
        status = STATUS_WARN
    elif counts.error > 0 and counts.pass_ == 0:
        status = STATUS_ERROR
    elif counts.warning > 0 or counts.fail > 0:
        status = STATUS_WARN
    else:
        status = STATUS_PASS

    # Doctor is read-only by design — there is no proof of any write,
    # so the strongest rung it can ever surface is dry_run_ready when
    # SSH is reachable, otherwise local_artifact_only.
    has_ssh = any(
        c.name == "preflight" and c.status not in (CheckStatus.ERROR,)
        for c in report.checks
    )
    proof_scope = (
        "management_reachable_only" if has_ssh else "not_target_contacted"
    )
    proof_state = (
        PROOF_LADDER_DRY_RUN_READY
        if has_ssh
        else PROOF_LADDER_LOCAL_ARTIFACT_ONLY
    )
    suggested = report.suggested_next_commands[0] if report.suggested_next_commands else None
    return RecoverStepResult(
        step="doctor",
        status=status,
        proof_ladder_state=proof_state,
        proof_scope=proof_scope,
        detail=(
            f"{report.board_family or 'unknown'} / "
            f"{report.firmware or 'unknown'} — "
            f"doctor_exit={code} · "
            f"{counts.blocker} blocker · "
            f"{counts.warning} warning · "
            f"{counts.error} error · "
            f"{counts.pass_} pass"
        ),
        suggested_next_command=suggested,
    )


async def _step_fingerprint(
    target: str, password: Optional[str]
) -> RecoverStepResult:
    """Step 2 — run the board fingerprint."""
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.exploits.board_fingerprint import (
        BoardType,
        fingerprint_board,
    )

    miner = Miner(ip=target)
    fp = await fingerprint_board(miner, password=password)
    if fp is None or fp.board_type == BoardType.UNKNOWN:
        status = STATUS_WARN
        detail = "board type unidentified"
        suggested = f"dcent fingerprint {target}"
        proof_scope = "target_observed_unidentified"
        proof_state = PROOF_LADDER_LOCAL_ARTIFACT_ONLY
        board_type_str: Optional[str] = None
    else:
        status = STATUS_PASS
        detail = (
            f"{fp.board_variant or fp.board_type.value} "
            f"({fp.soc or '?'}, {len(fp.exploits)} reference exploit(s))"
        )
        suggested = None
        proof_scope = "target_observed_identified"
        proof_state = PROOF_LADDER_DRY_RUN_READY
        board_type_str = fp.board_type.value
    return RecoverStepResult(
        step="fingerprint",
        status=status,
        proof_ladder_state=proof_state,
        proof_scope=proof_scope,
        detail=detail,
        suggested_next_command=suggested,
        _board_type=board_type_str,
    )


async def _step_unlock_plan(target: str) -> RecoverStepResult:
    """Step 3 — surface the unlock plan only. Never executes anything.

    We do NOT call the real ``unlock`` command here because the unlock module
    has its own side-effecting credential cycling. The umbrella stays
    plan-only by emitting the canonical "dry_run_ready" envelope with a
    copy-paste next step, in line with the locked constraint.

    The default suggested command omits ``--method`` so the unlock CLI
    applies its own auto-detection. ``run_recover`` patches the returned
    ``suggested_next_command`` with a board-appropriate method flag when
    the step-2 fingerprint produced a confident board identification.
    """
    return RecoverStepResult(
        step="unlock_plan",
        status=STATUS_PASS,
        proof_ladder_state=PROOF_LADDER_DRY_RUN_READY,
        proof_scope="not_target_contacted",
        detail=(
            "unlock plan only — no payload uploaded, no SSH state changed. "
            "Run the explicit command below to execute."
        ),
        # No --method: unlock CLI auto-detects from the target board.
        # run_recover inserts a board-specific method flag when fingerprint
        # returned a confident board type.
        suggested_next_command=f"dcent unlock {target} --plan",
    )


async def _step_backup_nand_plan(target: str) -> RecoverStepResult:
    """Step 4 — surface the partition-map / NAND backup plan only.

    The real ``backup nand`` is a read-only MTD-listing call and is
    safe; but to keep recover strictly plan-only-by-contract we surface
    the suggested invocation without contacting the target. The TUI
    Ctrl+N NAND backup wizard is the recovery-grade path.
    """
    return RecoverStepResult(
        step="backup_nand_plan",
        status=STATUS_PASS,
        proof_ladder_state=PROOF_LADDER_DRY_RUN_READY,
        proof_scope="not_target_contacted",
        detail=(
            "backup nand plan only — partition map / NAND backup is a "
            "separate explicit step. The TUI Ctrl+N wizard is the "
            "recovery-grade flow."
        ),
        suggested_next_command=f"dcent backup nand {target} --plan",
    )


async def _step_install_plan(
    target: str, password: Optional[str], timeout: float
) -> RecoverStepResult:
    """Step 5 — run ``dcent install <ip> --plan --json`` via the
    in-package planner. We do NOT shell out; we call
    :func:`create_install_plan` directly so the umbrella inherits the
    same preflight + route-registry gates."""
    from dcent_toolbox.core.installer import create_install_plan
    from dcent_toolbox.core.miner import Miner

    miner = Miner(ip=target)
    try:
        # create_install_plan takes positional (miner, package);
        # package=None is the "no artifact yet — just plan" path we
        # want for the recover umbrella. ``timeout`` is not part of
        # the planner's signature; the underlying SSH paths have their
        # own timeouts. We still wrap the call in _safe_step's outer
        # asyncio.wait_for budget so a hung planner can't stall recover.
        plan = await create_install_plan(
            miner,
            None,
            password=password or "",
        )
    except Exception as exc:  # noqa: BLE001
        return RecoverStepResult(
            step="install_plan",
            status=STATUS_ERROR,
            proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            proof_scope="not_target_contacted",
            detail=f"install planner raised {type(exc).__name__}: {exc}",
            suggested_next_command=f"dcent install {target} --plan --json",
            error=f"{type(exc).__name__}: {exc}",
        )

    outcome = getattr(plan, "planner_outcome", "unknown")
    is_blocked = getattr(plan, "is_blocked", False)
    if is_blocked or outcome == "evidence-gap":
        status = STATUS_WARN
        proof_state = PROOF_LADDER_LOCAL_ARTIFACT_ONLY
        proof_scope = "not_target_contacted"
        detail = f"install plan: {outcome} (blocked={is_blocked})"
        suggested = f"dcent install {target} --plan --json"
    elif outcome in ("supported", "runtime-only"):
        status = STATUS_PASS
        proof_state = PROOF_LADDER_DRY_RUN_READY
        proof_scope = "management_reachable_only"
        method = getattr(plan, "method", None)
        method_label = (
            method.value if hasattr(method, "value") else (str(method) if method else "?")
        )
        detail = f"install plan: {outcome} (method={method_label})"
        suggested = f"dcent install {target} --plan --json"
    else:
        status = STATUS_WARN
        proof_state = PROOF_LADDER_LOCAL_ARTIFACT_ONLY
        proof_scope = "not_target_contacted"
        detail = f"install plan: {outcome}"
        suggested = f"dcent install {target} --plan --json"

    return RecoverStepResult(
        step="install_plan",
        status=status,
        proof_ladder_state=proof_state,
        proof_scope=proof_scope,
        detail=detail,
        suggested_next_command=suggested,
    )


# ----------------------------------------------------------------------
# Orchestrator
# ----------------------------------------------------------------------


async def run_recover(
    target: str,
    *,
    allow_unlock: bool,
    no_backup_plan: bool,
    no_install_plan: bool,
    password: Optional[str],
    timeout: float,
) -> RecoverReport:
    """Run the recover chain against one target. Never raises."""
    steps: list[RecoverStepResult] = []

    # Step 1 — doctor (always).
    doctor_step = await _safe_step(
        "doctor",
        lambda: _step_doctor(target, password, timeout),
        timeout=timeout * 2,  # doctor itself runs ~6 sub-checks
    )
    steps.append(doctor_step)

    # Step 2 — fingerprint (always).
    fp_step = await _safe_step(
        "fingerprint",
        lambda: _step_fingerprint(target, password),
        timeout=timeout,
    )
    steps.append(fp_step)

    doctor_refuses_writes = doctor_step.status in (STATUS_FAIL, STATUS_ERROR)

    # Decide whether step 3 (unlock plan) is warranted: only when the
    # caller passed --allow-unlock AND doctor surfaced SSH as
    # unavailable (proof_scope == not_target_contacted on the doctor row).
    ssh_unavailable = doctor_step.proof_scope == "not_target_contacted"
    if allow_unlock and doctor_refuses_writes:
        steps.append(
            RecoverStepResult(
                step="unlock_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope="not_target_contacted",
                detail=(
                    f"doctor status={doctor_step.status} — "
                    "unlock plan refused."
                ),
            )
        )
    elif allow_unlock and ssh_unavailable:
        unlock_step = await _safe_step(
            "unlock_plan",
            lambda: _step_unlock_plan(target),
            timeout=timeout,
        )
        # Post-process: patch the suggested command with a board-appropriate
        # --method flag when fingerprint returned a confident board type,
        # so the operator isn't sent to a method that won't work on their board.
        # No patch for "zynq": pre-Jul-2019 needs "ping" but Jul-2019+ needs
        # "july2019" (Unlocker2); we can't distinguish without firmware date,
        # so leave auto-detection to the unlock CLI.
        _FP_METHOD_HINT: dict[str, str] = {
            "bbb": "--method config-restore",
            "amlogic": "--method auto",
        }
        _fp_board = fp_step._board_type  # None if fingerprint failed/unknown
        if (
            _fp_board
            and _fp_board.lower() in _FP_METHOD_HINT
            and unlock_step.suggested_next_command
        ):
            method_flag = _FP_METHOD_HINT[_fp_board.lower()]
            unlock_step.suggested_next_command = (
                f"dcent unlock {target} {method_flag} --plan"
            )
        steps.append(unlock_step)
    elif allow_unlock and not ssh_unavailable:
        steps.append(
            RecoverStepResult(
                step="unlock_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_DRY_RUN_READY,
                proof_scope="management_reachable_only",
                detail=(
                    "--allow-unlock requested but SSH appears reachable; "
                    "no unlock plan needed."
                ),
            )
        )

    # Step 4 — backup nand plan (default on; --no-backup-plan to skip).
    # Doctor FAIL/ERROR is a write refuse: do not plan NAND backup.
    if no_backup_plan:
        steps.append(
            RecoverStepResult(
                step="backup_nand_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope="not_target_contacted",
                detail="--no-backup-plan was set.",
            )
        )
    elif doctor_refuses_writes:
        steps.append(
            RecoverStepResult(
                step="backup_nand_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope="not_target_contacted",
                detail=(
                    f"doctor status={doctor_step.status} — "
                    "backup nand plan refused (same gate as Recovery TUI)."
                ),
            )
        )
    else:
        steps.append(
            await _safe_step(
                "backup_nand_plan",
                lambda: _step_backup_nand_plan(target),
                timeout=timeout,
            )
        )

    # Step 5 — install plan (default on; --no-install-plan to skip).
    # Doctor FAIL/ERROR is a write refuse: do not plan install.
    if no_install_plan:
        steps.append(
            RecoverStepResult(
                step="install_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope="not_target_contacted",
                detail="--no-install-plan was set.",
            )
        )
    elif doctor_refuses_writes:
        steps.append(
            RecoverStepResult(
                step="install_plan",
                status=STATUS_SKIPPED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope="not_target_contacted",
                detail=(
                    f"doctor status={doctor_step.status} — "
                    "install plan refused (same gate as Recovery TUI)."
                ),
                suggested_next_command="dcent doctor {0} --json".format(target),
            )
        )
    else:
        steps.append(
            await _safe_step(
                "install_plan",
                lambda: _step_install_plan(target, password, timeout),
                timeout=timeout * 2,
            )
        )

    # Aggregate — worst (left-most) rung across all NON-skipped steps.
    observed_rungs = [
        s.proof_ladder_state for s in steps if s.status != STATUS_SKIPPED
    ]
    aggregate = _worst_ladder(observed_rungs)

    # Collect suggested next commands, deduplicated, preserving order.
    seen: set[str] = set()
    suggested: list[str] = []
    for s in steps:
        if s.suggested_next_command:
            s.suggested_next_command = _plan_only_suggestion(
                s.suggested_next_command
            )
        cmd = s.suggested_next_command
        if cmd and cmd not in seen:
            seen.add(cmd)
            suggested.append(cmd)

    return RecoverReport(
        target_ip=target,
        steps=steps,
        aggregate_proof_ladder_state=aggregate,
        suggested_next_commands=suggested,
    )


# ----------------------------------------------------------------------
# Renderers
# ----------------------------------------------------------------------


_FIELDNAMES = (
    "step",
    "status",
    "proof_ladder_state",
    "proof_scope",
    "detail",
    "suggested_next_command",
    "elapsed_s",
    "error",
)


def _render_table(report: RecoverReport, console: Console) -> None:
    table = Table(
        title=f"recover — {report.target_ip}",
        show_lines=False,
        header_style="bold cyan",
    )
    table.add_column("Step", style="cyan")
    table.add_column("Status")
    table.add_column("Proof ladder")
    table.add_column("Detail", overflow="fold")
    table.add_column("Elapsed", justify="right")

    status_color = {
        STATUS_PASS: "green",
        STATUS_WARN: "yellow",
        STATUS_FAIL: "red",
        STATUS_ERROR: "red",
        STATUS_SKIPPED: "dim",
    }
    for s in report.steps:
        col = status_color.get(s.status, "white")
        table.add_row(
            s.step,
            f"[{col}]{s.status}[/{col}]",
            s.proof_ladder_state,
            s.detail or "",
            f"{s.elapsed_s:.2f}s",
        )
    console.print(table)

    console.print(
        f"\n[bold]aggregate proof_ladder_state:[/bold] "
        f"{report.aggregate_proof_ladder_state}"
    )
    if report.suggested_next_commands:
        console.print("\n[bold]Suggested next commands:[/bold]")
        for cmd in report.suggested_next_commands:
            console.print(f"  • {cmd}")


def _render_json(report: RecoverReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def _render_csv(report: RecoverReport) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
    writer.writeheader()
    for s in report.steps:
        writer.writerow({k: s.to_dict().get(k, "") for k in _FIELDNAMES})
    return out.getvalue().rstrip()


def _render_markdown(report: RecoverReport) -> str:
    lines: list[str] = []
    lines.append(f"# dcent recover — {report.target_ip}")
    lines.append("")
    lines.append(
        f"**aggregate proof_ladder_state:** "
        f"`{report.aggregate_proof_ladder_state}`"
    )
    lines.append("")
    lines.append("| Step | Status | Proof ladder | Detail |")
    lines.append("|------|--------|--------------|--------|")
    for s in report.steps:
        detail = (s.detail or "").replace("|", "\\|")
        lines.append(
            f"| {s.step} | {s.status} | {s.proof_ladder_state} | {detail} |"
        )
    if report.suggested_next_commands:
        lines.append("")
        lines.append("## Suggested next commands")
        lines.append("")
        for cmd in report.suggested_next_commands:
            lines.append(f"- `{cmd}`")
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------
# CLI entry
# ----------------------------------------------------------------------


def _infer_format(args: argparse.Namespace) -> str:
    """Mirror doctor's format inference. Explicit > global > rich default."""
    explicit = getattr(args, "recover_format", None)
    if explicit:
        return explicit
    global_fmt = getattr(args, "output_format", "table")
    if global_fmt in ("json", "csv"):
        return global_fmt
    return "table"


def run(args: argparse.Namespace) -> None:
    """argparse dispatch — invoked by ``cli/commands/__init__.py``."""
    console = Console()
    target = (args.target or "").strip()
    if not target:
        # Stay parseable for machine-readable callers.
        fmt = _infer_format(args)
        if fmt == "json":
            print(json.dumps({"error": "no target specified", "results": []}))
        else:
            console.print("[red]No target specified[/red]")
        sys.exit(2)

    password = getattr(args, "password", None)
    timeout = float(getattr(args, "timeout", 30.0) or 30.0)
    allow_unlock = bool(getattr(args, "allow_unlock", False))
    no_backup_plan = bool(getattr(args, "no_backup_plan", False))
    no_install_plan = bool(getattr(args, "no_install_plan", False))

    try:
        report = asyncio.run(
            run_recover(
                target,
                allow_unlock=allow_unlock,
                no_backup_plan=no_backup_plan,
                no_install_plan=no_install_plan,
                password=password,
                timeout=timeout,
            )
        )
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted[/yellow]")
        sys.exit(130)

    fmt = _infer_format(args)
    if fmt == "json":
        print(_render_json(report))
    elif fmt == "csv":
        print(_render_csv(report))
    elif fmt == "markdown":
        print(_render_markdown(report))
    else:
        _render_table(report, console)

    # Exit code: 0 by default; 1 if any non-skipped step ERROR'd or
    # FAIL'd, so automation can branch on it. Recover never returns 2
    # — that's reserved for argparse-style usage errors.
    if any(
        s.status in (STATUS_ERROR, STATUS_FAIL)
        for s in report.steps
        if s.status != STATUS_SKIPPED
    ):
        sys.exit(1)
    sys.exit(0)


__all__ = [
    "register",
    "run",
    "run_recover",
    "RecoverReport",
    "RecoverStepResult",
    "PROOF_LADDER_LOCAL_ARTIFACT_ONLY",
    "PROOF_LADDER_DRY_RUN_READY",
    "PROOF_LADDER_CONFIRMATION_REQUIRED",
    "PROOF_LADDER_UPLOAD_ACCEPTED",
    "PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD",
    "PROOF_LADDER_EXPECTED_VERSION_OBSERVED",
    "PROOF_LADDER_ROLLBACK_COMMITTED",
    "PROOF_LADDER_MINING_PROOF_OBSERVED",
]
