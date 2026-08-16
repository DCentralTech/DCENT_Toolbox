# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Diagnostic wrappers: diagnose, backup-save, backup-restore, backup-nand,
s99verify-fetch, verify_mining_proof.

Firmware-filter rationale (wave 5b):
- ``diagnose`` runs SSH-based hardware probes (kernel version, MTD,
  I²C buses, dmesg, etc.) — all Bitmain Antminer surfaces.
- ``backup-save`` / ``backup-restore`` work against the miner config
  surface (cgminer.conf, bos.cfg, dcentos.json) — Bitmain family.
- ``backup-nand`` lists /proc/mtd partitions — Bitmain Zynq/Amlogic/BB
  family only.
- ``s99verify-fetch`` is a one-shot read of ``/tmp/s99verify.json``.
  Plan mode does not SSH. It is not the 180s ``verify_mining_proof``
  wait loop.
- ``verify_mining_proof`` (S2.7) reads /tmp/s99verify.json +
  /var/lib/dcentrald/state.json from a DCENT_OS target and applies the
  Phase 4H time-budget checks (chain enum ≤60s, first nonce ≤120s,
  first share ≤180s). DCENT_OS-only — other firmwares don't ship
  S99verify.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    backup as cli_backup,
    diagnose as cli_diagnose,
    verify_mining as cli_verify_mining,
)
from dcent_toolbox.core.verifier import (
    MiningProofStatus,
    next_action,
    status_explanation,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# diagnose
# ---------------------------------------------------------------------------


_DIAGNOSE_SPEC = ToolSpec(
    name="diagnose",
    title="Run hardware diagnostics via SSH",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("report", "path", description="Save report to JSON file"),
    ),
    description="Read-only hardware diagnostics over SSH.",
    category="diagnostics",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_diagnose(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        report=args.get("report"),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_diagnose.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_all_passed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would run diagnostics" if plan_only
            else f"Diagnostics ran across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# backup-save
# ---------------------------------------------------------------------------


_BACKUP_SAVE_SPEC = ToolSpec(
    name="backup-save",
    title="Save miner config to file",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("output_dir", "path", default="backups", description="Output directory"),
        ArgSpec("output_file", "path", description="Single-target output file"),
    ),
    description="Save miner config snapshot to local disk. Plan mode does not SSH.",
    category="diagnostics",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_backup_save(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        backup_action="save",
        output_dir=args.get("output_dir", "backups"),
        output_file=args.get("output_file"),
        dry_run=bool(plan_only),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_backup.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope=(
            "not_target_contacted" if plan_only else "target_observed"
        ),
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would save miner config (no SSH)"
            if plan_only
            else f"Backup saved for {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# backup-restore
# ---------------------------------------------------------------------------


_BACKUP_RESTORE_SPEC = ToolSpec(
    name="backup-restore",
    title="Restore miner config from file",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("file", "path", required=True, description="Backup JSON file"),
    ),
    description="Push a previously saved config back onto the miner.",
    category="diagnostics",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_backup_restore(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        backup_action="restore",
        file=args.get("file"),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_backup.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "config_write_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would restore backup" if plan_only
            else f"Backup restored across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# backup-nand
# ---------------------------------------------------------------------------


_BACKUP_NAND_SPEC = ToolSpec(
    name="backup-nand",
    title="List NAND partitions (read-only inventory)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description=(
        "Read-only /proc/mtd partition inventory. Plan mode does not "
        "SSH. For recovery-grade per-partition dumps, use the NAND "
        "Backup Wizard so fingerprint, disk-space, manifest, and "
        "ProofLadderConfirm gates run first."
    ),
    category="diagnostics",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_backup_nand(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        backup_action="nand",
        dry_run=bool(plan_only),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_backup.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope=(
            "not_target_contacted" if plan_only else "target_observed"
        ),
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would list NAND partitions (no SSH)"
            if plan_only
            else f"NAND listing read across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# s99verify-fetch (one-shot /tmp/s99verify.json; not the 180s wait)
# ---------------------------------------------------------------------------


_S99VERIFY_FETCH_SPEC = ToolSpec(
    name="s99verify-fetch",
    title="Fetch /tmp/s99verify.json (read-only)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description=(
        "One-shot read of /tmp/s99verify.json. Plan mode does not SSH. "
        "Not the 180s verify-mining wait loop."
    ),
    category="diagnostics",
    applies_to_firmware=("dcentos", "stock", "braiinsos", "vnish", "luxos"),
)


async def _run_s99verify_fetch(*, targets, args, plan_only, on_log):
    targets_list = list(targets or [])
    if not targets_list:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="s99verify-fetch requires at least one target",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets supplied",
        )
    if plan_only:
        if on_log:
            on_log(
                f"Plan: would cat /tmp/s99verify.json on "
                f"{len(targets_list)} target(s)"
            )
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=(
                f"Plan: would fetch /tmp/s99verify.json on "
                f"{len(targets_list)} target(s)"
            ),
            rows=[
                {
                    "ip": ip,
                    "target": ip,
                    "detail": "would cat /tmp/s99verify.json",
                    "success": True,
                }
                for ip in targets_list
            ],
            raw_output="",
            device_contact="none",
            targets=targets_list,
        )

    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import (
        S99VERIFY_JSON_REMOTE_PATH,
        fetch_s99verify_text,
    )

    timeout_s = float(args.get("timeout_s") or 2.0)
    retries = int(args.get("retries") or 2)
    password = args.get("password")
    rows: list[dict] = []
    any_text = False
    for ip in targets_list:
        text, attempts, err = await fetch_s99verify_text(
            ip,
            path=S99VERIFY_JSON_REMOTE_PATH,
            password=password,
            timeout_s=timeout_s,
            retries=retries,
        )
        if text:
            any_text = True
        rows.append(
            {
                "ip": ip,
                "target": ip,
                "success": bool(text),
                "s99verify_json": text or "",
                "attempts": attempts,
                "error": err or "",
            }
        )
        if on_log:
            on_log(
                f"[{ip}] s99verify-fetch "
                f"{'ok' if text else 'empty'} attempts={attempts}"
            )
    return make_result(
        ok=any_text,
        proof_ladder_state=(
            "completed" if any_text else "failures_present"
        ),
        proof_scope=(
            "target_observed" if any_text else "target_observed_diagnostics_with_failures"
        ),
        summary=(
            f"s99verify-fetch read {len(targets_list)} target(s)"
        ),
        rows=rows,
        raw_output="",
        device_contact="read",
        targets=targets_list,
    )


# ---------------------------------------------------------------------------
# verify_mining_proof (S2.7)
# ---------------------------------------------------------------------------


_VERIFY_MINING_SPEC = ToolSpec(
    name="verify_mining_proof",
    title="Verify post-install mining proof (Phase 4H)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "wait_seconds",
            "int",
            default=180,
            description=(
                "Poll s99verify.json + state.json for up to N seconds before "
                "classifying. Defaults to 180s (the first-share budget)."
            ),
        ),
        ArgSpec(
            "output_format",
            "choice",
            default="json",
            choices=("json", "table", "rich"),
            description="Result envelope format (json/table/rich).",
        ),
    ),
    description=(
        "Read-only post-install mining-proof verifier. Reads "
        "/tmp/s99verify.json + /var/lib/dcentrald/state.json from the "
        "target miner and applies Phase 4H time budgets: chain enum "
        "≤60s, first nonce ≤120s, first accepted share ≤180s. Emits "
        "PROVEN / PARTIAL / FAILED / UNVERIFIABLE."
    ),
    category="diagnostics",
    applies_to_firmware=("dcentos",),
)


def _proof_status_to_states(
    status: MiningProofStatus, *, fetch_failed: bool
) -> tuple[bool, str, str]:
    """Map a MiningProofStatus to (ok, proof_ladder_state, proof_scope).

    Status mapping is the load-bearing contract:
    - PROVEN       → ok=True,  mining_proof_observed / target_observed_all_passed
    - PARTIAL      → ok=True,  expected_version_observed / target_observed_partial
    - FAILED       → ok=False, failed / mining_proof_failed
    - UNVERIFIABLE → ok=False, unknown_after_upload /
                                 not_target_contacted (if SSH failed)
                              OR mining_proof_unverifiable (artifact missing/malformed)
    """
    if status == MiningProofStatus.PROVEN:
        return True, "mining_proof_observed", "target_observed_all_passed"
    if status == MiningProofStatus.PARTIAL:
        return True, "expected_version_observed", "target_observed_partial"
    if status == MiningProofStatus.FAILED:
        return False, "failed", "mining_proof_failed"
    # UNVERIFIABLE
    if fetch_failed:
        return False, "unknown_after_upload", "not_target_contacted"
    return False, "unknown_after_upload", "mining_proof_unverifiable"


async def _verify_one_target(
    ip: str,
    *,
    wait_seconds: int,
    password: Optional[str],
    on_log: Optional[Callable[[str], None]],
) -> dict:
    """Run the Phase 4H verifier against a single target.

    Returns a dict suitable for ToolResult.rows. Each row carries:
    - ip
    - status (proven|partial|failed|unverifiable)
    - proof_ladder_state, proof_scope, success
    - checks (list of per-check outcome dicts)
    - v14_failures, parse_errors, board_family, platform
    """
    # Build a CLI-equivalent argparse.Namespace and invoke the underlying
    # async _verify_with_wait helper directly (re-using the established
    # SSH fetch + budget logic, no duplication).
    import argparse

    ns = argparse.Namespace(
        target=ip,
        wait=int(wait_seconds or 0),
        password=password,
        timeout=15.0,
        state_json=None,
        s99verify_json=None,
        chain_enum_budget_s=60,
        first_nonce_budget_s=120,
        first_share_budget_s=180,
        partial_yield_floor=None,
    )

    if on_log:
        if wait_seconds and wait_seconds >= 60:
            on_log(
                f"[{ip}] Waiting for chain enum (target ≤60s)..."
            )

    try:
        verification = await cli_verify_mining._verify_with_wait(ns)
    except Exception as exc:  # noqa: BLE001
        if on_log:
            on_log(f"[{ip}] verify failed: {exc}")
        return {
            "ip": ip,
            "target": ip,
            "status": MiningProofStatus.UNVERIFIABLE.value,
            "proof_ladder_state": "unknown_after_upload",
            "proof_scope": "not_target_contacted",
            "success": False,
            "summary": f"verify crashed: {exc}",
            "checks": [],
            "v14_failures": [],
            "parse_errors": [str(exc)],
            "board_family": "",
            "platform": "",
            "error": str(exc),
        }

    # Surface progress lines for the operator.
    if on_log:
        # Each check name maps to the human progress description.
        check_progress = {
            "chain_enum": "Waiting for chain enum (target ≤60s)...",
            "first_nonce": "Waiting for first nonce (≤120s)...",
            "first_share": "Waiting for first share (≤180s)...",
        }
        for check in verification.checks:
            desc = check_progress.get(check.name, check.name)
            on_log(
                f"[{ip}] {desc} → {check.outcome.value} ({check.detail})"
            )
        on_log(
            f"[{ip}] verdict: {verification.status.value.upper()}"
        )

    # An UNVERIFIABLE verdict with a parse_errors hint of "could not fetch"
    # (SSH issue) is distinct from an artifact-missing UNVERIFIABLE.
    fetch_failed = any(
        "could not fetch" in (msg or "").lower()
        for msg in verification.parse_errors
    )
    ok, ladder_state, scope = _proof_status_to_states(
        verification.status, fetch_failed=fetch_failed
    )

    row: dict = {
        "ip": ip,
        "target": ip,
        "status": verification.status.value,
        "proof_ladder_state": ladder_state,
        "proof_scope": scope,
        "success": ok,
        "board_family": verification.board_family,
        "board_target": verification.board_target,
        "platform": verification.platform,
        "all_v14_passed": verification.all_v14_passed,
        "v14_failures": list(verification.v14_failures),
        "parse_errors": list(verification.parse_errors),
        "status_explanation": status_explanation(verification),
        "next_action": next_action(verification),
        "checks": [
            {
                "name": c.name,
                "outcome": c.outcome.value,
                "detail": c.detail,
                "budget_seconds": c.budget_seconds,
                "observed_seconds": c.observed_seconds,
            }
            for c in verification.checks
        ],
    }
    return row


async def _run_verify_mining_proof(*, targets, args, plan_only, on_log):
    """Wrapper handler — fans out to one verify-mining call per target."""
    wait_seconds = int(args.get("wait_seconds") or 180)
    password = args.get("password")
    output_format = args.get("output_format", "json")

    targets_list = list(targets or [])
    if not targets_list:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="verify_mining_proof requires at least one target",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets supplied",
        )

    if plan_only:
        # Plan mode: describe what we'd do, do not SSH.
        if on_log:
            on_log(
                f"Plan: would verify mining proof on "
                f"{len(targets_list)} target(s) (wait={wait_seconds}s)"
            )
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=(
                f"Plan: would verify {len(targets_list)} target(s) "
                f"(wait={wait_seconds}s)"
            ),
            rows=[
                {
                    "ip": ip,
                    "target": ip,
                    "status": "planned",
                    "proof_ladder_state": "dry_run_ready",
                    "proof_scope": "not_target_contacted",
                    "success": True,
                }
                for ip in targets_list
            ],
            raw_output="",
            device_contact="none",
            targets=targets_list,
        )

    # Bulk mode: run sequentially per-target. Each verify-mining call is
    # itself synchronous from the operator's perspective (it can sleep
    # for `wait_seconds`); running them sequentially keeps the
    # progress-line output legible.
    rows: list[dict] = []
    for ip in targets_list:
        row = await _verify_one_target(
            ip,
            wait_seconds=wait_seconds,
            password=password,
            on_log=on_log,
        )
        rows.append(row)

    # Aggregate verdict — worst-case across all targets.
    overall_status = MiningProofStatus.PROVEN
    for row in rows:
        s = row.get("status", "unverifiable")
        if s == MiningProofStatus.FAILED.value:
            overall_status = MiningProofStatus.FAILED
            break
        if s == MiningProofStatus.UNVERIFIABLE.value and overall_status not in (
            MiningProofStatus.FAILED,
        ):
            overall_status = MiningProofStatus.UNVERIFIABLE
        elif s == MiningProofStatus.PARTIAL.value and overall_status in (
            MiningProofStatus.PROVEN,
        ):
            overall_status = MiningProofStatus.PARTIAL

    # Map aggregate to top-level result.
    aggregate_fetch_failed = all(
        "not_target_contacted" == r.get("proof_scope") for r in rows
    )
    ok_agg, ladder_agg, scope_agg = _proof_status_to_states(
        overall_status, fetch_failed=aggregate_fetch_failed
    )

    if output_format in ("rich", "table"):
        # Build a human-readable summary for the raw_output field.
        lines = [f"verify_mining_proof — {len(rows)} target(s)"]
        for r in rows:
            lines.append(
                f"  {r['ip']}: {r['status']} "
                f"(ladder={r['proof_ladder_state']})"
            )
            for c in r.get("checks", []):
                lines.append(
                    f"    - {c['name']}: {c['outcome']} ({c.get('detail', '')})"
                )
        raw_output = "\n".join(lines)
    else:
        # JSON (default) — small envelope echoed into raw_output.
        import json as _json
        raw_output = _json.dumps(
            {"results": rows, "aggregate_status": overall_status.value},
            default=str,
        )

    _AGGREGATE_EXPLANATION: dict[MiningProofStatus, str] = {
        MiningProofStatus.PROVEN: (
            "PROVEN: all targets met chain-enum, first-nonce, and first-share "
            "budgets with S99verify all_passed=true."
        ),
        MiningProofStatus.PARTIAL: (
            "PARTIAL: Phase 4H checks passed on at least one target, but "
            "S99verify V1..V14 was absent, missing required stages, or not fully green; "
            "this is not PROVEN."
        ),
        MiningProofStatus.FAILED: (
            "FAILED: at least one target failed or timed out on a Phase 4H "
            "mining check; inspect per-target rows for details."
        ),
        MiningProofStatus.UNVERIFIABLE: (
            "UNVERIFIABLE: required proof artifacts or timestamps could not be "
            "fetched or trusted on at least one target; no hardware verdict was "
            "rendered for those targets."
        ),
    }
    agg_explanation = _AGGREGATE_EXPLANATION.get(
        overall_status,
        f"UNVERIFIABLE: aggregate status={overall_status.value}",
    )
    return make_result(
        ok=ok_agg,
        proof_ladder_state=ladder_agg,
        proof_scope=scope_agg,
        summary=(
            f"verify_mining_proof: aggregate={overall_status.value} "
            f"across {len(rows)} target(s); "
            f"{agg_explanation}"
        ),
        rows=rows,
        raw_output=raw_output,
        device_contact="read",
        targets=targets_list,
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_DIAGNOSE_SPEC, _run_diagnose),
    ToolEntry(_BACKUP_SAVE_SPEC, _run_backup_save),
    ToolEntry(_BACKUP_RESTORE_SPEC, _run_backup_restore),
    ToolEntry(_BACKUP_NAND_SPEC, _run_backup_nand),
    ToolEntry(_S99VERIFY_FETCH_SPEC, _run_s99verify_fetch),
    ToolEntry(_VERIFY_MINING_SPEC, _run_verify_mining_proof),
]
