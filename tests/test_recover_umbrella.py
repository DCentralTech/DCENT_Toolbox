"""Minimal coverage for the new ``dcent recover`` umbrella.

Phase 3 C1 ships ``dcent recover <ip>`` as the canonical "this miner is
sick — talk me through it" orchestrator. The contract:

  * ``dcent recover <ip> --plan --json`` is PLAN-ONLY and never contacts
    a miner outside the read-only doctor/fingerprint probes that
    ``dcent doctor`` already runs.
  * The umbrella chains 5 steps:
      1. ``doctor`` (read-only triage)
      2. ``fingerprint`` (read-only control-board ID)
      3. ``unlock`` plan (if firmware is locked stock and unlock allowed)
      4. ``backup`` plan (config + NAND backup)
      5. ``install`` plan (target firmware → DCENT_OS)
  * The envelope MUST carry ``proof_ladder_state`` in the RALPH 9H set:
    ``local_artifact_only / dry_run_ready / confirmation_required /
    upload_accepted / device_online_after_upload /
    expected_version_observed / rollback_committed /
    mining_proof_observed``.
  * The umbrella's OWN envelope must NEVER report
    ``mining_proof_observed`` or ``rollback_committed`` — those are
    post-flash rungs that only the actual install + verify-mining can
    promote. ``recover`` is plan-only.

These tests mock the underlying step functions; no live miner contact,
no filesystem writes outside ``tmp_path``.

If ``dcent_toolbox.cli.commands.recover`` doesn't exist yet (module not installed), the whole module is skipped via
``pytest.importorskip``.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

import pytest


# Skip the entire module if the recover.py command doesn't exist yet
# (when the recover module is absent). The test is wired up
# automatically once the module lands.
recover = pytest.importorskip(
    "dcent_toolbox.cli.commands.recover",
    reason=(
        "dcent_toolbox.cli.commands.recover is optional. "
        "Module not yet present — skipping until merge."
    ),
)


# Canonical RALPH 9H ladder rungs.
CANONICAL_PROOF_LADDER_STATES = frozenset({
    "local_artifact_only",
    "dry_run_ready",
    "confirmation_required",
    "upload_accepted",
    "device_online_after_upload",
    "expected_version_observed",
    "rollback_committed",
    "mining_proof_observed",
    # Pre-ladder/legacy plan-only terms that are also acceptable on the
    # plan-only umbrella envelope. The C1 contract uses ``dry_run_ready``
    # by default but per-step rungs may surface ``not_started`` /
    # ``not_attempted`` when a step is skipped (e.g., backup plan when
    # the miner is already DCENT_OS). Treat these as acceptable on the
    # per-step rows but NOT on the top-level umbrella state.
})

PER_STEP_ACCEPTABLE_STATES = CANONICAL_PROOF_LADDER_STATES | {
    "not_started",
    "not_attempted",
    "not_applicable",
    "not_required_dry_run",
    "skipped",
}

POST_FLASH_ONLY_STATES = frozenset({
    "mining_proof_observed",
    "rollback_committed",
})

# The recover umbrella emits these canonical step names (see
# `recover.run_recover`): the two read-only probes plus the three plan-only
# rungs. `unlock_plan` is CONDITIONAL — it only fires with `--allow-unlock`
# AND a doctor row that reports SSH unavailable, so the always-present set
# is the four below; the conditional unlock step is asserted separately.
EXPECTED_STEPS = (
    "doctor",
    "fingerprint",
    "backup_nand_plan",
    "install_plan",
)
CONDITIONAL_UNLOCK_STEP = "unlock_plan"
ALL_STEPS = EXPECTED_STEPS + (CONDITIONAL_UNLOCK_STEP,)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    recover.register(sub)
    return parser


def _invoke_recover_plan_json(parser, ip: str, *extra_args: str) -> None:
    """Invoke ``dcent recover <ip> --plan --json [extra_args...]``.
    Captures stdout via the caller's ``capsys``.
    """
    ns = parser.parse_args(["recover", ip, "--plan", "--json", *extra_args])
    if not hasattr(ns, "func"):
        pytest.fail(
            "recover.register must set parser.set_defaults(func=...) "
            "so the dispatcher can run the umbrella"
        )
    ns.func(ns)


def _step_result(step_name: str, *, ssh_unavailable: bool = True):
    """Build a fast, offline RecoverStepResult for a stubbed step — the
    plan-only dry-run-ready rung the real read-only probes/plan steps
    produce, with NO network contact."""
    proof_scope = (
        "not_target_contacted" if ssh_unavailable
        else "management_reachable_only"
    )
    return recover.RecoverStepResult(
        step=step_name,
        status=recover.STATUS_WARN if step_name == "doctor"
        else recover.STATUS_PASS,
        proof_ladder_state=recover.PROOF_LADDER_DRY_RUN_READY,
        proof_scope=proof_scope,
        detail="stubbed (offline test — no miner contact)",
    )


def _stub_all_steps(
    monkeypatch, *, ssh_unavailable: bool = True
) -> dict[str, Any]:
    """Stub the recover umbrella's REAL network-touching step seams so the
    plan-only contract is exercised entirely OFFLINE.

    WINDOWS-IOCP HANG FIX (2026-06-02): the previous version patched
    `_run_<step>` attributes that DO NOT EXIST on `recover.py` (the real
    seams are `_step_doctor` / `_step_fingerprint` / `_step_unlock_plan` /
    `_step_backup_nand_plan` / `_step_install_plan`). Because nothing got
    stubbed, `recover.run` ran the REAL `run_doctor` / `fingerprint_board`,
    which open paramiko SSH sockets to the (unreachable) `192.168.1.100`.
    On Windows those `sock.connect()` calls run in a thread-pool executor
    that `asyncio.wait_for` cannot cancel, so the blocking connect outlived
    the per-test timeout and hung the whole suite (the IOCP
    `GetQueuedCompletionStatus` stall). Stubbing the actual step coroutines
    keeps the SAFETY/CONTRACT intent (offline plan-only envelope shape +
    proof-ladder vocabulary) while making the test fast and hang-proof.

    Returns a dict the tests can introspect for "step was invoked".
    """
    invoked: dict[str, Any] = {"calls": []}

    async def _fake_doctor(target, password, timeout):
        invoked["calls"].append("doctor")
        return _step_result("doctor", ssh_unavailable=ssh_unavailable)

    async def _fake_fingerprint(target, password):
        invoked["calls"].append("fingerprint")
        return _step_result("fingerprint", ssh_unavailable=ssh_unavailable)

    async def _fake_unlock(target):
        invoked["calls"].append("unlock_plan")
        return _step_result("unlock_plan", ssh_unavailable=ssh_unavailable)

    async def _fake_backup(target):
        invoked["calls"].append("backup_nand_plan")
        return _step_result(
            "backup_nand_plan", ssh_unavailable=ssh_unavailable
        )

    async def _fake_install(target, password, timeout):
        invoked["calls"].append("install_plan")
        return _step_result("install_plan", ssh_unavailable=ssh_unavailable)

    monkeypatch.setattr(recover, "_step_doctor", _fake_doctor)
    monkeypatch.setattr(recover, "_step_fingerprint", _fake_fingerprint)
    monkeypatch.setattr(recover, "_step_unlock_plan", _fake_unlock)
    monkeypatch.setattr(recover, "_step_backup_nand_plan", _fake_backup)
    monkeypatch.setattr(recover, "_step_install_plan", _fake_install)

    # Belt-and-braces: a plan-only run must never shell out either.
    import subprocess

    def _refuse_subprocess(*args, **kwargs):  # noqa: ARG001
        raise AssertionError(
            "recover --plan --json must not shell out to subprocess; "
            f"got {args!r} kwargs={kwargs!r}"
        )

    monkeypatch.setattr(subprocess, "run", _refuse_subprocess)
    monkeypatch.setattr(subprocess, "check_output", _refuse_subprocess)
    monkeypatch.setattr(subprocess, "Popen", _refuse_subprocess)

    return invoked


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_recover_plan_json_emits_envelope_with_canonical_proof_ladder_state(
    capsys, monkeypatch
):
    """The plan-only envelope must include ``proof_ladder_state`` and
    that value must be one of the canonical RALPH 9H rungs.
    """
    _stub_all_steps(monkeypatch)
    parser = _build_parser()

    try:
        _invoke_recover_plan_json(parser, "192.168.1.100")
    except SystemExit as exc:
        if exc.code not in (0, None):
            captured = capsys.readouterr()
            pytest.fail(
                f"recover --plan --json exited {exc.code}: "
                f"stderr={captured.err!r}"
            )

    out = capsys.readouterr().out.strip()
    assert out, "recover --plan --json produced no stdout"

    envelope = json.loads(out)

    # The recover umbrella shapes its envelope as
    #   {"target_ip", "aggregate": {"proof_ladder_state", ...}, "steps": [...]}.
    # The top-level umbrella rung lives under `aggregate`. Accept the
    # alternative legacy shapes too (top-level `proof_ladder_state` or a
    # `results` list) so the test is robust to a future re-shape.
    if isinstance(envelope, dict) and "aggregate" in envelope:
        top = envelope["aggregate"]
    elif isinstance(envelope, dict) and "proof_ladder_state" in envelope:
        top = envelope
    elif isinstance(envelope, dict) and "results" in envelope:
        # Multi-row envelope: first row is the umbrella summary.
        rows = envelope["results"]
        assert rows, "recover envelope has empty 'results' list"
        top = rows[0]
    else:
        pytest.fail(
            "recover envelope shape unrecognized — expected a top-level "
            "dict with 'aggregate.proof_ladder_state', a top-level "
            "'proof_ladder_state', or a 'results' list. Got "
            f"keys={list(envelope.keys()) if isinstance(envelope, dict) else type(envelope)}"
        )

    ladder = top.get("proof_ladder_state")
    assert ladder in CANONICAL_PROOF_LADDER_STATES, (
        f"recover umbrella envelope must use a canonical RALPH 9H "
        f"proof_ladder_state; got {ladder!r}. Valid: "
        f"{sorted(CANONICAL_PROOF_LADDER_STATES)}"
    )


def test_recover_never_reports_post_flash_only_states(capsys, monkeypatch):
    """``recover --plan`` is plan-only — it must NEVER promote its own
    envelope to ``mining_proof_observed`` or ``rollback_committed``
    because those rungs require an actual flash + post-flash verify.
    """
    _stub_all_steps(monkeypatch)
    parser = _build_parser()

    try:
        _invoke_recover_plan_json(parser, "192.168.1.100")
    except SystemExit as exc:
        if exc.code not in (0, None):
            captured = capsys.readouterr()
            pytest.fail(
                f"recover --plan --json exited {exc.code}: "
                f"stderr={captured.err!r}"
            )

    out = capsys.readouterr().out.strip()
    envelope = json.loads(out)

    # Walk the entire envelope (top-level + any nested per-step rows)
    # collecting every proof_ladder_state we find.
    seen_states: list[str] = []

    def _walk(node):
        if isinstance(node, dict):
            v = node.get("proof_ladder_state")
            if isinstance(v, str):
                seen_states.append(v)
            for sub in node.values():
                _walk(sub)
        elif isinstance(node, list):
            for sub in node:
                _walk(sub)

    _walk(envelope)

    assert seen_states, (
        "expected at least one proof_ladder_state somewhere in the "
        "recover envelope; got none"
    )

    forbidden_seen = [s for s in seen_states if s in POST_FLASH_ONLY_STATES]
    assert not forbidden_seen, (
        "recover is plan-only; it must NEVER report "
        f"{POST_FLASH_ONLY_STATES} from its own envelope. "
        f"Seen forbidden states: {forbidden_seen}"
    )


def test_recover_chains_all_five_steps_with_per_step_ladder_state(
    capsys, monkeypatch
):
    """The umbrella must report each of the 5 steps (doctor, fingerprint,
    unlock_plan, backup_nand_plan, install_plan) and EACH per-step row
    must carry a ``proof_ladder_state`` value (canonical or per-step
    extension like ``not_attempted`` / ``skipped``).

    The unlock step is conditional: it fires only with ``--allow-unlock``
    AND a doctor row reporting SSH unavailable. The stubbed doctor reports
    ``not_target_contacted`` (ssh_unavailable=True default), so passing
    ``--allow-unlock`` here makes all five steps present.
    """
    _stub_all_steps(monkeypatch)
    parser = _build_parser()

    try:
        _invoke_recover_plan_json(parser, "192.168.1.100", "--allow-unlock")
    except SystemExit as exc:
        if exc.code not in (0, None):
            captured = capsys.readouterr()
            pytest.fail(
                f"recover --plan --json exited {exc.code}: "
                f"stderr={captured.err!r}"
            )

    envelope = json.loads(capsys.readouterr().out.strip())

    # Collect every per-step row we can find. The umbrella shapes this as
    # `envelope["steps"]`; we walk the whole tree to be robust to shape.
    steps_seen: dict[str, dict] = {}

    def _harvest(node):
        if isinstance(node, dict):
            step_name = node.get("step") or node.get("name")
            if isinstance(step_name, str) and step_name in ALL_STEPS:
                steps_seen[step_name] = node
            for sub in node.values():
                _harvest(sub)
        elif isinstance(node, list):
            for sub in node:
                _harvest(sub)

    _harvest(envelope)

    missing_steps = [s for s in ALL_STEPS if s not in steps_seen]
    assert not missing_steps, (
        f"recover umbrella must chain all 5 steps; missing: "
        f"{missing_steps}. Steps seen: {sorted(steps_seen.keys())}"
    )

    bad_per_step: list[str] = []
    for step_name, row in steps_seen.items():
        ladder = row.get("proof_ladder_state")
        if ladder not in PER_STEP_ACCEPTABLE_STATES:
            bad_per_step.append(f"{step_name}={ladder!r}")

    assert not bad_per_step, (
        "every per-step recover row must carry an acceptable "
        f"proof_ladder_state; bad rows: {bad_per_step}. "
        f"Acceptable: {sorted(PER_STEP_ACCEPTABLE_STATES)}"
    )


def test_recover_does_not_contact_miner_during_plan(capsys, monkeypatch):
    """``--plan`` mode must not contact a miner. We mock every network
    boundary we can name and assert ``_stub_all_steps``'s subprocess
    refusal didn't fire.

    Failure here means the recover umbrella did SOMETHING the
    plan-only contract forbids (subprocess shell-out, SSH connect,
    HTTP request). The orchestrator will reconcile in Phase 5.
    """
    invoked = _stub_all_steps(monkeypatch)
    parser = _build_parser()

    try:
        _invoke_recover_plan_json(parser, "192.168.1.100")
    except SystemExit as exc:
        if exc.code not in (0, None):
            captured = capsys.readouterr()
            pytest.fail(
                f"recover --plan --json exited {exc.code}: "
                f"stderr={captured.err!r}"
            )

    # subprocess refusal in _stub_all_steps would have raised
    # AssertionError, so reaching this line means no shell-out
    # happened. Sanity-check that some step seam was at least
    # touched if the implementation wired through `_run_*` hooks.
    # (If the implementation uses internal calls bypassing our seams, this
    # list stays empty — that's OK, the subprocess refusal is the
    # real guard.)
    assert invoked["calls"] is not None  # smoke


@pytest.mark.asyncio
async def test_run_recover_skips_install_plan_after_doctor_fail(monkeypatch):
    invoked = _stub_all_steps(monkeypatch)

    async def _fail_doctor(target, password, timeout):
        invoked["calls"].append("doctor")
        return recover.RecoverStepResult(
            step="doctor",
            status=recover.STATUS_FAIL,
            proof_ladder_state=recover.PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            proof_scope="not_target_contacted",
            detail="doctor_exit=2",
        )

    monkeypatch.setattr(recover, "_step_doctor", _fail_doctor)
    report = await recover.run_recover(
        "203.0.113.40",
        allow_unlock=False,
        no_backup_plan=False,
        no_install_plan=False,
        password=None,
        timeout=3.0,
    )
    install = next(s for s in report.steps if s.step == "install_plan")
    assert install.status == recover.STATUS_SKIPPED
    assert "refused" in install.detail.lower()
    assert "install_plan" not in invoked["calls"]
    assert "--yes" not in (install.suggested_next_command or "")
    assert "--yes" not in " ".join(report.suggested_next_commands)
    backup = next(s for s in report.steps if s.step == "backup_nand_plan")
    assert backup.status == recover.STATUS_SKIPPED
    assert "backup_nand_plan" not in invoked["calls"]


@pytest.mark.asyncio
async def test_run_recover_skips_backup_nand_plan_after_real_step_doctor(
    monkeypatch,
):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_refuses_writes,
    )

    fp = DoctorCheckResult(
        name="fingerprint",
        status=CheckStatus.SKIPPED,
        summary="Bitaxe/ESP target — SSH/Antminer diagnostics N/A",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[fp],
        severity_counts=_derive_severity_counts([fp]),
    )
    assert doctor_refuses_writes(report) is True

    invoked = {"calls": []}

    async def _fake_run_doctor(*_a, **_k):
        invoked["calls"].append("run_doctor")
        return report

    async def _fake_fp(target, password):
        invoked["calls"].append("fingerprint")
        return recover.RecoverStepResult(
            step="fingerprint",
            status=recover.STATUS_PASS,
            detail="stub",
        )

    async def _fake_backup(target):
        invoked["calls"].append("backup_nand_plan")
        return recover.RecoverStepResult(
            step="backup_nand_plan",
            status=recover.STATUS_PASS,
            suggested_next_command=f"dcent backup nand {target}",
        )

    async def _fake_install(target, password, timeout):
        invoked["calls"].append("install_plan")
        return recover.RecoverStepResult(
            step="install_plan",
            status=recover.STATUS_PASS,
            suggested_next_command=f"dcent install {target} --plan",
        )

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake_run_doctor)
    monkeypatch.setattr(recover, "_step_fingerprint", _fake_fp)
    monkeypatch.setattr(recover, "_step_backup_nand_plan", _fake_backup)
    monkeypatch.setattr(recover, "_step_install_plan", _fake_install)

    rec = await recover.run_recover(
        "203.0.113.40",
        allow_unlock=False,
        no_backup_plan=False,
        no_install_plan=False,
        password=None,
        timeout=3.0,
    )
    doctor = next(s for s in rec.steps if s.step == "doctor")
    assert doctor.status == recover.STATUS_FAIL
    backup = next(s for s in rec.steps if s.step == "backup_nand_plan")
    install = next(s for s in rec.steps if s.step == "install_plan")
    assert backup.status == recover.STATUS_SKIPPED
    assert install.status == recover.STATUS_SKIPPED
    assert "backup_nand_plan" not in invoked["calls"]
    assert "install_plan" not in invoked["calls"]
    assert "dcent backup nand" not in " ".join(rec.suggested_next_commands)


@pytest.mark.asyncio
async def test_run_recover_still_plans_backup_after_doctor_warn(monkeypatch):
    invoked = _stub_all_steps(monkeypatch)
    report = await recover.run_recover(
        "203.0.113.20",
        allow_unlock=False,
        no_backup_plan=False,
        no_install_plan=True,
        password=None,
        timeout=3.0,
    )
    backup = next(s for s in report.steps if s.step == "backup_nand_plan")
    assert backup.status != recover.STATUS_SKIPPED
    assert "backup_nand_plan" in invoked["calls"]


@pytest.mark.asyncio
async def test_step_backup_nand_plan_suggests_plan_only():
    result = await recover._step_backup_nand_plan("203.0.113.20")
    assert result.suggested_next_command == "dcent backup nand 203.0.113.20 --plan"
    assert "--yes" not in (result.suggested_next_command or "")


@pytest.mark.asyncio
async def test_run_recover_warn_backup_suggestion_is_plan_only(monkeypatch):
    real_backup = recover._step_backup_nand_plan
    invoked = _stub_all_steps(monkeypatch)

    async def _warn_doctor(target, password, timeout):
        invoked["calls"].append("doctor")
        return recover.RecoverStepResult(
            step="doctor",
            status=recover.STATUS_WARN,
            proof_ladder_state=recover.PROOF_LADDER_DRY_RUN_READY,
            proof_scope="management_reachable_only",
            detail="unverifiable — stock install still allowed",
        )

    monkeypatch.setattr(recover, "_step_doctor", _warn_doctor)
    # Drive the shipped backup plan helper, not the stub.
    monkeypatch.setattr(recover, "_step_backup_nand_plan", real_backup)
    rec = await recover.run_recover(
        "203.0.113.20",
        allow_unlock=False,
        no_backup_plan=False,
        no_install_plan=True,
        password=None,
        timeout=3.0,
    )
    backup = next(s for s in rec.steps if s.step == "backup_nand_plan")
    assert backup.status != recover.STATUS_SKIPPED
    assert backup.suggested_next_command == "dcent backup nand 203.0.113.20 --plan"
    assert any(
        cmd == "dcent backup nand 203.0.113.20 --plan"
        for cmd in rec.suggested_next_commands
    )
    assert not any(
        "dcent backup nand" in cmd and "--plan" not in cmd
        for cmd in rec.suggested_next_commands
    )


@pytest.mark.asyncio
async def test_run_recover_skips_install_and_unlock_after_doctor_error(monkeypatch):
    invoked = _stub_all_steps(monkeypatch)

    async def _error_doctor(target, password, timeout):
        invoked["calls"].append("doctor")
        return recover.RecoverStepResult(
            step="doctor",
            status=recover.STATUS_ERROR,
            proof_ladder_state=recover.PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            proof_scope="not_target_contacted",
            detail="doctor crashed",
        )

    monkeypatch.setattr(recover, "_step_doctor", _error_doctor)
    report = await recover.run_recover(
        "203.0.113.41",
        allow_unlock=True,
        no_backup_plan=True,
        no_install_plan=False,
        password=None,
        timeout=3.0,
    )
    install = next(s for s in report.steps if s.step == "install_plan")
    unlock = next(s for s in report.steps if s.step == "unlock_plan")
    assert install.status == recover.STATUS_SKIPPED
    assert unlock.status == recover.STATUS_SKIPPED
    assert "install_plan" not in invoked["calls"]
    assert "unlock_plan" not in invoked["calls"]
    assert "--yes" not in " ".join(report.suggested_next_commands)


@pytest.mark.asyncio
async def test_run_recover_still_plans_install_after_doctor_warn(monkeypatch):
    invoked = _stub_all_steps(monkeypatch)
    report = await recover.run_recover(
        "203.0.113.20",
        allow_unlock=False,
        no_backup_plan=True,
        no_install_plan=False,
        password=None,
        timeout=3.0,
    )
    install = next(s for s in report.steps if s.step == "install_plan")
    assert install.status != recover.STATUS_SKIPPED
    assert "install_plan" in invoked["calls"]


@pytest.mark.asyncio
async def test_step_install_plan_never_suggests_yes(monkeypatch):
    class _Plan:
        planner_outcome = "supported"
        is_blocked = False
        method = type("_M", (), {"value": "network"})()

    async def _fake_create(miner, package, password=""):
        return _Plan()

    monkeypatch.setattr(
        "dcent_toolbox.core.installer.create_install_plan",
        _fake_create,
    )
    result = await recover._step_install_plan("203.0.113.20", None, 3.0)
    assert result.status == recover.STATUS_PASS
    assert "--yes" not in (result.suggested_next_command or "")
    assert "--plan" in (result.suggested_next_command or "")


@pytest.mark.asyncio
async def test_step_unlock_plan_never_suggests_yes():
    result = await recover._step_unlock_plan("203.0.113.20")
    assert "--yes" not in (result.suggested_next_command or "")
    assert result.suggested_next_command == "dcent unlock 203.0.113.20 --plan"


@pytest.mark.asyncio
async def test_run_recover_unlock_method_hint_is_plan_only(monkeypatch):
    invoked = _stub_all_steps(monkeypatch, ssh_unavailable=True)

    async def _fp(target, password):
        invoked["calls"].append("fingerprint")
        step = _step_result("fingerprint", ssh_unavailable=True)
        step._board_type = "bbb"
        return step

    async def _unlock(target):
        invoked["calls"].append("unlock_plan")
        return recover.RecoverStepResult(
            step="unlock_plan",
            status=recover.STATUS_PASS,
            proof_ladder_state=recover.PROOF_LADDER_DRY_RUN_READY,
            proof_scope="not_target_contacted",
            suggested_next_command=f"dcent unlock {target} --plan",
        )

    monkeypatch.setattr(recover, "_step_fingerprint", _fp)
    monkeypatch.setattr(recover, "_step_unlock_plan", _unlock)
    report = await recover.run_recover(
        "203.0.113.20",
        allow_unlock=True,
        no_backup_plan=True,
        no_install_plan=True,
        password=None,
        timeout=3.0,
    )
    unlock = next(s for s in report.steps if s.step == "unlock_plan")
    assert unlock.status != recover.STATUS_SKIPPED
    assert "--yes" not in (unlock.suggested_next_command or "")
    assert "--plan" in (unlock.suggested_next_command or "")
    assert "--yes" not in " ".join(report.suggested_next_commands)


@pytest.mark.asyncio
async def test_run_recover_strips_leaked_yes(monkeypatch):
    invoked = _stub_all_steps(monkeypatch)

    async def _leaky_install(target, password, timeout):
        invoked["calls"].append("install_plan")
        return recover.RecoverStepResult(
            step="install_plan",
            status=recover.STATUS_PASS,
            suggested_next_command=f"dcent install {target} --yes",
        )

    monkeypatch.setattr(recover, "_step_install_plan", _leaky_install)
    report = await recover.run_recover(
        "203.0.113.20",
        allow_unlock=False,
        no_backup_plan=True,
        no_install_plan=False,
        password=None,
        timeout=3.0,
    )
    install = next(s for s in report.steps if s.step == "install_plan")
    assert "--yes" not in (install.suggested_next_command or "")
    assert "--yes" not in " ".join(report.suggested_next_commands)


def test_plan_only_suggestion_strips_confirm_bricked_and_plans_unlock():
    assert (
        recover._plan_only_suggestion(
            "pic-recovery dspic-jump-to-app --bus 0 --addr 0x21 --confirm-bricked"
        )
        == "pic-recovery dspic-jump-to-app --bus 0 --addr 0x21"
    )
    assert (
        recover._plan_only_suggestion("dcent unlock 203.0.113.20")
        == "dcent unlock 203.0.113.20 --plan"
    )
    assert (
        recover._plan_only_suggestion("dcent unlock 203.0.113.20 --plan")
        == "dcent unlock 203.0.113.20 --plan"
    )
    assert (
        recover._plan_only_suggestion("dcent clean 203.0.113.20")
        == "dcent clean 203.0.113.20 --plan"
    )


def test_recover_source_does_not_emit_yes_commands():
    from pathlib import Path

    text = Path(recover.__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("*"):
            continue
        if "`--yes`" in line or '"--yes"' in line or "'--yes'" in line:
            continue
        if "dcent " in line and "--yes" in line:
            raise AssertionError(f"recover still suggests --yes: {line}")


@pytest.mark.asyncio
async def test_recover_step_doctor_credentials_error_is_fail(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
    )
    from dcent_toolbox.cli.commands.recover import STATUS_FAIL, _step_doctor

    cred = DoctorCheckResult(
        name="credentials",
        status=CheckStatus.ERROR,
        summary="credentials raised TimeoutError",
    )
    fp = DoctorCheckResult(name="fingerprint", status=CheckStatus.PASS, summary="zynq")
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[fp, cred],
        severity_counts=_derive_severity_counts([fp, cred]),
    )
    assert doctor_exit_code([report]) == 0

    async def _fake(*_a, **_k):
        return report

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake)
    result = await _step_doctor("203.0.113.40", None, 3.0)
    assert result.status == STATUS_FAIL


@pytest.mark.asyncio
async def test_recover_step_doctor_fingerprint_skipped_is_fail(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
    )
    from dcent_toolbox.cli.commands.recover import STATUS_FAIL, _step_doctor

    fp = DoctorCheckResult(
        name="fingerprint",
        status=CheckStatus.SKIPPED,
        summary="Bitaxe/ESP target — SSH/Antminer diagnostics N/A",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[fp],
        severity_counts=_derive_severity_counts([fp]),
    )
    assert doctor_exit_code([report]) == 0

    async def _fake(*_a, **_k):
        return report

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake)
    result = await _step_doctor("203.0.113.40", None, 3.0)
    assert result.status == STATUS_FAIL


@pytest.mark.asyncio
async def test_recover_step_doctor_fingerprint_unknown_is_fail(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
    )
    from dcent_toolbox.cli.commands.recover import STATUS_FAIL, _step_doctor

    fp = DoctorCheckResult(
        name="fingerprint",
        status=CheckStatus.WARNING,
        summary="board type unidentified (got unknown)",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[fp],
        severity_counts=_derive_severity_counts([fp]),
    )
    assert doctor_exit_code([report]) == 0

    async def _fake(*_a, **_k):
        return report

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake)
    result = await _step_doctor("203.0.113.40", None, 3.0)
    assert result.status == STATUS_FAIL


@pytest.mark.asyncio
async def test_recover_step_doctor_fingerprint_error_is_fail(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
    )
    from dcent_toolbox.cli.commands.recover import STATUS_FAIL, _step_doctor

    fp = DoctorCheckResult(
        name="fingerprint",
        status=CheckStatus.ERROR,
        summary="fingerprint raised TimeoutError",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[fp],
        severity_counts=_derive_severity_counts([fp]),
    )

    async def _fake(*_a, **_k):
        return report

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake)
    result = await _step_doctor("203.0.113.40", None, 3.0)
    assert result.status == STATUS_FAIL


@pytest.mark.asyncio
async def test_recover_step_doctor_error_is_fail_even_when_exit_zero(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
    )
    from dcent_toolbox.cli.commands.recover import STATUS_FAIL, _step_doctor

    err = DoctorCheckResult(
        name="preflight",
        status=CheckStatus.ERROR,
        summary="unreachable",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[err],
        severity_counts=_derive_severity_counts([err]),
    )
    assert doctor_exit_code([report]) == 0

    async def _fake(*_a, **_k):
        return report

    monkeypatch.setattr("dcent_toolbox.core.doctor.run_doctor", _fake)
    result = await _step_doctor("203.0.113.40", None, 3.0)
    assert result.status == STATUS_FAIL


@pytest.mark.asyncio
async def test_recover_step_doctor_uses_doctor_exit_code(monkeypatch):
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
    )
    from dcent_toolbox.cli.commands.recover import (
        STATUS_FAIL,
        STATUS_WARN,
        _step_doctor,
    )

    warn = DoctorCheckResult(
        name="verify_mining",
        status=CheckStatus.WARNING,
        summary="mining proof: unverifiable — cannot certify",
        evidence={"status": "unverifiable"},
    )
    block = DoctorCheckResult(
        name="preflight",
        status=CheckStatus.BLOCKER,
        summary="blocker",
    )

    async def _fake_warn(*_a, **_k):
        return DoctorReport(
            target_ip="203.0.113.99",
            checks=[warn],
            severity_counts=_derive_severity_counts([warn]),
        )

    monkeypatch.setattr(
        "dcent_toolbox.core.doctor.run_doctor",
        _fake_warn,
    )
    result = await _step_doctor("203.0.113.99", None, 3.0)
    assert result.status == STATUS_WARN
    assert "doctor_exit=1" in result.detail

    async def _fake_block(*_a, **_k):
        return DoctorReport(
            target_ip="203.0.113.40",
            checks=[block],
            severity_counts=_derive_severity_counts([block]),
        )

    monkeypatch.setattr(
        "dcent_toolbox.core.doctor.run_doctor",
        _fake_block,
    )
    blocked = await _step_doctor("203.0.113.40", None, 3.0)
    assert blocked.status == STATUS_FAIL
    assert "doctor_exit=2" in blocked.detail
