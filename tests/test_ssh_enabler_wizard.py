"""Tests for the SSH Enabler Wizard (tui.widgets.ssh_enabler_wizard).

Covers:

* IPv4 validation (Step 1 gate)
* 5-method matrix is FIXED — never less than 5 rows, never new rows
* Each row maps to a real BoardFingerprint capability or a clear
  ``applicable=False`` reason — no invented exploits
* VNish-firmware promotion lights up the VNish row
* Recommended-method auto-select on Choose step
* ProofLadderConfirm gate — Y on lab unit host requires double-Y
* Execute calls the bridge with the right tool name + method
* Verify success / failure / retry paths
* Step-machine back/forward, including the back-from-execute refuse
"""

from __future__ import annotations

from typing import Any, Optional

import pytest

from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.exploits.board_fingerprint import (
    ApplicableExploit,
    BoardFingerprint,
    BoardType,
    ExploitFeasibility,
)
from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.ssh_enabler_wizard import (
    METHOD_API,
    METHOD_HOSTNAME,
    METHOD_JULY_2019,
    METHOD_PRE_JULY,
    METHOD_VNISH,
    STEP_CHOOSE,
    STEP_CLASSIFY,
    STEP_CONFIRM,
    STEP_EXECUTE,
    STEP_ORDER,
    STEP_TARGET,
    STEP_VERIFY,
    MethodRoute,
    RouteMatrix,
    SshEnablerWizard,
    classify_routes,
    is_valid_ipv4,
    upgrade_for_firmware,
)


# ---------------------------------------------------------------------------
# Fixtures — fake BoardFingerprint builders
# ---------------------------------------------------------------------------


def _fp_zynq_with_all_zynq_exploits(ip: str = "10.0.0.1") -> BoardFingerprint:
    """A stock-Bitmain Zynq fingerprint with the full Zynq exploit set."""
    fp = BoardFingerprint(
        ip=ip,
        board_type=BoardType.ZYNQ,
        board_variant="C55",
        soc="Zynq-7010",
        architecture="armv7l",
        miner_model="S9",
    )
    fp.exploits = [
        ApplicableExploit(
            name="Signature Bypass (CGI overwrite)",
            method="Web upload",
            feasibility=ExploitFeasibility.EASY,
            notes="pre-July 2019",
        ),
        ApplicableExploit(
            name="Signature Bypass (runme.sh)",
            method="Web upload",
            feasibility=ExploitFeasibility.MODERATE,
            notes="July 2019+",
        ),
        ApplicableExploit(
            name="Hostname Injection (CVE-2018-11220)",
            method="HTTP POST",
            feasibility=ExploitFeasibility.MODERATE,
            notes="pre-2019",
        ),
    ]
    return fp


def _fp_amlogic_no_zynq_exploits(ip: str = "10.0.0.2") -> BoardFingerprint:
    fp = BoardFingerprint(
        ip=ip,
        board_type=BoardType.AMLOGIC,
        board_variant="C81/C83",
        soc="A113D",
        architecture="aarch64",
        miner_model="S21",
    )
    fp.exploits = []  # Amlogic doesn't carry the Zynq CGI surface.
    return fp


# ---------------------------------------------------------------------------
# Bridge / verify mocks
# ---------------------------------------------------------------------------


class _MockBridge:
    """Captures every run_tool call. Default returns ok=True."""

    def __init__(self, scripted: Optional[ToolResult] = None):
        self.calls: list[dict] = []
        self.scripted = scripted

    async def __call__(self, name, targets, args, *, plan_only=False, on_log=None):
        self.calls.append({
            "name": name,
            "targets": list(targets),
            "args": dict(args or {}),
            "plan_only": plan_only,
        })
        if self.scripted is not None:
            return self.scripted
        return ToolResult(
            ok=True,
            proof_ladder_state="ssh_enabled_via_unlock",
            proof_scope="ssh_opened_via_unlock",
            summary=f"unlocked {targets[0] if targets else ''}",
            targets=list(targets),
        )


async def _fp_hook_zynq(ip, password):
    return _fp_zynq_with_all_zynq_exploits(ip=ip)


async def _fp_hook_amlogic(ip, password):
    return _fp_amlogic_no_zynq_exploits(ip=ip)


async def _verify_ok(ip):
    return True


async def _verify_fail(ip):
    return False


# ---------------------------------------------------------------------------
# IPv4 validation
# ---------------------------------------------------------------------------


def test_is_valid_ipv4_accepts_common_forms():
    assert is_valid_ipv4("192.168.1.1")
    assert is_valid_ipv4("10.0.0.255")
    assert is_valid_ipv4("8.8.8.8")
    assert is_valid_ipv4("  192.168.1.50  ")  # stripped


def test_is_valid_ipv4_rejects_bad_strings():
    assert not is_valid_ipv4("")
    assert not is_valid_ipv4("256.1.1.1")
    assert not is_valid_ipv4("192.168.1")
    assert not is_valid_ipv4("not.an.ip.addr")
    assert not is_valid_ipv4("1.2.3.4.5")


# ---------------------------------------------------------------------------
# 5-method matrix — load-bearing do-not-regress
# ---------------------------------------------------------------------------


def test_classify_returns_exactly_five_rows_on_zynq():
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    assert isinstance(matrix, RouteMatrix)
    assert len(matrix.routes) == 5
    methods = [r.method for r in matrix.routes]
    assert methods == [
        METHOD_PRE_JULY,
        METHOD_JULY_2019,
        METHOD_HOSTNAME,
        METHOD_VNISH,
        METHOD_API,
    ]


def test_classify_returns_exactly_five_rows_on_amlogic():
    """Even when none of the rows are applicable, all 5 still appear."""
    fp = _fp_amlogic_no_zynq_exploits()
    matrix = classify_routes(fp)
    assert len(matrix.routes) == 5
    for r in matrix.routes:
        assert not r.applicable
    assert matrix.recommended is None


def test_classify_zynq_marks_first_three_applicable():
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    pre = matrix.route_for(METHOD_PRE_JULY)
    july = matrix.route_for(METHOD_JULY_2019)
    host = matrix.route_for(METHOD_HOSTNAME)
    vnish = matrix.route_for(METHOD_VNISH)
    api = matrix.route_for(METHOD_API)
    assert pre.applicable
    assert july.applicable
    assert host.applicable
    assert not vnish.applicable  # Needs firmware promotion.
    assert api.applicable  # Lights up because some bypass is applicable.
    assert matrix.recommended == METHOD_PRE_JULY


def test_classify_provides_a_reason_on_every_row():
    """Every row must carry a non-empty reason — UI prints them verbatim."""
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    for r in matrix.routes:
        assert r.reason, f"row {r.method} missing reason"


def test_upgrade_for_firmware_promotes_vnish_row():
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    upgrade_for_firmware(matrix, FirmwareType.VNISH)
    vnish = matrix.route_for(METHOD_VNISH)
    assert vnish.applicable
    assert "VNish" in vnish.reason


def test_upgrade_for_firmware_keeps_recommended_when_zynq_methods_apply():
    """Operator on Zynq + VNish still gets the first applicable Zynq method."""
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    upgrade_for_firmware(matrix, FirmwareType.VNISH)
    # pre-July was already recommended; VNish doesn't displace it.
    assert matrix.recommended == METHOD_PRE_JULY


def test_upgrade_for_firmware_sets_vnish_recommended_when_no_zynq_methods():
    """Pure-VNish on a non-Zynq board should default to the VNish method."""
    fp = _fp_amlogic_no_zynq_exploits()
    matrix = classify_routes(fp)
    upgrade_for_firmware(matrix, FirmwareType.VNISH)
    assert matrix.recommended == METHOD_VNISH


# ---------------------------------------------------------------------------
# Step machine — pure state, no Textual lifecycle
# ---------------------------------------------------------------------------


def test_wizard_default_step_is_target():
    w = SshEnablerWizard(initial_target="")
    assert w.step_key == STEP_TARGET


def test_wizard_accepts_initial_target():
    w = SshEnablerWizard(initial_target="192.168.1.10")
    assert w.state["target"] == "192.168.1.10"


def test_wizard_target_step_refuses_invalid_ipv4():
    w = SshEnablerWizard(initial_target="not.an.ip")
    # Cannot advance past target until ip is fixed.
    assert not w._can_advance()


def test_wizard_target_step_can_advance_with_valid_ipv4():
    w = SshEnablerWizard(initial_target="10.0.0.50")
    assert w._can_advance()


def test_wizard_classify_step_runs_fingerprint_hook():
    """Step 2 should call the injected fingerprint hook."""
    calls: list[tuple[str, Optional[str]]] = []

    async def fp_hook(ip, password):
        calls.append((ip, password))
        return _fp_zynq_with_all_zynq_exploits(ip=ip)

    w = SshEnablerWizard(
        initial_target="10.0.0.7",
        fingerprint_async=fp_hook,
    )

    import asyncio
    asyncio.new_event_loop().run_until_complete(
        w._run_classify.__wrapped__(w)  # type: ignore[attr-defined]
    )
    assert calls == [("10.0.0.7", "root")]
    assert w.matrix is not None
    assert len(w.matrix.routes) == 5


def test_wizard_classify_records_classify_error_on_exception():
    async def fp_hook(ip, password):
        raise RuntimeError("ssh refused")

    w = SshEnablerWizard(
        initial_target="10.0.0.7",
        fingerprint_async=fp_hook,
    )

    import asyncio
    asyncio.new_event_loop().run_until_complete(
        w._run_classify.__wrapped__(w)  # type: ignore[attr-defined]
    )
    assert w.matrix is None
    assert "ssh refused" in (w.state.get("classify_error") or "")


def test_wizard_choose_step_auto_picks_recommended_method():
    """When advancing into Choose, the cursor is on the recommended row."""
    w = SshEnablerWizard(
        initial_target="10.0.0.7",
        fingerprint_async=_fp_hook_zynq,
    )
    # Manually walk: target → classify → choose.
    w._step_idx = STEP_ORDER.index(STEP_CLASSIFY)
    import asyncio
    asyncio.new_event_loop().run_until_complete(
        w._run_classify.__wrapped__(w)  # type: ignore[attr-defined]
    )
    w._step_idx = STEP_ORDER.index(STEP_CHOOSE)
    w._on_step_entered()
    assert w.state["chosen_method"] == METHOD_PRE_JULY


def test_wizard_choose_step_arrow_keys_move_cursor():
    w = SshEnablerWizard(initial_target="10.0.0.7")
    # Manually inject a matrix.
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    w.state["matrix"] = matrix
    w._step_idx = STEP_ORDER.index(STEP_CHOOSE)
    w._on_step_entered()
    initial = w.state["chosen_method"]
    w.action_select_next()
    assert w.state["chosen_method"] != initial
    # Wrap-around after 5 next presses lands back at initial.
    for _ in range(4):
        w.action_select_next()
    assert w.state["chosen_method"] == initial


def test_wizard_choose_step_cannot_advance_on_non_applicable_row():
    """Choose step refuses to advance if the selected row is ``applicable=False``."""
    fp = _fp_amlogic_no_zynq_exploits()
    matrix = classify_routes(fp)
    w = SshEnablerWizard(initial_target="10.0.0.2")
    w.state["matrix"] = matrix
    w._step_idx = STEP_ORDER.index(STEP_CHOOSE)
    w._on_step_entered()
    # Every row is non-applicable on amlogic → chosen_method either
    # None or pointing at a non-applicable row.
    assert not w._can_advance()


def _confirm_authorise_for_test(wizard: SshEnablerWizard) -> None:
    """Inlined copy of ``action_authorise`` that does NOT auto-advance.

    The wizard's production ``action_authorise`` calls ``action_advance``
    on success, which kicks off the ``@work``-decorated execute worker
    via ``_on_step_entered`` — that requires a live Textual App. Tests
    drive the state transition directly via this helper instead.
    """
    target = wizard.state.get("target")
    if target == "192.168.1.78":
        count = wizard.state.get("double_y_count", 0) + 1
        wizard.state["double_y_count"] = count
        if count < 2:
            return
    wizard.state["authorised"] = True


def test_wizard_confirm_step_requires_authorise():
    fp = _fp_zynq_with_all_zynq_exploits()
    matrix = classify_routes(fp)
    w = SshEnablerWizard(initial_target="10.0.0.1")
    w.state["matrix"] = matrix
    w.state["chosen_method"] = METHOD_PRE_JULY
    w._step_idx = STEP_ORDER.index(STEP_CONFIRM)
    # Cannot advance until authorise.
    assert not w._can_advance()
    _confirm_authorise_for_test(w)
    # 10.0.0.1 is not the lab unit evidence-gap host — single Y suffices.
    assert w.state["authorised"]


def test_wizard_evidence_gap_host_requires_double_y():
    fp = _fp_zynq_with_all_zynq_exploits(ip="192.168.1.78")
    matrix = classify_routes(fp)
    w = SshEnablerWizard(initial_target="192.168.1.78")
    w.state["matrix"] = matrix
    w.state["chosen_method"] = METHOD_PRE_JULY
    w._step_idx = STEP_ORDER.index(STEP_CONFIRM)
    _confirm_authorise_for_test(w)
    assert not w.state["authorised"]
    assert w.state["double_y_count"] == 1
    _confirm_authorise_for_test(w)
    assert w.state["authorised"]
    assert w.state["double_y_count"] == 2


def test_wizard_back_from_execute_resets_authorisation():
    """Stepping back from a later step clears the authorise flag."""
    w = SshEnablerWizard(initial_target="10.0.0.1")
    w.state["authorised"] = True
    w.state["double_y_count"] = 1
    w._step_idx = STEP_ORDER.index(STEP_EXECUTE)
    w.action_back()
    assert not w.state["authorised"]
    assert w.state["double_y_count"] == 0


def test_wizard_back_refuses_during_execute_running():
    w = SshEnablerWizard(initial_target="10.0.0.1")
    w.state["execute_running"] = True
    w._step_idx = STEP_ORDER.index(STEP_EXECUTE)
    w.action_back()
    # Did not move.
    assert w.step_key == STEP_EXECUTE


# ---------------------------------------------------------------------------
# Execute step — verifies the bridge call
# ---------------------------------------------------------------------------


# Tests of the @work-decorated coroutines invoke the underlying body
# via ``.__wrapped__(w)``. We keep ``_step_idx`` at 0 during execute
# tests so the success path's auto-advance lands on a step whose
# ``_on_step_entered`` is a no-op — calling another @work-decorated
# worker from within a test context (no live App) raises
# NoActiveAppError. The dedicated auto-advance test below uses a
# patched ``_run_verify`` that's a plain coroutine instead.


@pytest.mark.asyncio
async def test_execute_calls_unlock_with_chosen_method():
    bridge = _MockBridge()
    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        run_tool_async=bridge,
    )
    w.state["matrix"] = classify_routes(_fp_zynq_with_all_zynq_exploits())
    w.state["chosen_method"] = METHOD_PRE_JULY
    # NB: leave _step_idx at 0; the bridge call still happens (it's
    # driven by chosen_method, not by the step index).
    # Make the auto-advance branch a no-op for this test by setting the
    # scripted result to ok=False so the branch isn't entered.
    bridge.scripted = ToolResult(
        ok=False,
        proof_ladder_state="failed",
        proof_scope="unlock_failed_all_methods",
        summary="",
        targets=["10.0.0.1"],
    )
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls
    call = bridge.calls[0]
    assert call["name"] == "unlock"
    assert call["targets"] == ["10.0.0.1"]
    assert call["args"]["method"] == METHOD_PRE_JULY
    assert call["plan_only"] is False


@pytest.mark.asyncio
async def test_execute_maps_vnish_method_to_auto_cli():
    """VNish + api_enabler are wizard-only ids; CLI gets ``auto``."""
    bridge = _MockBridge()
    bridge.scripted = ToolResult(
        ok=False,
        proof_ladder_state="failed",
        proof_scope="unlock_failed_all_methods",
        summary="",
        targets=["10.0.0.1"],
    )
    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        run_tool_async=bridge,
    )
    w.state["chosen_method"] = METHOD_VNISH
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    assert bridge.calls[0]["args"]["method"] == "auto"


@pytest.mark.asyncio
async def test_execute_records_failure_on_bridge_exception():
    async def boom(name, targets, args, *, plan_only=False, on_log=None):
        raise RuntimeError("network down")

    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        run_tool_async=boom,
    )
    w.state["chosen_method"] = METHOD_PRE_JULY
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    result = w.state["execute_result"]
    assert result is not None
    assert result.ok is False
    assert "network down" in (result.error or "")


@pytest.mark.asyncio
async def test_execute_success_auto_advances_to_verify(monkeypatch):
    bridge = _MockBridge()  # default scripted is ok=True.

    # Patch _run_verify to a sync noop so the auto-advance path doesn't
    # try to invoke the @work-decorated verify worker (which would need
    # a live Textual App). Sync so we don't leave a coroutine
    # un-awaited.
    def _noop_verify(self):
        return None

    monkeypatch.setattr(
        SshEnablerWizard, "_run_verify", _noop_verify, raising=True
    )
    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        run_tool_async=bridge,
    )
    w.state["chosen_method"] = METHOD_PRE_JULY
    w._step_idx = STEP_ORDER.index(STEP_EXECUTE)
    await w._run_execute.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.step_key == STEP_VERIFY


# ---------------------------------------------------------------------------
# Verify step
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_success_path():
    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        verify_ssh_async=_verify_ok,
    )
    w._step_idx = STEP_ORDER.index(STEP_VERIFY)
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_result"] is True


@pytest.mark.asyncio
async def test_verify_failure_path():
    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        verify_ssh_async=_verify_fail,
    )
    w._step_idx = STEP_ORDER.index(STEP_VERIFY)
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_result"] is False


@pytest.mark.asyncio
async def test_verify_retry_replaces_result():
    counter = {"n": 0}

    async def flaky(ip):
        counter["n"] += 1
        return counter["n"] >= 2

    w = SshEnablerWizard(
        initial_target="10.0.0.1",
        verify_ssh_async=flaky,
    )
    w._step_idx = STEP_ORDER.index(STEP_VERIFY)
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_result"] is False
    # Operator presses R → second call returns True.
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state["verify_result"] is True


# ---------------------------------------------------------------------------
# H1 canonicalization — production action_authorise() pushes the
# canonical ProofLadderConfirm modal, and the lab unit evidence-gap double-Y
# precondition still fires BEFORE the modal is shown (load-bearing).
# ---------------------------------------------------------------------------


class _FakeApp:
    """Captures ``push_screen(modal, callback)`` so we can drive the
    production ``action_authorise`` flow without a live Textual harness.
    """

    def __init__(self) -> None:
        self.pushed: list = []

    def push_screen(self, screen, callback=None):  # noqa: D401
        self.pushed.append((screen, callback))


def _confirm_wizard(target: str) -> SshEnablerWizard:
    fp = _fp_zynq_with_all_zynq_exploits(ip=target)
    matrix = classify_routes(fp)
    w = SshEnablerWizard(initial_target=target)
    w.state["matrix"] = matrix
    w.state["chosen_method"] = METHOD_PRE_JULY
    w._step_idx = STEP_ORDER.index(STEP_CONFIRM)
    return w


def test_action_authorise_pushes_proof_ladder_confirm(monkeypatch):
    """Non-evidence-gap host: a single Y opens the canonical modal —
    NOT the old inline auto-advance. The wizard must not be authorised
    or advanced until the modal callback fires positively.
    """
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    w = _confirm_wizard("10.0.0.1")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    w.action_authorise()

    assert len(app.pushed) == 1, "exactly one ProofLadderConfirm pushed"
    modal, callback = app.pushed[0]
    assert isinstance(modal, ProofLadderConfirm)
    # The wizard has NOT auto-authorised/advanced — that only happens
    # from the modal callback on a positive (non-None) result.
    assert w.state["authorised"] is False
    assert w.step_key == STEP_CONFIRM

    # Operator cancels the modal (None) → stays on Confirm, unauthorised.
    callback(None)
    assert w.state["authorised"] is False
    assert w.step_key == STEP_CONFIRM

    # Operator authorises in the modal (non-None ToolResult) → wizard
    # advances out of Confirm. Neutralise the @work execute worker
    # (no live App in this unit context) the same way the existing
    # auto-advance test does.
    monkeypatch.setattr(
        SshEnablerWizard, "_run_execute", lambda self: None, raising=True
    )
    callback(
        ToolResult(
            ok=True,
            proof_ladder_state="local_artifact_only",
            proof_scope="not_target_contacted",
            summary="authorised",
            targets=["10.0.0.1"],
        )
    )
    assert w.state["authorised"] is True
    assert w.step_key != STEP_CONFIRM


def test_action_authorise_78_double_y_precondition_blocks_modal(monkeypatch):
    """LOAD-BEARING: on the lab unit evidence-gap host the FIRST production
    Y must NOT push the modal — only the second Y (after double_y_count
    reaches 2) is allowed to open the canonical ProofLadderConfirm.
    The modal path cannot bypass the double-Y precondition.
    """
    w = _confirm_wizard("192.168.1.78")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    # First Y — precondition NOT satisfied: no modal, not authorised.
    w.action_authorise()
    assert app.pushed == [], "first Y must NOT open the modal on lab unit"
    assert w.state["double_y_count"] == 1
    assert w.state["authorised"] is False
    assert w.step_key == STEP_CONFIRM

    # Second Y — precondition satisfied: NOW the canonical modal opens.
    w.action_authorise()
    assert len(app.pushed) == 1, "second Y opens ProofLadderConfirm on lab unit"
    assert w.state["double_y_count"] == 2
    # Still not authorised until the modal callback fires positively.
    assert w.state["authorised"] is False


def test_action_authorise_78_modal_carries_evidence_gap_warning(monkeypatch):
    """The pushed ProofLadderConfirm for lab unit also raises its own
    evidence-gap banner — defence-in-depth on top of the wizard's
    double-Y precondition.
    """
    w = _confirm_wizard("192.168.1.78")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    w.action_authorise()  # first Y — precondition
    w.action_authorise()  # second Y — opens modal
    modal, _cb = app.pushed[0]
    assert modal.has_evidence_gap_warning is True


def test_action_authorise_no_app_falls_back_but_78_still_gated(monkeypatch):
    """With no live App attached (pure-state path), the fallback still
    enforces the lab unit double-Y precondition before the direct
    authorise→advance — the gate is never weakened by the fallback.
    """
    monkeypatch.setattr(
        SshEnablerWizard, "_run_execute", lambda self: None, raising=True
    )
    w = _confirm_wizard("192.168.1.78")
    # SshEnablerWizard.app raises NoActiveAppError with no harness →
    # _open_proof_ladder_confirm hits the except branch.

    w.action_authorise()  # first Y — precondition only
    assert w.state["authorised"] is False
    assert w.state["double_y_count"] == 1
    assert w.step_key == STEP_CONFIRM

    w.action_authorise()  # second Y — precondition met, fallback fires
    assert w.state["authorised"] is True
    assert w.step_key != STEP_CONFIRM


def test_action_authorise_no_app_non_78_fallback_authorises(monkeypatch):
    """Non-lab unit host with no App: fallback authorises immediately (the
    legacy direct path) — behaviour preserved for headless callers.
    """
    monkeypatch.setattr(
        SshEnablerWizard, "_run_execute", lambda self: None, raising=True
    )
    w = _confirm_wizard("10.0.0.1")
    w.action_authorise()
    assert w.state["authorised"] is True
    assert w.step_key != STEP_CONFIRM


def test_action_authorise_ignored_off_confirm_step():
    """action_authorise is a no-op outside the Confirm step."""
    w = SshEnablerWizard(initial_target="10.0.0.1")
    w._step_idx = STEP_ORDER.index(STEP_TARGET)
    w.action_authorise()
    assert w.state["authorised"] is False


# ---------------------------------------------------------------------------
# Cancel + dismiss vocabulary
# ---------------------------------------------------------------------------


def test_cancel_before_confirm_is_immediate_dismiss(monkeypatch):
    w = SshEnablerWizard(initial_target="10.0.0.1")
    dismissed: list = []
    w.dismiss = lambda result=None: dismissed.append(result)
    w._step_idx = STEP_ORDER.index(STEP_TARGET)
    w.action_cancel()
    assert dismissed == [None]


def test_cancel_after_confirm_requires_second_esc():
    """Past the Confirm step, Esc once flips ``cancel_pending``; second Esc dismisses."""
    w = SshEnablerWizard(initial_target="10.0.0.1")
    dismissed: list = []
    w.dismiss = lambda result=None: dismissed.append(result)
    w._step_idx = STEP_ORDER.index(STEP_EXECUTE)
    w.action_cancel()
    assert w.state["cancel_pending"]
    assert dismissed == []
    w.action_cancel()
    assert dismissed == [None]  # No execute_result yet → returns None.


# ---------------------------------------------------------------------------
# Registry / ToolSpec
# ---------------------------------------------------------------------------


def test_ssh_enabler_wizard_registered_in_tool_registry():
    from dcent_toolbox.tui.tools import list_tools

    names = {spec.name for spec in list_tools()}
    assert "ssh-enabler-wizard" in names


def test_ssh_enabler_wizard_spec_shape():
    from dcent_toolbox.tui.tools import list_tools

    spec = next(s for s in list_tools() if s.name == "ssh-enabler-wizard")
    assert spec.category == "exploit"
    assert spec.risk == "destructive"
    assert spec.requires_target is True
    # CLI unlock ToolSpec stays unchanged + still present.
    names = {s.name for s in list_tools()}
    assert "unlock" in names


@pytest.mark.asyncio
async def test_ssh_enabler_wizard_marker_handler_returns_local_artifact_only():
    """Headless run_tool('ssh-enabler-wizard', ...) returns a marker, not an exploit."""
    from dcent_toolbox.tui.tools import run_tool

    result = await run_tool("ssh-enabler-wizard", ["10.0.0.1"], {})
    assert result.ok is True
    # The wizard's marker handler must NOT pretend a target was contacted.
    assert result.proof_scope == "not_target_contacted"
    assert result.proof_ladder_state == "local_artifact_only"
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# CLI unchanged contract — `dcent unlock --method` still accepts the 5 ids
# ---------------------------------------------------------------------------


def test_cli_unlock_still_accepts_all_legacy_methods():
    """The wizard MUST NOT regress the CLI surface.

    ``dcent unlock --method`` must keep accepting every choice it had
    before this wave. The wizard surfaces a slightly different 5-row
    view (VNish + api_enabler instead of config-restore/ping) — that's
    a visualisation choice, not a CLI-API change.
    """
    import argparse

    from dcent_toolbox.cli.commands.unlock import register

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    register(sub)
    # Build the unlock subparser via dest='command' isn't set — directly query.
    unlock_parser = sub.choices["unlock"]
    method_action = next(
        a for a in unlock_parser._actions if "--method" in a.option_strings
    )
    assert set(method_action.choices) >= {
        "auto",
        "pre-july",
        "july2019",
        "config-restore",
        "ping",
        "hostname",
    }
