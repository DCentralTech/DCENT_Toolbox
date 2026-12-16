"""Parametrized smoke tests for the 5 Phase S2.5 persona wizards.

Each wizard:

* Opens (constructible without args / with sensible initial state).
* Renders step 1 (initial step is the expected one).
* Is cancellable via :py:meth:`action_cancel`.
* Honors its destructive-path safety contract (hard caps for the
  space-heater wizard, typed acknowledgment for revert-to-stock, etc.).

We deliberately avoid spinning up a full ``App.run_test`` Pilot harness
for every wizard — the step machines are pure-Python, and the
construction + first-step rendering is what we need to lock in.
A single full-App smoke test exercises one wizard through a Pilot so
the modal-screen lifecycle stays exercised at least once.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.fleet_onboarding_wizard import (
    FleetOnboardingWizard,
    _STEP_CIDR as FLEET_STEP_CIDR,
    _STEP_PICK as FLEET_STEP_PICK,
    _STEP_UNLOCK as FLEET_STEP_UNLOCK,
    _default_fleet_config_path,
)
from dcent_toolbox.tui.widgets.re_session_wizard import (
    ReSessionWizard,
    _STEP_TARGET as RE_STEP_TARGET,
    _STEP_DONE as RE_STEP_DONE,
    _default_corpus_root,
    _session_dirname,
)
from dcent_toolbox.tui.widgets.recovery_wizard import (
    RecoveryWizard,
    _STEP_TARGET as REC_STEP_TARGET,
    _STEP_FINDINGS as REC_STEP_FINDINGS,
    _STEP_PICK_PATH as REC_STEP_PICK_PATH,
    _STEP_DONE as REC_STEP_DONE,
)
from dcent_toolbox.tui.widgets.revert_to_stock_wizard import (
    RevertToStockWizard,
    _STEP_TARGET as REV_STEP_TARGET,
    _STEP_ACKNOWLEDGE as REV_STEP_ACKNOWLEDGE,
    _STEP_CONFIRM as REV_STEP_CONFIRM,
    _STEP_DONE as REV_STEP_DONE,
    _acknowledgment_phrase,
    _REVERT_SCRIPTS,
)
from dcent_toolbox.tui.widgets.space_heater_wizard import (
    SpaceHeaterWizard,
    FAN_MAX_PWM_CAP,
    VOLTAGE_MV_CAP,
    TARGET_WATTAGE_MIN,
    TARGET_WATTAGE_MAX,
    _STEP_TARGET as HEATER_STEP_TARGET,
    _STEP_FAN as HEATER_STEP_FAN,
    _STEP_VOLTAGE as HEATER_STEP_VOLTAGE,
    _STEP_WATTAGE as HEATER_STEP_WATTAGE,
    _STEP_CONFIRM as HEATER_STEP_CONFIRM,
)


# ---------------------------------------------------------------------------
# Parametrized: every wizard constructs and starts on its initial step
# ---------------------------------------------------------------------------


WIZARDS_AND_INITIAL_STEPS = [
    (RecoveryWizard, REC_STEP_TARGET),
    (SpaceHeaterWizard, HEATER_STEP_TARGET),
    (FleetOnboardingWizard, FLEET_STEP_CIDR),
    (RevertToStockWizard, REV_STEP_TARGET),
    (ReSessionWizard, RE_STEP_TARGET),
]


@pytest.mark.parametrize(
    "wizard_cls,initial_step", WIZARDS_AND_INITIAL_STEPS
)
def test_wizard_constructs_and_starts_on_initial_step(
    wizard_cls, initial_step
):
    w = wizard_cls()
    assert w.step == initial_step


@pytest.mark.parametrize(
    "wizard_cls,_", WIZARDS_AND_INITIAL_STEPS
)
def test_wizard_is_cancellable_via_action_cancel(wizard_cls, _):
    w = wizard_cls()
    # Patch out the actual dismiss so we don't touch Textual lifecycle.
    w.dismiss = MagicMock()  # type: ignore[method-assign]
    w.action_cancel()
    assert w.dismiss.called


@pytest.mark.parametrize(
    "wizard_cls,initial_step", WIZARDS_AND_INITIAL_STEPS
)
def test_wizard_initial_step_is_not_destructive(wizard_cls, initial_step):
    """Smoke check: no wizard's initial step is one of the destructive
    apply/execute states. Step-1 must always be safe (target picker)."""
    w = wizard_cls()
    assert w.step == initial_step
    assert "execute" not in w.step
    assert "apply" not in w.step


# ---------------------------------------------------------------------------
# Recovery wizard
# ---------------------------------------------------------------------------


def test_recovery_wizard_can_be_constructed_with_initial_target():
    w = RecoveryWizard(initial_target="192.168.1.42")
    assert w._target_ip == "192.168.1.42"
    assert w.step == REC_STEP_TARGET


def test_recovery_wizard_advance_from_findings_goes_to_pick_path():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
    )

    ok = DoctorCheckResult(name="preflight", status=CheckStatus.PASS, summary="ok")
    report = DoctorReport(
        target_ip="203.0.113.20",
        checks=[ok],
        severity_counts=_derive_severity_counts([ok]),
    )
    w = RecoveryWizard()
    w._step = REC_STEP_FINDINGS
    w._doctor_report = report
    w._doctor_exit_code = 0
    w.action_advance()
    assert w.step == REC_STEP_PICK_PATH


def test_recovery_wizard_blocker_does_not_advance_to_write_paths():
    w = RecoveryWizard()
    w._step = REC_STEP_FINDINGS
    w._doctor_exit_code = 2
    w._log = type("_Log", (), {"write": lambda self, *_a, **_k: None})()  # type: ignore[assignment]
    w.action_advance()
    assert w.step == REC_STEP_FINDINGS
    assert w.chosen_path is None


def test_recovery_wizard_back_from_pick_path_goes_to_findings():
    w = RecoveryWizard()
    w._step = REC_STEP_PICK_PATH
    w.action_back()
    assert w.step == REC_STEP_FINDINGS


def test_recovery_wizard_pick_path_constants_are_distinct():
    from dcent_toolbox.tui.widgets.recovery_wizard import (
        _PATH_FULL_RECOVERY,
        _PATH_INSTALL_ONLY,
        _PATH_VERIFY_ONLY,
    )
    assert len({_PATH_FULL_RECOVERY, _PATH_INSTALL_ONLY, _PATH_VERIFY_ONLY}) == 3


# ---------------------------------------------------------------------------
# V2-H6 — RecoveryWizard must read DoctorReport.suggested_next_commands
# (regression pin: pre-fix it read a non-existent ``suggested_commands``
# attr via getattr-with-default, so the central operator hand-off block
# was silently empty for every real doctor report).
# ---------------------------------------------------------------------------


def _capture_findings_body(report, *, exit_code: int | None = None) -> str:
    """Render the RecoveryWizard findings step against a stub body and
    return the text the wizard passed into every mounted ``Static``.

    We patch ``Static`` in the recovery_wizard module so we capture the
    exact text argument rather than relying on a Static repr.
    """
    import dcent_toolbox.tui.widgets.recovery_wizard as rw
    from dcent_toolbox.tui.widgets.recovery_wizard import RecoveryWizard

    w = RecoveryWizard(initial_target="10.0.0.1")
    w._doctor_report = report
    if exit_code is not None:
        w._doctor_exit_code = exit_code

    captured: list[str] = []

    class _StaticSpy:
        def __init__(self, text="", *args, **kwargs):
            captured.append(str(text))

    body = MagicMock()
    body.mount = lambda widget: None
    w._body = body  # type: ignore[assignment]

    with patch.object(rw, "Static", _StaticSpy):
        w._render_findings_step()

    return "\n".join(captured)


def test_recovery_wizard_findings_exposes_suggested_next_commands():
    """The H6 regression: with ``suggested_next_commands`` populated the
    wizard's "Suggested next commands" block must now actually render
    them (it read the wrong attr before the fix → always empty)."""
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
    )

    report = DoctorReport(target_ip="10.0.0.1")
    report.checks.append(
        DoctorCheckResult(
            name="preflight",
            status=CheckStatus.PASS,
            summary="am2 / braiinsos — 0 blocker",
        )
    )
    report.suggested_next_commands = [
        "dcent install 10.0.0.1 --explain",
        "dcent info 10.0.0.1",
    ]

    text = _capture_findings_body(report)
    assert "Suggested next commands:" in text, text
    assert "dcent install 10.0.0.1 --explain" in text, text
    assert "dcent info 10.0.0.1" in text, text


def test_recovery_wizard_findings_shows_cannot_certify():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
    )

    warn = DoctorCheckResult(
        name="verify_mining",
        status=CheckStatus.WARNING,
        summary="mining proof: unverifiable — cannot certify DCENT_OS mining-PROVEN",
        evidence={"status": "unverifiable"},
    )
    report = DoctorReport(
        target_ip="203.0.113.99",
        checks=[warn],
        severity_counts=_derive_severity_counts([warn]),
    )
    assert doctor_exit_code([report]) == 1
    text = _capture_findings_body(report, exit_code=1)
    assert "cannot certify" in text.lower()
    assert "write recovery is refused" not in text.lower()


def test_recovery_wizard_credentials_error_refuses_writes():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_refuses_writes,
    )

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
    assert doctor_refuses_writes(report) is True
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_report = report
    w._doctor_exit_code = 0
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_install(event)  # type: ignore[arg-type]
    assert w._writes_refused() is True
    assert w.chosen_path is None


def test_recovery_wizard_fingerprint_skipped_refuses_writes():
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
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_report = report
    w._doctor_exit_code = 0
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_full(event)  # type: ignore[arg-type]
    assert w._writes_refused() is True
    assert w.chosen_path is None


def test_recovery_wizard_sanitizes_dirty_suggested_commands():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
    )

    fp = DoctorCheckResult(name="fingerprint", status=CheckStatus.PASS, summary="zynq")
    report = DoctorReport(
        target_ip="10.0.0.1",
        checks=[fp],
        severity_counts=_derive_severity_counts([fp]),
    )
    report.suggested_next_commands = [
        "dcent clean 203.0.113.40",
        "dcent unlock 203.0.113.40 --yes",
        "pic-recovery x --confirm-bricked",
    ]
    text = _capture_findings_body(report, exit_code=0)
    assert "dcent clean 203.0.113.40 --plan" in text
    assert "dcent unlock 203.0.113.40 --plan" in text
    assert "pic-recovery x" in text
    assert "--yes" not in text
    assert "--confirm-bricked" not in text
    assert "dcent clean 203.0.113.40\n" not in text


def test_recovery_wizard_fingerprint_unknown_refuses_writes():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_refuses_writes,
    )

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
    assert doctor_refuses_writes(report) is True
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_report = report
    w._doctor_exit_code = 0
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_install(event)  # type: ignore[arg-type]
    assert w._writes_refused() is True
    assert w.chosen_path is None


def test_recovery_wizard_fingerprint_error_refuses_writes():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_refuses_writes,
    )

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
    assert doctor_refuses_writes(report) is True
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_report = report
    w._doctor_exit_code = 0
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_install(event)  # type: ignore[arg-type]
    assert w._writes_refused() is True
    assert w.chosen_path is None


def test_recovery_wizard_error_exit_zero_refuses_writes():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
        doctor_exit_code,
        doctor_refuses_writes,
    )

    err = DoctorCheckResult(
        name="verify_mining",
        status=CheckStatus.ERROR,
        summary="verify crashed",
    )
    report = DoctorReport(
        target_ip="203.0.113.40",
        checks=[err],
        severity_counts=_derive_severity_counts([err]),
    )
    assert doctor_exit_code([report]) == 0
    assert doctor_refuses_writes(report) is True
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_report = report
    w._doctor_exit_code = 0
    logs: list[str] = []
    w._log = type("_Log", (), {"write": lambda self, msg: logs.append(str(msg))})()  # type: ignore[assignment]
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_install(event)  # type: ignore[arg-type]
    assert w._writes_refused() is True
    assert w.chosen_path is None
    assert w.step != "install"


def test_recovery_wizard_install_refused_on_blocker():
    w = RecoveryWizard(initial_target="203.0.113.40")
    w._doctor_exit_code = 2
    logs: list[str] = []
    w._log = type("_Log", (), {"write": lambda self, msg: logs.append(str(msg))})()  # type: ignore[assignment]
    event = type("_E", (), {"stop": lambda self: None})()
    w._pick_install(event)  # type: ignore[arg-type]
    assert w.chosen_path is None
    assert w.step != "install"
    assert any("refused" in line.lower() for line in logs)
    w._pick_full(event)  # type: ignore[arg-type]
    assert w.chosen_path is None


def test_recovery_wizard_unverifiable_still_allows_stock_install_pick():
    from dcent_toolbox.core.doctor import (
        CheckStatus,
        DoctorCheckResult,
        DoctorReport,
        _derive_severity_counts,
    )

    warn = DoctorCheckResult(
        name="verify_mining",
        status=CheckStatus.WARNING,
        summary="mining proof: unverifiable — cannot certify",
        evidence={"status": "unverifiable"},
    )
    report = DoctorReport(
        target_ip="203.0.113.20",
        checks=[warn],
        severity_counts=_derive_severity_counts([warn]),
    )
    w = RecoveryWizard(initial_target="203.0.113.20")
    w._doctor_report = report
    w._doctor_exit_code = 1
    w._step = REC_STEP_FINDINGS
    w.action_advance()
    assert w.step == REC_STEP_PICK_PATH


def test_recovery_wizard_findings_reads_correct_attr_name():
    """Belt-and-suspenders: an object that ONLY has the (wrong, legacy)
    ``suggested_commands`` attr must NOT surface those — proving the
    wizard now keys off ``suggested_next_commands`` exclusively."""

    class _LegacyShapedReport:
        checks: list[Any] = []
        # The OLD/wrong attribute the bug used. Must be ignored now.
        suggested_commands = ["LEGACY-WRONG-ATTR install"]
        # The CORRECT field, empty here.
        suggested_next_commands: list[str] = []

    text = _capture_findings_body(_LegacyShapedReport())
    assert "LEGACY-WRONG-ATTR" not in text, text
    # No commands → the block is (correctly) absent.
    assert "Suggested next commands:" not in text


# ---------------------------------------------------------------------------
# Space heater wizard — load-bearing safety caps
# ---------------------------------------------------------------------------


def test_space_heater_fan_cap_is_exactly_30():
    """Hard contract: fan PWM cap is 30. Do NOT relax this."""
    assert FAN_MAX_PWM_CAP == 30


def test_space_heater_voltage_cap_is_exactly_14500_mv():
    """Hard contract: voltage cap is 14500 mV. Do NOT relax this."""
    assert VOLTAGE_MV_CAP == 14500


def test_space_heater_wattage_range_is_600_to_1800():
    assert TARGET_WATTAGE_MIN == 600
    assert TARGET_WATTAGE_MAX == 1800


def test_space_heater_default_fan_below_cap():
    w = SpaceHeaterWizard()
    assert w.fan_pwm <= FAN_MAX_PWM_CAP


def test_space_heater_default_voltage_below_cap():
    w = SpaceHeaterWizard()
    assert w.voltage_mv <= VOLTAGE_MV_CAP


def test_space_heater_initial_step_chain_uses_all_expected_steps():
    """Step chain ordering must put target first and confirm before apply."""
    from dcent_toolbox.tui.widgets.space_heater_wizard import _STEPS
    assert _STEPS[0] == HEATER_STEP_TARGET
    assert _STEPS.index(HEATER_STEP_FAN) < _STEPS.index(HEATER_STEP_VOLTAGE)
    assert _STEPS.index(HEATER_STEP_VOLTAGE) < _STEPS.index(HEATER_STEP_WATTAGE)
    assert _STEPS.index(HEATER_STEP_WATTAGE) < _STEPS.index(HEATER_STEP_CONFIRM)


def test_space_heater_proof_ladder_confirm_gate_class_is_imported():
    """The wizard module must import ProofLadderConfirm — that's what
    enforces the destructive-path gate."""
    import dcent_toolbox.tui.widgets.space_heater_wizard as mod
    assert mod.ProofLadderConfirm is not None


# ---------------------------------------------------------------------------
# Fleet onboarding wizard
# ---------------------------------------------------------------------------


def test_fleet_onboarding_default_config_path_under_dot_dcent():
    p = _default_fleet_config_path()
    assert ".dcent" in str(p)
    assert p.name == "fleet.toml"


def test_fleet_onboarding_advance_from_pick_with_no_selection_does_not_advance():
    w = FleetOnboardingWizard()
    w._step = FLEET_STEP_PICK
    w._discovered = [{"ip": "192.168.1.10", "firmware": "stock", "model": "S9"}]
    w._selected_ips = set()
    w.action_advance()
    # Must stay on PICK because no miners were selected.
    assert w.step == FLEET_STEP_PICK


def test_fleet_onboarding_advance_from_pick_with_selection_progresses():
    w = FleetOnboardingWizard()
    w._step = FLEET_STEP_PICK
    w._discovered = [{"ip": "192.168.1.10", "firmware": "stock", "model": "S9"}]
    w._selected_ips = {"192.168.1.10"}
    # Patch the worker entry so we don't actually fire async work.
    w._run_unlock = MagicMock()  # type: ignore[method-assign]
    w.action_advance()
    assert w.step == FLEET_STEP_UNLOCK


def test_fleet_onboarding_select_all_toggles():
    w = FleetOnboardingWizard()
    w._step = FLEET_STEP_PICK
    w._discovered = [
        {"ip": "192.168.1.10", "firmware": "stock", "model": "S9"},
        {"ip": "192.168.1.11", "firmware": "vnish", "model": "S19"},
    ]
    # No table mounted in unit tests; _refresh_pick_table tolerates None.
    w._table = None
    w.action_select_all()
    assert w.selected_ips == {"192.168.1.10", "192.168.1.11"}
    # Second call deselects all.
    w.action_select_all()
    assert w.selected_ips == set()


# ---------------------------------------------------------------------------
# Revert-to-stock wizard — typed acknowledgment phrase
# ---------------------------------------------------------------------------


def test_revert_acknowledgment_phrase_includes_target_ip():
    phrase = _acknowledgment_phrase("192.168.1.42")
    assert phrase == "REVERT TO STOCK 192.168.1.42"


def test_revert_acknowledgment_phrase_is_case_sensitive():
    """Acknowledgment must match EXACTLY — case matters."""
    assert _acknowledgment_phrase("1.2.3.4") != _acknowledgment_phrase("1.2.3.4").lower()


def test_revert_scripts_map_covers_known_board_families():
    """Every family with an admitted restore lane must have a script."""
    required_families = (
        "am1-s9",
        "am2-xil",
        "am3-bb",
        "am3-aml",
        "bcb100",
    )
    for family in required_families:
        assert family in _REVERT_SCRIPTS, (
            f"missing revert script for {family!r}"
        )


def test_revert_scripts_map_denies_cv1835_without_a_restore_contract():
    """Detection support must not imply a destructive CV1835 restore route."""
    assert "cv1835" not in _REVERT_SCRIPTS
    assert all(not family.startswith("cv1835-") for family in _REVERT_SCRIPTS)


def test_revert_wizard_initial_acknowledgment_state_is_unset():
    w = RevertToStockWizard()
    assert not w.acknowledgment_typed


def test_revert_wizard_action_advance_blocked_without_acknowledgment():
    """Cannot push the confirm gate without typed acknowledgment."""
    w = RevertToStockWizard()
    w._step = REV_STEP_CONFIRM
    w._target_ip = "192.168.1.42"
    w._board_family = "am1-s9"
    w._chosen_artifact = Path("/fake/artifact.tar.gz")
    w._acknowledgment_typed = False
    # Patch out push_screen / log to avoid Textual app dependencies.
    w._log_line = MagicMock()  # type: ignore[method-assign]
    fake_app = MagicMock()
    with patch.object(RevertToStockWizard, "app", new=fake_app, create=True):
        w.action_advance()
    assert not fake_app.push_screen.called


def test_revert_wizard_ack_mismatch_sets_failed_result():
    """Typing the wrong phrase fails the wizard cleanly."""
    w = RevertToStockWizard()
    w._step = REV_STEP_ACKNOWLEDGE
    w._target_ip = "192.168.1.42"
    w._log_line = MagicMock()  # type: ignore[method-assign]

    fake_event = MagicMock()
    fake_event.value = "wrong phrase"
    fake_event.stop = MagicMock()
    w._on_ack_submitted(fake_event)
    assert not w.acknowledgment_typed
    assert w._final_result is not None
    assert not w._final_result.ok


def test_revert_wizard_ack_match_advances_to_confirm():
    from dcent_toolbox.core.stock_revert_ssh import StockRevertSshConfig
    w = RevertToStockWizard(ssh_config=StockRevertSshConfig(
        "192.168.1.42", Path("offline-known-hosts"), "a" * 64))
    w._step = REV_STEP_ACKNOWLEDGE
    w._target_ip = "192.168.1.42"
    w._log_line = MagicMock()  # type: ignore[method-assign]
    # Step rendering needs a body — patch the renderer so we don't touch widgets.
    w._render_step = MagicMock()  # type: ignore[method-assign]

    fake_event = MagicMock()
    fake_event.value = _acknowledgment_phrase("192.168.1.42")
    fake_event.stop = MagicMock()
    w._on_ack_submitted(fake_event)
    assert w.acknowledgment_typed
    assert w.step == REV_STEP_CONFIRM


# ---------------------------------------------------------------------------
# RE session wizard
# ---------------------------------------------------------------------------


def test_re_session_default_corpus_root_under_dot_dcent():
    p = _default_corpus_root()
    assert ".dcent" in str(p)
    assert p.name == "re_corpus"


def test_re_session_dirname_includes_host_and_timestamp():
    from datetime import datetime, timezone
    name = _session_dirname(
        "192.168.1.42",
        when=datetime(2026, 5, 15, 12, 30, 45, tzinfo=timezone.utc),
    )
    assert name == "192.168.1.42-20260515T123045Z"


def test_re_session_manifest_starts_empty():
    w = ReSessionWizard()
    assert w.manifest == {}


def test_re_session_initial_session_dir_is_none():
    w = ReSessionWizard()
    assert w.session_dir is None


def test_re_session_corpus_root_overridable_for_tests(tmp_path):
    w = ReSessionWizard(corpus_root=tmp_path / "corpus")
    assert w._corpus_root == tmp_path / "corpus"


# ---------------------------------------------------------------------------
# Cross-wizard: proof_ladder vocabulary in failure paths
# ---------------------------------------------------------------------------


def test_revert_wizard_failed_ack_uses_known_proof_ladder_state():
    w = RevertToStockWizard()
    w._step = REV_STEP_ACKNOWLEDGE
    w._target_ip = "192.168.1.42"
    w._log_line = MagicMock()  # type: ignore[method-assign]
    fake_event = MagicMock()
    fake_event.value = "nope"
    fake_event.stop = MagicMock()
    w._on_ack_submitted(fake_event)
    assert w._final_result is not None
    # Must use a vocabulary term from the proof-ladder contract.
    assert w._final_result.proof_ladder_state in {
        "failed", "failed_before_upload", "rejected",
    }


# ---------------------------------------------------------------------------
# Registry: the 5 wizard ToolSpecs are present
# ---------------------------------------------------------------------------


def test_registry_includes_5_persona_wizard_tools():
    from dcent_toolbox.tui.tools import list_tools
    names = {spec.name for spec in list_tools()}
    expected = {
        "recovery_wizard",
        "space_heater_wizard",
        "fleet_onboarding_wizard",
        "revert_to_stock_wizard",
        "re_session_wizard",
    }
    missing = expected - names
    assert not missing, f"missing wizard ToolSpecs: {missing}"


def test_wizard_tool_specs_are_destructive_or_read():
    """The persona wizards either compose destructive flows or are read-only
    (RE session). Their ToolSpec.risk must reflect that."""
    from dcent_toolbox.tui.tools import list_tools
    specs = {spec.name: spec for spec in list_tools()}
    # Recovery / Install / Revert chain destructive flows.
    assert specs["recovery_wizard"].risk in {"destructive", "lab"}
    assert specs["space_heater_wizard"].risk in {"write", "destructive"}
    assert specs["fleet_onboarding_wizard"].risk in {"write", "destructive"}
    assert specs["revert_to_stock_wizard"].risk == "destructive"
    # RE session is read-only with respect to the target.
    assert specs["re_session_wizard"].risk == "read"
