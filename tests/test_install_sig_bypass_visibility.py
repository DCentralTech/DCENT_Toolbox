"""PR-018-FU1 — stock-rail signature-bypass *visibility* wiring.

PR-018 (commit ``694875f9``) shipped the host-side, ``device_contact:
none`` ``preflight.sig_bypass_matrix.classify_sig_bypass`` matrix as
pure data with ZERO planner/preflight consumers — the ``dcent install``
stock rail was still flying blind into the trial-and-error
``build_signature_bypass`` → ``build_july2019_bypass`` sequence in
``cli/commands/unlock.py``.

PR-018-FU1 wires the classifier into the install preflight as a
**REPORT-ONLY** additive gate so the operator sees, BEFORE any attempt,
which bypass method (if any) the detected ``(model, firmware_version)``
resolves to.

The load-bearing safety contract these tests pin:

  * the classifier IS consulted in the install preflight (no longer
    blind);
  * BYPASSABLE / CONDITIONALLY_BYPASSABLE surface *informationally*
    (Severity.INFO — "method X applicable");
  * NOT_BYPASSABLE / UNKNOWN make the plan MORE conservative (a
    Severity.WARNING verify-first / needs-hardware caution) and NEVER
    a Severity.BLOCKER, NEVER ``plan.blockers``, NEVER an auto-attempt;
  * NOT_WEB_SIGNATURE_RAIL is purely informational (the planner's route
    registry already routes BB/AML/CV elsewhere);
  * the report-only gate does NOT alter ``plan.blockers`` /
    ``plan.planner_outcome`` / the proof-ladder state / the ``--yes``
    confirmation / the dry-run vocabulary — i.e. NO destructive gate
    behavior changes.

No new proof-ladder vocabulary is introduced; the report uses the
existing ``Severity`` enum only.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import InstallPlan, _sig_bypass_decision_to_dict
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import (
    MinerState,
    Severity,
    check_sig_bypass_visibility,
)
from dcent_toolbox.preflight.sig_bypass_matrix import (
    BypassVerdict,
    classify_sig_bypass,
)


# ---------------------------------------------------------------------------
# Helper-level: verdict → Severity mapping + the report-only invariant
# ---------------------------------------------------------------------------


def test_classifier_is_consulted_pre_jul_2019_is_informational():
    """A pre-July-2019 S9 resolves BYPASSABLE → an INFO 'method applicable'
    finding citing the primary CGI-overwrite method (no blocker)."""
    state = MinerState(model="Antminer S9", firmware_version="Tue May 14 11:00:00 CST 2019")
    checks = check_sig_bypass_visibility(state, "am1")
    assert len(checks) == 1
    chk = checks[0]
    assert chk.severity == Severity.INFO
    assert "method applicable" in chk.label.lower()
    # Names the resolved method so the operator isn't blind.
    assert "cgi_overwrite" in chk.detail
    # Explicitly states no auto-attempt happens from preflight.
    assert "auto-attempt" in chk.detail or "auto-attempted" in chk.detail
    assert "Cite:" in chk.detail


def test_jul31_exact_bypassable_runme_proven_is_informational():
    # 2026-06-02: Jul-31 build is now PROVEN bypassable via the runme patcher
    # (signature.exe payload decrypted). Still surfaced INFO-only — preflight
    # never auto-attempts a bypass.
    state = MinerState(
        model="Antminer S17",
        firmware_version="Wed Jul 31 16:18:27 CST 2019",
    )
    checks = check_sig_bypass_visibility(state, "am2")
    assert len(checks) == 1
    assert checks[0].severity == Severity.INFO
    assert "runme_patcher" in checks[0].detail


def test_post_jul_2019_not_bypassable_is_conservative_warning_not_blocker():
    """NOT_BYPASSABLE → a WARNING (verify-first), NEVER a BLOCKER."""
    state = MinerState(model="Antminer S9", firmware_version="Thu Aug 15 10:00:00 CST 2019")
    checks = check_sig_bypass_visibility(state, "am1")
    assert len(checks) == 1
    chk = checks[0]
    assert chk.severity == Severity.WARNING
    assert chk.severity != Severity.BLOCKER
    assert "NOT bypassable" in chk.label
    # The verdict makes the plan MORE conservative, never less.
    assert "verify-first" in chk.detail.lower()
    # It explicitly does NOT silently auto-proceed.
    assert "proof-pending" in chk.detail.lower()


def test_unknown_fw_is_confirmation_required_class_caution_not_blocker():
    """UNKNOWN → a WARNING caution (do NOT 'try anyway silently'),
    never a BLOCKER, never optimistic."""
    state = MinerState(model="Antminer S9", firmware_version="")
    checks = check_sig_bypass_visibility(state, "am1")
    assert len(checks) == 1
    chk = checks[0]
    assert chk.severity == Severity.WARNING
    assert chk.severity != Severity.BLOCKER
    assert "UNKNOWN" in chk.label
    assert "do not assume" in chk.detail.lower()


def test_beaglebone_amlogic_are_not_web_sig_rail_informational():
    """BB/AML resolve NOT_WEB_SIGNATURE_RAIL → INFO (route registry
    handles them; not a block, not a bypass attempt)."""
    for fam in ("am3-bb", "amlogic"):
        checks = check_sig_bypass_visibility(
            MinerState(model="Antminer S19j Pro", firmware_version="x"), fam
        )
        assert len(checks) == 1
        assert checks[0].severity == Severity.INFO
        assert "not the applicable rail" in checks[0].label.lower()
        assert checks[0].severity != Severity.BLOCKER


@pytest.mark.parametrize(
    "fam,fw",
    [
        ("am1", "Tue May 14 11:00:00 CST 2019"),   # BYPASSABLE
        ("am2", "Wed Jul 31 16:18:27 CST 2019"),   # CONDITIONALLY
        ("am1", "Thu Aug 15 10:00:00 CST 2019"),   # NOT_BYPASSABLE
        ("am1", ""),                               # UNKNOWN
        ("am3-bb", "x"),                           # NOT_WEB_SIGNATURE_RAIL
        ("amlogic", "x"),                          # NOT_WEB_SIGNATURE_RAIL
        ("cv1835", "x"),                           # NOT_BYPASSABLE
        ("zynq-unknown", ""),                      # UNKNOWN (no hint)
        ("", ""),                                  # no family hint at all
    ],
)
def test_report_only_never_returns_a_blocker(fam, fw):
    """The single load-bearing invariant: this gate is REPORT-ONLY.
    No input combination may ever produce a Severity.BLOCKER (a BLOCKER
    would feed plan.blockers → flip is_blocked → change the proof-ladder
    state / destructive gate set)."""
    checks = check_sig_bypass_visibility(
        MinerState(model="Antminer S9", firmware_version=fw), fam
    )
    assert len(checks) == 1
    assert checks[0].severity in (Severity.INFO, Severity.WARNING)
    assert checks[0].severity != Severity.BLOCKER


# ---------------------------------------------------------------------------
# Serialization: decision attached to the machine-readable plan
# ---------------------------------------------------------------------------


def test_plan_sig_bypass_decision_defaults_none_and_serializes_null():
    plan = InstallPlan(miner=Miner(ip="10.0.0.9"), method=None, source_firmware="stock")
    assert plan.sig_bypass_decision is None
    d = plan.to_dict()
    assert "sig_bypass" in d
    assert d["sig_bypass"] is None


def test_plan_sig_bypass_decision_serializes_when_attached():
    plan = InstallPlan(miner=Miner(ip="10.0.0.9"), method=None, source_firmware="stock")
    plan.sig_bypass_decision = classify_sig_bypass(
        "Antminer S9", "Tue May 14 11:00:00 CST 2019", explicit_board_class="zynq"
    )
    payload = plan.to_dict()["sig_bypass"]
    assert payload is not None
    assert payload["verdict"] == BypassVerdict.BYPASSABLE.value
    assert payload["primary_method"] == "cgi_overwrite"
    assert payload["fallback_methods"] == ["runme_patcher"]
    assert payload["citation"]  # traceable to the matrix doc


def test_sig_bypass_decision_to_dict_none_passthrough():
    assert _sig_bypass_decision_to_dict(None) is None


# ---------------------------------------------------------------------------
# End-to-end: classifier consulted in the install plan flow, and the
# report-only gate does NOT change the fail-closed vocabulary.
# ---------------------------------------------------------------------------


def _make_install_args(**overrides):
    import argparse

    args = argparse.Namespace(
        targets=[],
        firmware=None,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        source="auto",
        skip_backup=False,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=5.0,
        dry_run=True,
        install_concurrency=1,
        braiins_package=None,
        accept_degraded_hardware=False,
        accept_retired_target=False,
        accept_vendor_warnings=False,
        audit_live=False,
        circuit_profile=None,
        circuit_volts=None,
        circuit_amps=None,
        circuit_derate=None,
        accept_breaker_risk=False,
        accept_sku_psu_mismatch=False,
        psu_config=None,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        accept_am2_persistent_beta=False,
        accept_cv1835_emmc_lab=False,
        accept_bcb100_passthrough_lab=False,
        accept_vnish_aml_rootfs_window=False,
        accept_unsigned_package_lab_only=False,
        list_routes=False,
        explain=None,
        route=None,
        explain_only=False,
        password=None,
        yes=False,
        output_format="json",
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def _stock_plan(miner: Miner) -> InstallPlan:
    """A minimal not-blocked stock plan carrying a MinerState so the
    report-only gate exercises the GATHER_STATE-present branch."""
    plan = InstallPlan(miner=miner, method=None, source_firmware="stock")
    plan.board_family = "am1"
    plan.board_target = "am1-s9"
    plan.source_firmware = "stock"
    plan.planner_outcome = "evidence-gap"
    plan.route_id = "stock-am1-s9-evidence-gap"
    plan.available_capabilities = ["auth-ssh", "root-ssh"]
    plan.miner_state = MinerState(
        model="Antminer S9",
        firmware_version="Tue May 14 11:00:00 CST 2019",
    )
    return plan


def test_install_plan_flow_consults_classifier_and_attaches_decision(monkeypatch):
    """The dry-run/plan path runs the report-only sig-bypass gate:
    the decision is attached to the plan and surfaced in JSON output."""

    async def _fake_detect(miner, password=None):
        miner.firmware = install_command.FirmwareType.STOCK_BITMAIN
        miner.model = "Antminer S9"
        return miner

    async def _fake_plan(miner, package=None, password="", **kwargs):
        return _stock_plan(miner)

    monkeypatch.setattr(install_command, "detect_firmware", _fake_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fake_plan)

    captured: dict = {}
    real_check = install_command.check_sig_bypass_visibility

    def _spy(state, board_family):
        captured["called"] = True
        captured["model"] = getattr(state, "model", "")
        return real_check(state, board_family)

    monkeypatch.setattr(install_command, "check_sig_bypass_visibility", _spy)

    args = _make_install_args(targets=["192.168.1.50"], dry_run=True)
    install_command.run(args)

    # The classifier was consulted in the install preflight (no longer blind).
    assert captured.get("called") is True
    assert captured.get("model") == "Antminer S9"


def test_report_only_gate_does_not_add_blockers_or_flip_proof_ladder(monkeypatch):
    """Load-bearing: running the report-only gate must NOT add to
    plan.blockers, must NOT flip is_blocked, must NOT change
    planner_outcome / the proof-ladder state. We capture the plan after
    the full plan flow and assert the gate added only INFO/WARNING
    checks (never a blocker)."""

    captured_plans: list[InstallPlan] = []

    async def _fake_detect(miner, password=None):
        miner.firmware = install_command.FirmwareType.STOCK_BITMAIN
        miner.model = "Antminer S9"
        return miner

    async def _fake_plan(miner, package=None, password="", **kwargs):
        p = _stock_plan(miner)
        # Post-July-2019 ⇒ NOT_BYPASSABLE ⇒ the most conservative verdict.
        p.miner_state = MinerState(
            model="Antminer S9",
            firmware_version="Thu Aug 15 10:00:00 CST 2019",
        )
        captured_plans.append(p)
        return p

    monkeypatch.setattr(install_command, "detect_firmware", _fake_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fake_plan)

    args = _make_install_args(targets=["192.168.1.51"], dry_run=True)
    install_command.run(args)

    assert captured_plans, "plan flow did not run"
    plan = captured_plans[0]

    # The conservative NOT_BYPASSABLE verdict surfaces as a WARNING in
    # plan.checks — but NEVER a BLOCKER and NEVER a plan.blocker.
    sig_checks = [
        c for c in plan.checks
        if "signature bypass" in c.label.lower()
    ]
    assert sig_checks, "report-only sig-bypass check was not appended"
    assert all(c.severity != Severity.BLOCKER for c in sig_checks)
    assert not any(
        "signature bypass" in b.lower() for b in plan.blockers
    ), "report-only gate must NEVER feed plan.blockers"
    # The conservative verdict did NOT flip the plan to blocked, nor
    # did it touch planner_outcome (proof-ladder is derived from these).
    assert plan.is_blocked is False
    assert plan.planner_outcome == "evidence-gap"
    # The decision is attached for machine-readable consumers.
    assert plan.sig_bypass_decision is not None
    assert plan.to_dict()["sig_bypass"]["verdict"] == BypassVerdict.NOT_BYPASSABLE.value


def test_dry_run_json_vocabulary_unchanged_by_report_only_gate(monkeypatch, capsys):
    """The fail-closed proof-ladder vocabulary in the JSON dry-run
    envelope is untouched by the additive report-only gate."""

    async def _fake_detect(miner, password=None):
        miner.firmware = install_command.FirmwareType.STOCK_BITMAIN
        miner.model = "Antminer S9"
        return miner

    async def _fake_plan(miner, package=None, password="", **kwargs):
        return _stock_plan(miner)

    monkeypatch.setattr(install_command, "detect_firmware", _fake_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fake_plan)

    args = _make_install_args(targets=["192.168.1.52"], dry_run=True)
    install_command.run(args)
    import json

    out = capsys.readouterr().out
    payload = json.loads(out)
    blob = json.dumps(payload)
    # The dry-run envelope still uses ONLY the existing fail-closed
    # proof-ladder vocabulary; the report-only gate introduced no new
    # terms and did not bypass --yes for any destructive action.
    assert "proof_ladder_state" in blob
    # No invented proof-ladder term leaked into the envelope.
    for invented in (
        "bypassable_proof",
        "sig_bypass_state",
        "auto_bypass",
        "method_x_applicable",
    ):
        assert invented not in blob
