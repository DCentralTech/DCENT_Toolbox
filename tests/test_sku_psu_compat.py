"""Tests for the fail-closed SKU x PSU-class compatibility preflight gate.

BHB42701 and the six exact BHB428 SKUs are identity-only BM1362 evidence.
No PSU class or legacy override may authorize installation from those names.

These tests are host-safe: ``device_contact: none`` for the
sku_psu_compat module, and the CLI integration test uses fixtures
+ argparse only — no SSH, no network, no live miner contact.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.preflight import MinerState, Severity
from dcent_toolbox.preflight.sku_psu_compat import (
    APW12_PLUS_FW_VERSIONS,
    APW12_SMBUS_FW_VERSIONS,
    PsuClass,
    SkuClass,
    SkuPsuFacts,
    classify_psu_from_versions,
    classify_sku,
    parse_topol_conf_versions,
    resolve_sku_psu_facts,
    verify_sku_psu_compatibility,
)


# ---------------------------------------------------------------------------
# Classifier unit tests
# ---------------------------------------------------------------------------


def test_classify_sku_identity_only_family_all_members():
    for sku in (
        "BHB42701",
        "BHB42801",
        "BHB42803",
        "BHB42811",
        "BHB42821",
        "BHB42831",
        "BHB42841",
    ):
        assert classify_sku(sku) == SkuClass.IDENTITY_ONLY, sku


def test_classify_sku_standard_family():
    assert classify_sku("BHB42601") == SkuClass.STANDARD_3250W
    assert classify_sku("BHB42611") == SkuClass.STANDARD_3250W


def test_classify_sku_legacy_family():
    assert classify_sku("BHB56902") == SkuClass.LEGACY_2200W
    assert classify_sku("BHB56903") == SkuClass.LEGACY_2200W


def test_classify_sku_handles_subtype_prefixes():
    """``/etc/subtype`` strings carry a CVCtrl_/BBCtrl_/AMLCtrl_ prefix."""
    assert classify_sku("CVCtrl_BHB42801") == SkuClass.IDENTITY_ONLY
    assert classify_sku("BBCtrl_BHB42601") == SkuClass.STANDARD_3250W
    assert classify_sku("AMLCtrl_BHB42811") == SkuClass.IDENTITY_ONLY


def test_classify_sku_unknown_inputs():
    assert classify_sku("") == SkuClass.UNKNOWN
    assert classify_sku(None) == SkuClass.UNKNOWN
    assert classify_sku("BHB99999") == SkuClass.UNKNOWN
    assert classify_sku("garbage") == SkuClass.UNKNOWN


def test_classify_psu_smbus_versions():
    # APW12 SMBus FW range from §4.1
    for v in APW12_SMBUS_FW_VERSIONS:
        assert classify_psu_from_versions([v]) == PsuClass.APW12_SMBUS, hex(v)


def test_classify_psu_plus_versions():
    for v in APW12_PLUS_FW_VERSIONS:
        assert classify_psu_from_versions([v]) == PsuClass.APW12_PLUS, hex(v)


def test_classify_psu_dspic_am2():
    # Apw121215a FW IDs (production whitelist).
    for v in (0x82, 0x89, 0x8A):
        assert classify_psu_from_versions([v]) == PsuClass.DSPIC_AM2


def test_classify_psu_unknown_when_empty():
    assert classify_psu_from_versions([]) == PsuClass.UNKNOWN
    assert classify_psu_from_versions([0x00, 0x99]) == PsuClass.UNKNOWN


def test_classify_psu_picks_most_specific():
    """When the array contains both SMBus + APW12+ FW IDs, prefer APW12+."""
    versions = [0x71, 0xA0]  # one SMBus, one APW12+
    assert classify_psu_from_versions(versions) == PsuClass.APW12_PLUS


# ---------------------------------------------------------------------------
# topol.conf parser
# ---------------------------------------------------------------------------


def test_parse_topol_conf_versions_decimal():
    text = '"power": { "type": "APW12", "version": [113, 114, 116, 117], "i2c_addr": 16 }'
    assert parse_topol_conf_versions(text) == [113, 114, 116, 117]


def test_parse_topol_conf_versions_hex_mixed():
    text = '"version": [0x71, 0x72, 116]'
    assert parse_topol_conf_versions(text) == [0x71, 0x72, 116]


def test_parse_topol_conf_versions_missing_array():
    assert parse_topol_conf_versions("") == []
    assert parse_topol_conf_versions("{}") == []
    assert parse_topol_conf_versions('"power": { "type": "APW12" }') == []


def test_parse_topol_conf_versions_handles_garbage_tokens():
    text = '"version": [113, "junk", 117, ]'
    assert parse_topol_conf_versions(text) == [113, 117]


# ---------------------------------------------------------------------------
# Compatibility matrix — the 3 task-required tests
# ---------------------------------------------------------------------------


def test_bhb42801_apw12_smbus_returns_blocker():
    """Identity-only BHB42801 must block even when PSU class is known."""
    facts = SkuPsuFacts(
        sku_raw="BHB42801",
        sku_class=SkuClass.IDENTITY_ONLY,
        psu_versions=(0x71, 0x76),
        psu_class=PsuClass.APW12_SMBUS,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)
    blocker = next(c for c in checks if c.severity == Severity.BLOCKER)
    assert "BHB42801" in blocker.label
    assert "apw12_smbus" in blocker.detail
    assert "--accept-sku-psu-mismatch" in blocker.detail
    assert "does not override missing writer authority" in blocker.detail


def test_bhb42601_apw12_smbus_returns_ok():
    """Standard BHB42601 on APW12 SMBus PSU must NOT block — this is the
    canonical compatible pairing."""
    facts = SkuPsuFacts(
        sku_raw="BHB42601",
        sku_class=SkuClass.STANDARD_3250W,
        psu_versions=(0x71, 0x76),
        psu_class=PsuClass.APW12_SMBUS,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    assert not any(c.severity == Severity.BLOCKER for c in checks)
    info = next((c for c in checks if c.severity == Severity.INFO), None)
    assert info is not None
    assert "Compatible" in info.detail or "OK" in info.label


def test_bhb42801_apw12_plus_still_blocks_without_binding_evidence():
    """APW12+ identity cannot promote an identity-only BHB42801 row."""
    facts = SkuPsuFacts(
        sku_raw="BHB42801",
        sku_class=SkuClass.IDENTITY_ONLY,
        psu_versions=(0xA0, 0xA1),
        psu_class=PsuClass.APW12_PLUS,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)


# ---------------------------------------------------------------------------
# Additional matrix coverage
# ---------------------------------------------------------------------------


def test_high_bin_on_dspic_am2_blocks():
    facts = SkuPsuFacts(
        sku_raw="BHB42811",
        sku_class=SkuClass.IDENTITY_ONLY,
        psu_versions=(0x89,),
        psu_class=PsuClass.DSPIC_AM2,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)


def test_override_does_not_downgrade_identity_only_blocker():
    facts = SkuPsuFacts(
        sku_raw="BHB42801",
        sku_class=SkuClass.IDENTITY_ONLY,
        psu_versions=(0x71,),
        psu_class=PsuClass.APW12_SMBUS,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=True)
    assert any(c.severity == Severity.BLOCKER for c in checks)
    assert not any(c.severity == Severity.WARNING for c in checks)


def test_standard_on_apw12_plus_warns_over_provisioned():
    facts = SkuPsuFacts(
        sku_raw="BHB42601",
        sku_class=SkuClass.STANDARD_3250W,
        psu_versions=(0xA0,),
        psu_class=PsuClass.APW12_PLUS,
    )
    checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    assert not any(c.severity == Severity.BLOCKER for c in checks)
    warn = next((c for c in checks if c.severity == Severity.WARNING), None)
    assert warn is not None
    assert "over-provisioned" in warn.label


def test_unknown_sku_returns_info_only():
    facts = SkuPsuFacts(
        sku_raw="",
        sku_class=SkuClass.UNKNOWN,
        psu_versions=(),
        psu_class=PsuClass.UNKNOWN,
    )
    checks = verify_sku_psu_compatibility(facts)
    assert all(c.severity == Severity.INFO for c in checks)


def test_high_bin_with_unknown_psu_blocks_by_default():
    """CE-223: a positively-high-bin SKU whose PSU class cannot be
    verified from topol.conf must FAIL CLOSED (BLOCKER) by default —
    an unverifiable PSU could be an under-rated APW12 SMBus / am2
    dsPIC that browns out the rail. The --accept-sku-psu-mismatch
    override downgrades it to a WARNING (operator owns the rail)."""
    facts = SkuPsuFacts(
        sku_raw="BHB42801",
        sku_class=SkuClass.IDENTITY_ONLY,
        psu_versions=(),
        psu_class=PsuClass.UNKNOWN,
    )
    # Default: fail closed with exactly one BLOCKER naming the override
    # and the required PSU class.
    checks = verify_sku_psu_compatibility(facts)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert len(blockers) == 1
    assert "BHB42801" in blockers[0].label
    assert "--accept-sku-psu-mismatch" in blockers[0].detail

    # Override cannot manufacture writer authority.
    override_checks = verify_sku_psu_compatibility(
        facts, accept_sku_psu_mismatch=True
    )
    assert any(c.severity == Severity.BLOCKER for c in override_checks)
    assert not any(c.severity == Severity.WARNING for c in override_checks)


# ---------------------------------------------------------------------------
# resolve_sku_psu_facts integration with MinerState + topol.conf
# ---------------------------------------------------------------------------


def test_resolve_facts_from_bosminer_model_and_topol_conf():
    state = MinerState()
    state.bosminer_detected_model = "Antminer S19j Pro+ BHB42801"
    topol = '"power": { "type": "APW12", "version": [113, 117], "i2c_addr": 16 }'
    facts = resolve_sku_psu_facts(state, topol_conf_text=topol)
    assert facts.sku_raw == "BHB42801"
    assert facts.sku_class == SkuClass.IDENTITY_ONLY
    assert facts.psu_class == PsuClass.APW12_SMBUS


def test_resolve_facts_explicit_overrides_state():
    state = MinerState()
    state.bosminer_detected_model = "Antminer S19j Pro BHB42601"
    facts = resolve_sku_psu_facts(
        state,
        topol_conf_text="",
        explicit_sku="BHB42821",
        explicit_psu_versions=[0xA0],
    )
    assert facts.sku_class == SkuClass.IDENTITY_ONLY
    assert facts.psu_class == PsuClass.APW12_PLUS
    assert facts.source == "explicit"


# ---------------------------------------------------------------------------
# CLI integration test — argparse exposes the override flag, and a
# planned install against a mock high-bin + SMBus pairing surfaces the
# BLOCKER through the install command surface.
# ---------------------------------------------------------------------------


def test_install_argparse_has_accept_sku_psu_mismatch_flag():
    """`dcent install` must expose --accept-sku-psu-mismatch override."""
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    install_command.register(sub)
    ns = parser.parse_args(["install", "192.168.1.10", "--accept-sku-psu-mismatch"])
    assert getattr(ns, "accept_sku_psu_mismatch", False) is True
    ns2 = parser.parse_args(["install", "192.168.1.10"])
    assert getattr(ns2, "accept_sku_psu_mismatch", False) is False


def test_cli_integration_high_bin_smbus_yields_blocker_in_plan():
    """CLI integration: a planner-built InstallPlan whose miner_state
    surfaces a BHB42801 SKU AND topol.conf classifies the PSU as APW12
    SMBus must accumulate a BLOCKER on the plan when the SKU x PSU
    gate runs.

    This exercises the integration entry point directly (the
    ``verify_sku_psu_compatibility`` call site that the install
    command's planner-loop invokes), so it is host-safe — no SSH, no
    miner contact, just the gate logic against fixture data.
    """
    state = MinerState()
    state.bosminer_detected_model = "Antminer S19j Pro+ BHB42801"
    topol = '"power": { "type": "APW12", "version": [113, 117], "i2c_addr": 16 }'

    facts = resolve_sku_psu_facts(state, topol_conf_text=topol)
    assert facts.sku_class == SkuClass.IDENTITY_ONLY
    assert facts.psu_class == PsuClass.APW12_SMBUS

    # Default: BLOCKER (matches non-zero install exit).
    blocker_checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=False)
    blockers = [c for c in blocker_checks if c.severity == Severity.BLOCKER]
    assert len(blockers) == 1
    assert "BHB42801" in blockers[0].label
    assert "--accept-sku-psu-mismatch" in blockers[0].detail

    # Override cannot downgrade the evidence-ceiling blocker.
    override_checks = verify_sku_psu_compatibility(facts, accept_sku_psu_mismatch=True)
    assert any(c.severity == Severity.BLOCKER for c in override_checks)
    assert not any(c.severity == Severity.WARNING for c in override_checks)
