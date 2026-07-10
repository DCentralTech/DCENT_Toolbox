"""Tests for the W8.2 circuit-profile preflight gate."""

from __future__ import annotations

from dcent_toolbox.core.preflight import Severity
from dcent_toolbox.preflight.circuit_profile import (
    NEC_CONTINUOUS_LOAD_DERATE,
    PSU_EFFICIENCY,
    CircuitBudget,
    check_circuit_profile,
    nominal_power_for_target,
    resolve_circuit_profile,
)


def test_resolve_named_120v_15a():
    b = resolve_circuit_profile("120v-15a", None, None, None)
    assert b is not None
    assert b.voltage_v == 120
    assert b.amperage_a == 15
    assert b.derate == NEC_CONTINUOUS_LOAD_DERATE
    assert b.psu_efficiency == PSU_EFFICIENCY
    # 120 * 15 * 0.9 * 0.8 = 1296
    assert b.max_continuous_watts == 1296


def test_resolve_explicit_overrides_named():
    b = resolve_circuit_profile("120v-15a", 240, 30, None)
    assert b is not None
    assert b.voltage_v == 240
    assert b.amperage_a == 30
    # 240 * 30 * 0.9 * 0.8 = 5184
    assert b.max_continuous_watts == 5184


def test_resolve_returns_none_for_unknown_profile_with_no_explicit_values():
    assert resolve_circuit_profile("imaginary-circuit", None, None, None) is None
    assert resolve_circuit_profile(None, None, None, None) is None


def test_resolve_clamps_derate():
    b = resolve_circuit_profile("120v-20a", None, None, 1.5)
    assert b is not None
    assert b.derate == 1.0
    b2 = resolve_circuit_profile("120v-20a", None, None, 0.1)
    assert b2 is not None
    assert b2.derate == 0.5


def test_s19pro_blocks_on_120v_15a():
    b = resolve_circuit_profile("120v-15a", None, None, None)
    checks = check_circuit_profile("am2-s19pro", b, accept_breaker_risk=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)
    blocker = next(c for c in checks if c.severity == Severity.BLOCKER)
    assert "S19 Pro" in blocker.detail
    assert "1296" in blocker.detail or "1296 W" in blocker.detail
    assert "--accept-breaker-risk" in blocker.detail


def test_s21_blocks_on_120v_15a():
    b = resolve_circuit_profile("120v-15a", None, None, None)
    checks = check_circuit_profile("amlogic-s21", b, accept_breaker_risk=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)


def test_accept_breaker_risk_downgrades_blocker_to_warning():
    b = resolve_circuit_profile("120v-15a", None, None, None)
    checks = check_circuit_profile("am2-s19pro", b, accept_breaker_risk=True)
    assert not any(c.severity == Severity.BLOCKER for c in checks)
    assert any(c.severity == Severity.WARNING for c in checks)


def test_s19pro_fits_on_240v_30a():
    b = resolve_circuit_profile("240v-30a", None, None, None)
    checks = check_circuit_profile("am2-s19pro", b, accept_breaker_risk=False)
    assert not any(c.severity == Severity.BLOCKER for c in checks)
    assert any(c.severity == Severity.INFO and "OK" in c.label for c in checks)


def test_s9_borderline_on_120v_15a():
    # S9 stock is ~1320 W, ceiling is 1296 W => narrowly over => block.
    b = resolve_circuit_profile("120v-15a", None, None, None)
    checks = check_circuit_profile("am1-s9", b, accept_breaker_risk=False)
    assert any(c.severity == Severity.BLOCKER for c in checks)


def test_s9_fits_on_120v_20a():
    b = resolve_circuit_profile("120v-20a", None, None, None)
    checks = check_circuit_profile("am1-s9", b, accept_breaker_risk=False)
    # 120 * 20 * 0.9 * 0.8 = 1728 W, S9 ~1320 W => OK
    assert not any(c.severity == Severity.BLOCKER for c in checks)


def test_no_budget_returns_info_only():
    checks = check_circuit_profile("am2-s19pro", None, accept_breaker_risk=False)
    assert all(c.severity == Severity.INFO for c in checks)
    assert any("not declared" in c.label.lower() for c in checks)


def test_unknown_board_target_no_block():
    b = resolve_circuit_profile("120v-15a", None, None, None)
    checks = check_circuit_profile("unknown", b, accept_breaker_risk=False)
    # Unknown board => INFO note, never BLOCKER.
    assert not any(c.severity == Severity.BLOCKER for c in checks)


def test_circuit_budget_label():
    b = CircuitBudget(voltage_v=240, amperage_a=30)
    assert b.label == "240 V / 30 A"
    assert b.max_continuous_watts == 5184


def test_nominal_power_for_known_targets():
    assert nominal_power_for_target("am1-s9") == (1320, "Antminer S9")
    assert nominal_power_for_target("am2-s19pro")[0] == 3250
    assert nominal_power_for_target("amlogic-s21")[0] == 3500
    assert nominal_power_for_target("nope") is None
