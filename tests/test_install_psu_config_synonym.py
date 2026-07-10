"""Wave-23 (2026-05-22) tests for the ``bare-apw3`` UX synonym in
the G5 PSU-config preflight gate.

The synonym was introduced by Wave-22's SE+DevOps expert review
(internal review notes
SE-DevOps-install-workflow.md``) so operators commissioning the new
bare-APW3 fleet (modded APW3 @ 12.8V, no Loki spoof board) get a more
discoverable CLI value than the legacy ``override`` term. Both
``bare-apw3`` and ``override`` map to the byte-identical Rust
``[power.psu_override]`` block at runtime; the synonym is UX-only.

These tests pin:

1. ``_normalize_psu_config_mode`` correctness for all known inputs.
2. G5 round-trip: declared ``bare-apw3`` + manifest ``override`` MATCH.
3. G5 round-trip: declared ``override`` + manifest ``bare-apw3`` MATCH.
4. G5 mismatch shapes: ``bare-apw3`` vs ``loki`` still BLOCK both ways.
5. The BLOCKER message in the mismatch case includes the synonym hint
   so operators can re-invoke with the correct value.
6. The CLI's argparse choices accept ``bare-apw3`` and route it
   through ``declared_psu_config`` for the planner.

If any of these regress, the bare-APW3 fleet install UX (Phase 6 of
the silly-churning-hopper Wave-23 plan) breaks at G5.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.preflight import Severity
from dcent_toolbox.preflight.xil_install_gates import (
    VALID_PSU_CONFIG_MODES,
    XilInstallGateInputs,
    _normalize_psu_config_mode,
    check_g5_psu_config_declaration,
    has_blockers,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _xil_inputs(**overrides) -> XilInstallGateInputs:
    """Build a valid XIL ``XilInstallGateInputs`` with sensible
    defaults. Only G5 fields matter for this file; the others are
    set to values that pass G6/G7 without distracting from G5."""
    defaults = dict(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="bare-apw3",
        target_psu_config="override",
        runtime_unique_chip_replies=28,
        partial_yield_floor=22,
        accept_partial_yield_lab_only=False,
        ac_recovery_marker_present=True,
        accept_ac_cycle_per_attempt_lab_only=False,
    )
    defaults.update(overrides)
    return XilInstallGateInputs(**defaults)


def _make_install_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    return parser


# ---------------------------------------------------------------------------
# _normalize_psu_config_mode unit coverage
# ---------------------------------------------------------------------------


def test_normalize_bare_apw3_maps_to_override():
    assert _normalize_psu_config_mode("bare-apw3") == "override"


def test_normalize_loki_unchanged():
    assert _normalize_psu_config_mode("loki") == "loki"


def test_normalize_override_unchanged():
    assert _normalize_psu_config_mode("override") == "override"


def test_normalize_none_passes_through():
    assert _normalize_psu_config_mode(None) is None


def test_normalize_unknown_value_unchanged():
    """Unknown values pass through unchanged so the caller still
    emits the canonical 'invalid value' BLOCKER with the original
    operator spelling for actionable error feedback."""
    assert _normalize_psu_config_mode("garbage-mode") == "garbage-mode"


def test_valid_psu_config_modes_includes_synonym():
    assert "bare-apw3" in VALID_PSU_CONFIG_MODES
    assert "override" in VALID_PSU_CONFIG_MODES
    assert "loki" in VALID_PSU_CONFIG_MODES
    assert len(VALID_PSU_CONFIG_MODES) == 3


# ---------------------------------------------------------------------------
# G5 synonym MATCH paths (no BLOCKER)
# ---------------------------------------------------------------------------


def test_g5_declared_bare_apw3_matches_target_override():
    """The recommended Wave-23 fleet build-out path: operator passes
    ``--psu-config=bare-apw3``; the package manifest still carries
    the legacy ``override`` value because the daemon contract is
    byte-identical. G5 must MATCH and emit a single INFO check."""
    inputs = _xil_inputs(
        declared_psu_config="bare-apw3",
        target_psu_config="override",
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)
    assert len(checks) == 1
    assert checks[0].severity == Severity.INFO
    assert "override" in checks[0].detail.lower()


def test_g5_declared_override_matches_target_bare_apw3():
    """Symmetric case: a future package manifest might be re-baked
    with the ``bare-apw3`` term, but the operator still passes the
    legacy ``--psu-config=override``. G5 must MATCH."""
    inputs = _xil_inputs(
        declared_psu_config="override",
        target_psu_config="bare-apw3",
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)
    assert len(checks) == 1
    assert checks[0].severity == Severity.INFO


def test_g5_declared_bare_apw3_matches_target_bare_apw3():
    """Both sides on the new term -> straightforward MATCH."""
    inputs = _xil_inputs(
        declared_psu_config="bare-apw3",
        target_psu_config="bare-apw3",
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)
    assert len(checks) == 1
    assert checks[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# G5 synonym MISMATCH paths (must still BLOCK)
# ---------------------------------------------------------------------------


def test_g5_declared_bare_apw3_mismatch_target_loki_blocks():
    """``bare-apw3`` normalises to ``override``, NOT to ``loki``.
    Loki-attached package must still block a bare-APW3 declaration."""
    inputs = _xil_inputs(
        declared_psu_config="bare-apw3",
        target_psu_config="loki",
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)
    blocker = next(c for c in checks if c.severity == Severity.BLOCKER)
    assert "does not match" in blocker.label.lower()


def test_g5_declared_loki_mismatch_target_bare_apw3_blocks():
    """Symmetric mismatch: a Loki declaration against a bare-APW3
    package must still block (the Loki spoof needs the heartbeat
    branch logic; bare APW3 doesn't have a spoof responder)."""
    inputs = _xil_inputs(
        declared_psu_config="loki",
        target_psu_config="bare-apw3",
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)
    blocker = next(c for c in checks if c.severity == Severity.BLOCKER)
    assert "does not match" in blocker.label.lower()


def test_g5_mismatch_detail_carries_synonym_hint():
    """When the bare-apw3/override mismatch DOES fire (e.g. against
    a loki target), the diagnostic detail must mention the synonym
    hint so the operator can re-invoke with the right value rather
    than guessing what 'override' means."""
    inputs = _xil_inputs(
        declared_psu_config="bare-apw3",
        target_psu_config="loki",
    )
    checks = check_g5_psu_config_declaration(inputs)
    blocker = next(c for c in checks if c.severity == Severity.BLOCKER)
    assert "bare-apw3" in blocker.detail
    assert "synonym" in blocker.detail.lower()


# ---------------------------------------------------------------------------
# CLI argparse acceptance
# ---------------------------------------------------------------------------


def test_install_cli_accepts_bare_apw3_choice():
    """argparse must accept the new value without 'invalid choice'
    error, and route it through ``declared_psu_config`` for the
    planner to feed into G5."""
    parser = _make_install_parser()
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--psu-config=bare-apw3"]
    )
    assert ns.psu_config == "bare-apw3"


def test_install_cli_still_accepts_legacy_override():
    """Wave-23 must NOT remove the legacy 'override' value -- it stays
    callable so existing operator scripts and runbooks keep working."""
    parser = _make_install_parser()
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--psu-config=override"]
    )
    assert ns.psu_config == "override"


def test_install_cli_still_accepts_loki():
    parser = _make_install_parser()
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--psu-config=loki"]
    )
    assert ns.psu_config == "loki"


def test_install_cli_rejects_unknown_psu_config():
    parser = _make_install_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(
            ["install", "192.168.1.50", "--psu-config=apw12"]
        )
