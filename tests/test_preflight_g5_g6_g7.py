"""Tests for the AM2/XIL persistent-install gates G5 / G6 / G7
(Phase 4H, 2026-05-15).

Source under test: ``dcent_toolbox.preflight.xil_install_gates``.

The gates derive from internal review notes Q5,
Q6, Q7 and are specific to the AM2 XIL S19j Pro install path
(``board_target == "am2-s19jpro-zynq"``).
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from dcent_toolbox.core.preflight import Severity
from dcent_toolbox.preflight.xil_install_gates import (
    AC_RECOVERY_MARKER_PATH,
    DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS,
    XilInstallGateInputs,
    build_inputs,
    check_g5_psu_config_declaration,
    check_g6_partial_yield_floor,
    check_g7_ac_recovery_proof,
    has_blockers,
    is_am2_xil_target,
    run_xil_install_gates,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _xil_inputs(**overrides) -> XilInstallGateInputs:
    """Build a valid ``XilInstallGateInputs`` with sensible defaults.
    Overridable so each test states only the field it cares about."""
    defaults = dict(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        partial_yield_floor=DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS,
        accept_partial_yield_lab_only=False,
        ac_recovery_marker_present=True,
        accept_ac_cycle_per_attempt_lab_only=False,
    )
    defaults.update(overrides)
    return XilInstallGateInputs(**defaults)


# ---------------------------------------------------------------------------
# platform classification
# ---------------------------------------------------------------------------


def test_only_am2_xil_target_is_gated():
    assert is_am2_xil_target("am2-s19jpro-zynq") is True
    assert is_am2_xil_target("am1-s9") is False
    assert is_am2_xil_target("am3-bb-s19jpro") is False
    assert is_am2_xil_target("amlogic-s19j") is False
    assert is_am2_xil_target("") is False


def test_gates_silent_on_non_xil_target():
    """All three checks return [] when the board isn't AM2/XIL."""
    inputs = _xil_inputs(board_target="am1-s9")
    assert check_g5_psu_config_declaration(inputs) == []
    assert check_g6_partial_yield_floor(inputs) == []
    assert check_g7_ac_recovery_proof(inputs) == []
    assert run_xil_install_gates(inputs) == []


# ---------------------------------------------------------------------------
# G5 — PSU-config declaration
# ---------------------------------------------------------------------------


def test_g5_missing_declaration_blocks():
    inputs = _xil_inputs(declared_psu_config=None)
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)
    assert any("G5" in c.label and "not declared" in c.label for c in checks)


def test_g5_invalid_declaration_blocks():
    inputs = _xil_inputs(declared_psu_config="nonsense")
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)
    assert any("invalid --psu-config" in c.label for c in checks)


def test_g5_mismatch_blocks():
    inputs = _xil_inputs(declared_psu_config="loki", target_psu_config="override")
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert "does not match" in blockers[0].label


def test_g5_match_passes():
    inputs = _xil_inputs(declared_psu_config="loki", target_psu_config="loki")
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.INFO for c in checks)


def test_g5_match_passes_override_mode():
    inputs = _xil_inputs(
        declared_psu_config="override", target_psu_config="override"
    )
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)


def test_g5_legacy_default_target_loki():
    """When target_psu_config is None, gate defaults to 'loki' and
    matches a 'loki' declaration."""
    inputs = _xil_inputs(declared_psu_config="loki", target_psu_config=None)
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)


def test_g5_legacy_default_target_loki_mismatches_override_declaration():
    """When target_psu_config is None but operator declared 'override',
    the legacy default 'loki' BLOCKS to force the operator to re-bake."""
    inputs = _xil_inputs(declared_psu_config="override", target_psu_config=None)
    checks = check_g5_psu_config_declaration(inputs)
    assert has_blockers(checks)


def test_g5_case_insensitive_normalization():
    inputs = _xil_inputs(declared_psu_config="LOKI", target_psu_config="Loki")
    checks = check_g5_psu_config_declaration(inputs)
    assert not has_blockers(checks)


# ---------------------------------------------------------------------------
# G6 — partial-yield floor
# ---------------------------------------------------------------------------


def test_g6_no_runtime_proof_blocks_without_override():
    inputs = _xil_inputs(runtime_unique_chip_replies=None)
    checks = check_g6_partial_yield_floor(inputs)
    assert has_blockers(checks)
    assert any("no runtime yield proof" in c.label for c in checks)


def test_g6_no_runtime_proof_warns_with_override():
    inputs = _xil_inputs(
        runtime_unique_chip_replies=None,
        accept_partial_yield_lab_only=True,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.WARNING for c in checks)


def test_g6_yield_above_floor_passes():
    inputs = _xil_inputs(
        runtime_unique_chip_replies=120,
        partial_yield_floor=22,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.INFO for c in checks)


def test_g6_yield_at_floor_passes():
    inputs = _xil_inputs(
        runtime_unique_chip_replies=22,
        partial_yield_floor=22,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert not has_blockers(checks)


def test_g6_yield_below_floor_blocks_without_override():
    inputs = _xil_inputs(
        runtime_unique_chip_replies=21,
        partial_yield_floor=22,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert has_blockers(checks)
    assert any("below floor" in c.label for c in checks)


def test_g6_yield_below_floor_warns_with_override():
    inputs = _xil_inputs(
        runtime_unique_chip_replies=21,
        partial_yield_floor=22,
        accept_partial_yield_lab_only=True,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.WARNING for c in checks)


def test_g6_xil_first_shares_28_passes_default_floor():
    """The XIL first-shares run produced 28 unique chips. With the
    default floor of 22 chips this scenario must pass without an
    override flag."""
    inputs = _xil_inputs(
        runtime_unique_chip_replies=28,
        partial_yield_floor=DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS,
    )
    checks = check_g6_partial_yield_floor(inputs)
    assert not has_blockers(checks)


# ---------------------------------------------------------------------------
# G7 — AC-recovery proof
# ---------------------------------------------------------------------------


def test_g7_marker_present_passes():
    inputs = _xil_inputs(ac_recovery_marker_present=True)
    checks = check_g7_ac_recovery_proof(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.INFO for c in checks)


def test_g7_marker_missing_blocks_without_override():
    inputs = _xil_inputs(ac_recovery_marker_present=False)
    checks = check_g7_ac_recovery_proof(inputs)
    assert has_blockers(checks)
    assert any("missing" in c.label for c in checks)


def test_g7_marker_missing_warns_with_override():
    inputs = _xil_inputs(
        ac_recovery_marker_present=False,
        accept_ac_cycle_per_attempt_lab_only=True,
    )
    checks = check_g7_ac_recovery_proof(inputs)
    assert not has_blockers(checks)
    assert any(c.severity == Severity.WARNING for c in checks)


# ---------------------------------------------------------------------------
# build_inputs file-system integration
# ---------------------------------------------------------------------------


def test_build_inputs_reads_marker_file(tmp_path: Path):
    marker = tmp_path / "ac_recovery_proven"
    marker.write_text("phase3a-closed-2026-05-15\n")
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        ac_recovery_marker_path=str(marker),
    )
    assert inputs.ac_recovery_marker_present is True


def test_build_inputs_marker_absent(tmp_path: Path):
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        ac_recovery_marker_path=str(tmp_path / "missing"),
    )
    assert inputs.ac_recovery_marker_present is False


def test_build_inputs_floor_defaults():
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
    )
    assert inputs.partial_yield_floor == DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS


def test_build_inputs_floor_override():
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        partial_yield_floor=80,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
    )
    assert inputs.partial_yield_floor == 80


# ---------------------------------------------------------------------------
# run_xil_install_gates orchestration
# ---------------------------------------------------------------------------


def test_run_xil_install_gates_happy_path():
    inputs = _xil_inputs()  # all-passing defaults
    checks = run_xil_install_gates(inputs)
    # 3 INFO rows (one per gate), 0 BLOCKERs.
    assert not has_blockers(checks)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert len(infos) == 3


def test_run_xil_install_gates_collects_all_blockers():
    """When G5+G6+G7 all fail, all three should appear in the output."""
    inputs = _xil_inputs(
        declared_psu_config=None,
        runtime_unique_chip_replies=10,
        ac_recovery_marker_present=False,
    )
    checks = run_xil_install_gates(inputs)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert len(blockers) == 3
    labels = " ".join(c.label for c in blockers)
    assert "G5" in labels and "G6" in labels and "G7" in labels


def test_run_xil_install_gates_overrides_downgrade_g6_g7_but_not_g5():
    """G5 has no override flag -- declaration is always required.
    G6/G7 downgrade to WARNING under their lab-only overrides."""
    inputs = _xil_inputs(
        declared_psu_config=None,  # G5 BLOCKER (no override)
        runtime_unique_chip_replies=10,
        accept_partial_yield_lab_only=True,
        ac_recovery_marker_present=False,
        accept_ac_cycle_per_attempt_lab_only=True,
    )
    checks = run_xil_install_gates(inputs)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    # Only G5 should still block; G6 and G7 should warn.
    assert len(blockers) == 1
    assert "G5" in blockers[0].label
    assert len(warnings) == 2


# ---------------------------------------------------------------------------
# CLI argparse threading — make sure install.register() exposes the flags
# ---------------------------------------------------------------------------


def test_install_argparse_has_psu_config_flag():
    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--psu-config", "override"]
    )
    assert ns.psu_config == "override"


def test_install_argparse_has_partial_yield_override_flag():
    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    ns_with = parser.parse_args(
        ["install", "192.168.1.50", "--accept-partial-yield-lab-only"]
    )
    ns_without = parser.parse_args(["install", "192.168.1.50"])
    assert ns_with.accept_partial_yield_lab_only is True
    assert ns_without.accept_partial_yield_lab_only is False


def test_install_argparse_has_ac_cycle_override_flag():
    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    ns_with = parser.parse_args(
        ["install", "192.168.1.50", "--accept-ac-cycle-per-attempt-lab-only"]
    )
    ns_without = parser.parse_args(["install", "192.168.1.50"])
    assert ns_with.accept_ac_cycle_per_attempt_lab_only is True
    assert ns_without.accept_ac_cycle_per_attempt_lab_only is False


def test_install_argparse_rejects_invalid_psu_config():
    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    with pytest.raises(SystemExit):
        parser.parse_args(
            ["install", "192.168.1.50", "--psu-config", "nonsense"]
        )


# ---------------------------------------------------------------------------
# Marker path constant — guard against accidental rename
# ---------------------------------------------------------------------------


def test_ac_recovery_marker_path_pinned():
    """The marker path must remain in sync with S99verify and the
    Phase 3A handoff procedure. Renames are intentional and require
    both the toolbox and the on-miner check to move together."""
    assert AC_RECOVERY_MARKER_PATH == "/etc/dcentos/ac_recovery_proven"
