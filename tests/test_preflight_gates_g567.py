"""Phase 4F (Preparedness Sweep) integration coverage for the
G5/G6/G7 preflight gates.

The underlying implementation lives in
``dcent_toolbox.preflight.xil_install_gates`` (already covered by
``tests/test_preflight_g5_g6_g7.py`` — 32 unit tests). This file adds
the integration angles called out by the Phase 4F prompt that the
unit-test file did not cover explicitly:

1. The ``--accept-no-ac-recovery-proof`` alias for the longer
   ``--accept-ac-cycle-per-attempt-lab-only`` flag.
2. The full pass/fail/override matrix exercised through ``argparse`` +
   ``run_xil_install_gates``, the way the live install command path
   does it.
3. Defence-in-depth: gates stay silent on non-AM2-XIL targets so the
   am1-s9 / am3-bb / am3-aml / cv1835 / bcb100 install paths never see
   spurious XIL blockers.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.preflight import Severity
from dcent_toolbox.preflight.xil_install_gates import (
    AC_RECOVERY_MARKER_PATH,
    DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS,
    build_inputs,
    has_blockers,
    run_xil_install_gates,
)


# ---------------------------------------------------------------------------
# CLI alias coverage
# ---------------------------------------------------------------------------


def _make_install_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    install_command.register(subparsers)
    return parser


def test_g7_canonical_long_flag_parses():
    parser = _make_install_parser()
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--accept-ac-cycle-per-attempt-lab-only"]
    )
    assert ns.accept_ac_cycle_per_attempt_lab_only is True


def test_g7_short_alias_no_ac_recovery_proof_parses():
    """Phase 4F prompt specifies --accept-no-ac-recovery-proof as the
    plan's exact override-flag name. The implementation keeps the
    longer name (matches the existing memory rule) and exposes the
    shorter spelling as an alias."""
    parser = _make_install_parser()
    ns = parser.parse_args(
        ["install", "192.168.1.50", "--accept-no-ac-recovery-proof"]
    )
    assert ns.accept_ac_cycle_per_attempt_lab_only is True


def test_g7_both_spellings_share_dest():
    """Both flag spellings must end up on the same destination
    attribute so the planner does not need to know which spelling the
    operator typed."""
    parser = _make_install_parser()
    ns_short = parser.parse_args(
        ["install", "192.168.1.50", "--accept-no-ac-recovery-proof"]
    )
    ns_long = parser.parse_args(
        ["install", "192.168.1.50", "--accept-ac-cycle-per-attempt-lab-only"]
    )
    assert ns_short.accept_ac_cycle_per_attempt_lab_only is True
    assert ns_long.accept_ac_cycle_per_attempt_lab_only is True


def test_g7_default_is_false():
    parser = _make_install_parser()
    ns = parser.parse_args(["install", "192.168.1.50"])
    assert ns.accept_ac_cycle_per_attempt_lab_only is False


# ---------------------------------------------------------------------------
# Full end-to-end gate matrix via build_inputs + run_xil_install_gates
# ---------------------------------------------------------------------------


def test_full_pass_path_with_loki_yield_and_marker(tmp_path: Path):
    """The realistic Phase 6B happy path:
    - operator declared --psu-config=loki
    - target was baked with psu_config_mode=loki
    - runtime proved 28 unique_chip_replies (the XIL milestone)
    - /etc/dcentos/ac_recovery_proven marker present

    All three gates produce INFO rows; no BLOCKERs.
    """
    marker = tmp_path / "ac_recovery_proven"
    marker.write_text("phase3a-closed-test\n")

    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config="loki",
        target_psu_config="loki",
        runtime_unique_chip_replies=28,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        ac_recovery_marker_path=str(marker),
    )
    checks = run_xil_install_gates(inputs)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert blockers == []
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert len(infos) == 3


def test_full_fail_path_all_three_block(tmp_path: Path):
    """Without overrides, all three gates BLOCK when none of the
    preconditions are met."""
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config=None,
        target_psu_config="override",
        runtime_unique_chip_replies=None,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        ac_recovery_marker_path=str(tmp_path / "missing"),
    )
    checks = run_xil_install_gates(inputs)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert len(blockers) == 3
    # Each blocker is identifiable by its gate label
    labels = " ".join(c.label for c in blockers)
    assert "G5" in labels
    assert "G6" in labels
    assert "G7" in labels


def test_full_override_path_g6_g7_warn_g5_still_blocks(tmp_path: Path):
    """G6 and G7 honor their --accept-*-lab-only overrides; G5 has no
    override and continues to BLOCK even with the others lifted."""
    inputs = build_inputs(
        board_target="am2-s19jpro-zynq",
        declared_psu_config=None,  # G5 missing declaration BLOCKER
        target_psu_config="override",
        runtime_unique_chip_replies=10,  # below floor 22
        accept_partial_yield_lab_only=True,  # downgrade G6 to WARN
        accept_ac_cycle_per_attempt_lab_only=True,  # downgrade G7 to WARN
        ac_recovery_marker_path=str(tmp_path / "missing"),
    )
    checks = run_xil_install_gates(inputs)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert len(blockers) == 1
    assert "G5" in blockers[0].label
    assert len(warnings) == 2


# ---------------------------------------------------------------------------
# Non-AM2-XIL silence: gates must not fire on other board targets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "board_target",
    [
        "am1-s9",
        "am3-bb-s19jpro",
        "amlogic-s21",
        "amlogic-s19j",
        "cv1835-s19jpro",
        "cv1835-s19kpro",
        "bcb100-s19jpro",
        "unknown",
        "",
    ],
)
def test_gates_silent_on_non_xil_targets(board_target: str, tmp_path: Path):
    """G5/G6/G7 must NOT block am1-s9, am3-bb, am3-aml, cv1835, or
    bcb100 installs. Returns an empty check list on every non-XIL
    target so the install planner can compose them with the family-
    specific gates without spurious BLOCKERs."""
    inputs = build_inputs(
        board_target=board_target,
        declared_psu_config=None,  # would BLOCK on XIL
        target_psu_config=None,
        runtime_unique_chip_replies=None,  # would BLOCK on XIL
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        ac_recovery_marker_path=str(tmp_path / "missing"),
    )
    assert run_xil_install_gates(inputs) == []
    assert not has_blockers(run_xil_install_gates(inputs))


# ---------------------------------------------------------------------------
# build_inputs() defaults — match the documented Phase 4F contract
# ---------------------------------------------------------------------------


def test_default_partial_yield_floor_matches_xil_milestone():
    """The default partial_yield_floor must remain 22 chips — the
    XIL lab unit first-shares milestone yield (28/126) minus a safety
    margin. Raising this without a runtime ≥ floor proof is a
    Phase 3B closure decision, not a constants tweak."""
    assert DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS == 22


def test_default_marker_path_pinned():
    """S99verify (Phase 4A) writes /etc/dcentos/ac_recovery_proven on
    Phase 3A closure. Renaming this requires moving both the on-miner
    script and the host-side gate in lockstep."""
    assert AC_RECOVERY_MARKER_PATH == "/etc/dcentos/ac_recovery_proven"
