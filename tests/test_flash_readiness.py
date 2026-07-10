"""F-7 (Sweep-v3 PR-084) regression pins for the flash-readiness matrix.

The defect: the SD-card cells for the structurally-impossible control
boards (Amlogic — AES-signed per-SoC OTP SDC-burn; CV1835 — eMMC-first
BootROM) were labeled `not-supported-stock-amlctrl` / `not-implemented`
/ `unproven`, conflating "an SD rail can NEVER exist" with "not done /
unproven" and training operators to expect a future SD path that cannot
exist. These tests pin the canonical `structural-na` state, that it is
applied to exactly the structurally-impossible cells (and NOT to genuine
not-done gaps like BCB100 / am2 S21 Hydro), and that BCB100 is no longer
omitted from the matrix.
"""

from __future__ import annotations

from dcent_toolbox.core.flash_readiness import (
    SDCARD_STATE_STRUCTURAL_NA,
    build_flash_readiness,
    build_flash_readiness_dict,
)


def _rows_by_board_target():
    return {r.board_target: r for r in build_flash_readiness()}


def test_structural_na_applied_to_every_amlogic_and_cv1835_sd_cell():
    """Every amlogic + cv1835 row's SD cell is structural-na (an SD rail
    is structurally impossible for those control boards) — and carries a
    STRUCTURAL blocker explaining why."""
    for row in build_flash_readiness():
        if row.board_family in ("amlogic", "cv1835"):
            assert row.sdcard_state == SDCARD_STATE_STRUCTURAL_NA, (
                f"{row.board_target}: amlogic/cv1835 SD must be "
                f"structural-na, got {row.sdcard_state!r}"
            )
            assert any(
                b.startswith("STRUCTURAL:") for b in row.blockers
            ), f"{row.board_target}: missing STRUCTURAL blocker rationale"


def test_amlogic_cv1835_sd_never_mislabeled_as_a_could_do_state():
    """The pre-fix mislabels must not reappear on any amlogic/cv1835 SD
    cell (the truthfulness regression this finding fixes)."""
    banned = {
        "not-supported-stock-amlctrl",
        "not-implemented",
        "unproven",
        "supported",
        "lab-only",
        "under-investigation",
    }
    for row in build_flash_readiness():
        if row.board_family in ("amlogic", "cv1835"):
            assert row.sdcard_state not in banned


def test_bcb100_present_and_NOT_structural_na():
    """BCB100 was omitted entirely. It is now present — but its SD state
    is a genuine not-implemented gap (STM32MP15 can technically SD-boot;
    no builder + no bench unit), which MUST stay distinct from the
    structural-na class so the taxonomy means something."""
    rows = _rows_by_board_target()
    assert "bcb100-s19jpro" in rows, "BCB100 row must exist in the matrix"
    bcb = rows["bcb100-s19jpro"]
    assert bcb.board_family == "bcb100"
    assert bcb.sdcard_state != SDCARD_STATE_STRUCTURAL_NA
    assert bcb.sdcard_state == "not-implemented"
    assert bcb.verdict == "blocked"


def test_non_structural_rows_unaffected():
    """The fix is surgical: the am1-s9 supported SD cell and the am2
    S21 Hydro genuine not-implemented gap are NOT relabeled."""
    rows = _rows_by_board_target()
    # am1-s9 SD remains a real supported path.
    s9 = next(r for r in build_flash_readiness() if r.board_family == "am1")
    assert s9.sdcard_state == "supported"
    # am2 S21 Hydro is a genuine (non-structural) not-implemented gap.
    am2_rows = [
        r
        for r in build_flash_readiness()
        if r.board_family == "am2" and r.sdcard_state == SDCARD_STATE_STRUCTURAL_NA
    ]
    assert am2_rows == [], "am2 (Zynq) can SD-boot — never structural-na"


def test_schema_and_matrix_surface_unchanged():
    """The machine-readable schema is unchanged and the new state flows
    through the `dcent sdcard matrix` source (build_flash_readiness)."""
    doc = build_flash_readiness_dict()
    assert doc["schema_version"] == 1
    assert doc["kind"] == "flash_readiness"
    states = {r["sdcard_state"] for r in doc["rows"]}
    assert SDCARD_STATE_STRUCTURAL_NA in states
