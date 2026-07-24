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


def test_am2_s19jpro_sd_complete_signed_but_boot_unproven():
    """Host complete+signed AM2 SD exists; cold-boot still unproven → not Supported."""
    rows = _rows_by_board_target()
    am2 = rows["am2-s19jpro-zynq"]
    assert am2.sdcard_state == "complete-signed-boot-unproven"
    assert "Experimental" in (am2.sd_boot_class or "")
    assert "Supported" not in (am2.sd_boot_class or "").replace("not Supported", "")
    # Must not claim public Supported for SD boot without cold-boot evidence.
    assert "cold-boot" in (am2.sd_boot_class or "").lower() or "unproven" in (am2.sd_boot_class or "").lower()
    assert any("stage_am2_sd_artifacts" in c or "package_am2_sd_release" in c for c in am2.sdcard_commands)
    assert any("lab unit" in b or "CLEAN" in b or "clean unit" in b.lower() for b in am2.blockers)
    assert any("am2-s19jpro-sd-recovery" in a for a in am2.artifacts)
    assert am2.toolbox_state == "self-update-lab-gated"
    assert "vendor-first-install-evidence-gap" in am2.public_install_state
    assert any("first-install capsule" in b for b in am2.blockers)


def test_am2_s19pro_does_not_inherit_historical_vendor_writer_proof():
    row = _rows_by_board_target()["am2-s19pro"]
    assert row.toolbox_state == "runtime-lab-only"
    assert any("first-install capsule" in b for b in row.blockers)
    assert any("earlier writer" in b for b in row.blockers)


def test_install_readiness_dict_aggregate_go_false():
    from dcent_toolbox.core.flash_readiness import build_install_readiness_dict

    doc = build_install_readiness_dict()
    assert doc["kind"] == "install_readiness"
    assert doc["aggregate_public_install_go"] is False
    assert "aggregate_public_install_go" in doc
    assert "go" not in doc  # real schema uses aggregate_public_install_go
    assert "install-path" in doc["campaign"]
    assert any(r.get("board_target") == "am1-s9" for r in doc["rows"])
    s9 = next(r for r in doc["rows"] if r["board_target"] == "am1-s9")
    assert "Public Beta Supported" in (s9.get("sd_boot_class") or "")
    am2 = next(r for r in doc["rows"] if r["board_target"] == "am2-s19jpro-zynq")
    assert am2["sdcard_state"] == "complete-signed-boot-unproven"
    assert "Experimental" in (am2.get("sd_boot_class") or "")
    assert "Blocked by Missing Signed Artifact" not in (am2.get("sd_boot_class") or "")
