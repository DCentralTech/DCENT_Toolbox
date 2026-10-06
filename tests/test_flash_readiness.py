"""F-7 (Sweep-v3 PR-084) regression pins for the flash-readiness matrix.

The defect: the SD-card cells for the structurally-impossible control
boards (Amlogic — AES-signed per-SoC OTP SDC-burn; CV1835 — eMMC-first
BootROM) were labeled `not-supported-stock-amlctrl` / `not-implemented`
/ `unproven`, conflating "an SD rail can NEVER exist" with "not done /
unproven" and training operators to expect a future SD path that cannot
exist. These tests pin the canonical `structural-na` state, that it is
applied to exactly the structurally-impossible cells (and NOT to BCB100 or
Xilinx recovery-only lanes), and that BCB100 is no longer omitted.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.flash_readiness import (
    SDCARD_STATE_STRUCTURAL_NA,
    build_flash_readiness,
    build_flash_readiness_dict,
)


def _rows_by_board_target():
    return {r.board_target: r for r in build_flash_readiness()}


def test_structural_na_applied_to_every_amlogic_and_cv1835_sd_cell():
    """Every amlogic + cv1835 row's SD cell is structural-na (an SD rail
    is structurally impossible for those control boards) and emits no SD write
    command. Network/recovery blocker wording is a separate policy facet."""
    for row in build_flash_readiness():
        if row.board_family in ("amlogic", "cv1835"):
            assert row.sdcard_state == SDCARD_STATE_STRUCTURAL_NA, (
                f"{row.board_target}: amlogic/cv1835 SD must be "
                f"structural-na, got {row.sdcard_state!r}"
            )
            assert all(not command.startswith("dcent sdcard ") for command in row.sdcard_commands)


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
    """BCB100 is visible with SD selection proved but its boot chain absent.

    STM32MP15 can technically SD-boot, so this must stay distinct from the
    structural-na class even while builder/write authority remains denied.
    """
    rows = _rows_by_board_target()
    assert "bcb100-s19jpro" in rows, "BCB100 row must exist in the matrix"
    bcb = rows["bcb100-s19jpro"]
    assert bcb.board_family == "bcb100"
    assert bcb.sdcard_state != SDCARD_STATE_STRUCTURAL_NA
    assert bcb.sdcard_state == "boot-selection-evidenced-executable-chain-missing"
    assert bcb.toolbox_state == "host-evidence-analyzer-only-policy-denied"
    assert bcb.verdict == "blocked"


def test_s9se_native_card_readiness_retains_separate_nand_refusal():
    from dcent_toolbox.core.install_methods import native_am1_sd_available
    row = _rows_by_board_target()["am1-s9se"]
    assert row.model == "Antminer S9 SE"
    assert row.board_family == "am1"
    assert row.flash_allowed is False
    assert row.customer_writable is native_am1_sd_available("am1-s9se")
    assert row.verdict == ("experimental-native-sd" if row.customer_writable else "native-sd-image-admission-pending")
    assert row.sdcard_state != "supported"
    assert "C43" in row.sd_boot_class
    assert "no executor" not in " ".join(row.blockers).lower()


def test_non_structural_rows_unaffected():
    """AM1 boot and AM2/Xilinx recovery rows are never structural-na."""
    rows = _rows_by_board_target()
    # am1-s9 SD remains a real supported path.
    s9 = next(r for r in build_flash_readiness() if r.board_family == "am1")
    assert s9.sdcard_state == "supported"
    # AM2/Xilinx lanes remain non-structural even when recovery-only.
    am2_rows = [
        r
        for r in build_flash_readiness()
        if r.board_family == "am2" and r.sdcard_state == SDCARD_STATE_STRUCTURAL_NA
    ]
    assert am2_rows == [], "am2 (Zynq) can SD-boot — never structural-na"

    hydro = rows["s21-hydro-xil"]
    assert hydro.sdcard_state == ("exact-xilinx-codec-verified-no-dcent-build-target")
    assert not any("sdcard xilinx-dcent" in command for command in hydro.sdcard_commands)
    assert any("recovery xilinx am2-xil-s21-hydro" in command for command in hydro.sdcard_commands)
    assert hydro.toolbox_state == "vendor-recovery-media-only"


def test_all_exact_held_xilinx_archives_are_operator_visible_without_install_claims():
    from dcent_toolbox.core.am2_xilinx_recovery import (
        AM2_XILINX_RECOVERY_PROFILES,
    )
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )

    rows = _rows_by_board_target()
    profiles = held_xilinx_media_profiles()

    assert len(profiles) == 24
    for profile in profiles:
        row = rows[profile.board_target]
        assert row.model == profile.model
        assert row.board_family == "am2"
        assert row.toolbox_routes == ()
        if profile.board_target in AM2_XILINX_RECOVERY_PROFILES:
            assert row.toolbox_state == "vendor-recovery-media-only"
            assert row.sdcard_state == ("exact-xilinx-codec-verified-no-dcent-build-target")
            assert row.verdict == "recovery-only-boot-unproven"
            assert row.sdcard_commands[0] == (
                f"dcent recovery xilinx {profile.board_target} --json"
            )
            assert "target absent" in row.install_path_class
        else:
            assert row.toolbox_state == "host-evidence-analyzer-only"
            expected_state = (
                "exact-held-single-bmu-header-component-hashes-only"
                if profile.archive_format == "single-bmu"
                else "exact-held-vendor-archive-outer-metadata-only"
            )
            assert row.sdcard_state == expected_state
            assert row.verdict == "held-vendor-media-evidence-only"
            assert row.sdcard_commands == (
                f"dcent recovery xilinx-held {profile.board_target} --json",
            )
            assert "no-install-authority" in row.public_install_state


def test_schema_and_matrix_surface_unchanged():
    """The machine-readable schema is unchanged and the new state flows
    through the `dcent sdcard matrix` source (build_flash_readiness)."""
    doc = build_flash_readiness_dict()
    assert doc["schema_version"] == 1
    assert doc["kind"] == "flash_readiness"
    states = {r["sdcard_state"] for r in doc["rows"]}
    assert SDCARD_STATE_STRUCTURAL_NA in states


def test_am2_s19jpro_sd_is_artifact_only_and_boot_unauthorized():
    """A host release signature is not target boot trust or boot authority."""
    rows = _rows_by_board_target()
    am2 = rows["am2-s19jpro-zynq"]
    assert am2.sdcard_state == "artifact-generated-signature-untrusted-boot-blocked"
    assert am2.sd_boot_class == "Artifact generation only; operator boot unauthorized"
    assert "signature-trusted" in " ".join(am2.blockers)
    assert any(
        "stage_am2_sd_artifacts" in c or "package_am2_sd_release" in c for c in am2.sdcard_commands
    )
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


@pytest.mark.parametrize(
    ("target", "expected_artifact"),
    (("amlogic-s19jproplus", "dcentos-amlogic-s19jproplus.bin"),),
)
def test_amlogic_s19x_family_readiness_exposes_guarded_lab_install_lane(
    target: str, expected_artifact: str
):
    row = _rows_by_board_target()[target]
    assert row.toolbox_state == "exact-route-selection-lab-only"
    assert row.install_path_class == (
        "Experimental guarded rootfs-window (hardware witness pending)"
    )
    assert row.toolbox_install_class == (
        "Exact no-contact route selector; destructive lab gate remains separate"
    )
    assert any(expected_artifact in artifact for artifact in row.artifacts)


def test_amlogic_exact_late_targets_expose_guarded_lab_install_lanes():
    rows = _rows_by_board_target()
    for target in ("amlogic-s21pro",):
        row = rows[target]
        assert row.toolbox_state == "exact-route-selection-lab-only"
        assert row.verdict == "lab-only"
        assert row.install_path_class == (
            "Experimental guarded rootfs-window (hardware witness pending)"
        )
        assert row.toolbox_install_class == (
            "Exact no-contact route selector; destructive lab gate remains separate"
        )
        assert any("separately gated installer" in blocker for blocker in row.blockers)

    for target in ("amlogic-s19j", "amlogic-s19xp", "amlogic-s19jxp", "amlogic-s21xp", "amlogic-t21"):
        package_only = rows[target]
        assert package_only.toolbox_state == "package-only-install-denied"
        assert package_only.verdict == "package-only"
        assert package_only.install_route_available is False
        assert package_only.toolbox_install_class == "No persistent install authority"

    classic = rows["amlogic-s19j"]
    assert classic.toolbox_routes == (
        "vnish-amlogic-s19j-evidence-gap", "vnish-amlogic-stock-evidence-gap",
    )
    assert not any("rootfs_window_lab" in route for route in classic.toolbox_routes)

    s21xp = rows["amlogic-s21xp"]
    assert s21xp.toolbox_routes == (
        "braiinsos-amlogic-s21xp-evidence-gap",
        "vnish-amlogic-s21xp-evidence-gap",
        "stock-amlogic-s21xp-evidence-gap",
    )
    assert not any("dcentos-amlogic-s21xp.bin" in item for item in s21xp.artifacts)
    assert rows["amlogic-s19xp"].toolbox_routes == ("stock-amlogic-s19xp-evidence-gap",)
    assert rows["amlogic-s19jxp"].toolbox_routes == ("stock-amlogic-s19jxp-evidence-gap",)
    assert not any("dcentos-amlogic-s19xp.bin" in item for item in rows["amlogic-s19xp"].artifacts)
    assert not any(
        "dcentos-amlogic-s19jxp.bin" in item for item in rows["amlogic-s19jxp"].artifacts
    )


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
    assert am2["sdcard_state"] == "artifact-generated-signature-untrusted-boot-blocked"
    assert am2["sd_boot_class"] == "Artifact generation only; operator boot unauthorized"
