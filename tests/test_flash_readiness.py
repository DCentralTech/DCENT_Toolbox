"""F-7 (Sweep-v3 PR-084) regression pins for the flash-readiness matrix.

These tests preserve the historical `structural-na` serialized state and
unchanged card-write gates. That legacy label is not proof that an AML path
can never exist. Exact host input preparation is separately implemented and
does not promote custom-card, hardware or install authority. BCB100 and
Xilinx recovery-only cells retain their separate states.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import SUPPORTED_TARGETS as AML_S19_STOCK_TARGETS
from dcent_toolbox.core.flash_readiness import (
    SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
    SDCARD_STATE_STRUCTURAL_NA,
    build_flash_readiness,
    build_flash_readiness_dict,
)


def _rows_by_board_target():
    return {r.board_target: r for r in build_flash_readiness()}


def test_amlogic_and_cv1835_sd_states_keep_write_commands_unavailable():
    expected = {
        "amlogic": SDCARD_STATE_STRUCTURAL_NA,
        "cv1835": SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
    }
    exact_model_commands = {
        **dict.fromkeys(AML_S19_STOCK_TARGETS, ("dcent sdcard boot-inputs ",)),
        "amlogic-s21imm": ("dcent sdcard boot-inputs ",),
        "amlogic-t21": ("dcent sdcard boot-inputs ", "dcent sdcard t21-aml-model ",
                         "dcent sdcard amlogic-model-boot-bundle "),
        "am3-s19-classic": ("dcent sdcard s19-nbs1902-model ", "dcent sdcard boot-inputs "),
        "am3-s19jpro-plus-nopic": ("dcent sdcard boot-inputs ", "dcent sdcard s19j-pro-plus-nopic-aml-model ",
                                  "dcent sdcard amlogic-model-boot-bundle "),
        "am3-s19jpro-nopic": ("dcent sdcard boot-inputs ", "dcent sdcard amlogic-model-boot-bundle ",
                            *(f"dcent sdcard s19jpro-bhb{number}-aml-model " for number in (42603, 42631, 42651))),
        **{f"am3-s19jpro-nopic-bhb{number}": (
            f"dcent sdcard s19jpro-bhb{number}-aml-model ", "dcent sdcard amlogic-model-boot-bundle ",
        ) for number in (42603, 42631, 42651)},
        "cv1835-s19xpplus": ("dcent sdcard s19xpplus-model ",),
        "cv1835-s19jxp-bhb56804-dash": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-model "),
        "cv1835-s19pro": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-model "),
        "cv1835-s21plus-hydro": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-model "),
        "cv1835-t21": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-model "),
        "cv1835-t21-bhb68701-dash": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-model "),
        "cv1835-s19kpro-nopic-bhb56902-dash": ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-nopic-model "),
        "cv1835-u3s21exph": ("dcent sdcard cvitek-model ",),
        **{target: ("dcent sdcard boot-inputs ", "dcent sdcard cvitek-nopic-model ")
           for target in ("cv1835-s19jpro-nopic", "cv1835-s19jpro-plus-nopic", "cv1835-s19kpro-nopic")},
    }
    for row in build_flash_readiness():
        if row.board_family in expected:
            state = (SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED if row.board_target in exact_model_commands
                     else expected[row.board_family])
            assert row.sdcard_state == state, row.board_target
            if row.board_family == "amlogic":
                assert row.sdcard_commands == ()
            for command in (*row.sdcard_commands, *row.source_inspection_commands):
                if command.startswith("dcent sdcard "):
                    prefix = exact_model_commands.get(row.board_target, "dcent sdcard boot-inputs ")
                    assert command.startswith(prefix)
                    assert row.evidence_route_host_file_materialization_available
                    assert not row.evidence_route_block_device_write_authorized
                    assert not row.install_route_available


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


def test_amlogic_s19j_pro_plus_signed_model_binds_bhb42612_to_its_exact_target():
    rows = _rows_by_board_target()
    exact = rows["am3-s19jpro-plus-nopic"]
    assert exact.model_hashboard_selectors == ("BHB42612",)
    assert any(command.startswith("dcent sdcard s19j-pro-plus-nopic-aml-model prepare ")
               for command in exact.source_inspection_commands)
    assert not exact.sdcard_commands
    assert not exact.install_route_available and not exact.evidence_route_block_device_write_authorized
    parent = rows["am3-s19jpro-nopic"]
    assert parent.model_hashboard_selectors == ("BHB42603", "BHB42631", "BHB42651")
    for hashboard in parent.model_hashboard_selectors:
        target = f"am3-s19jpro-nopic-{hashboard.lower()}"
        model = rows[target]
        assert model.model_hashboard_selectors == (hashboard,)
        assert not model.install_route_available and not model.evidence_route_block_device_write_authorized
        assert any(f"--board-target {target} " in command for command in parent.source_inspection_commands)


def test_bcb100_diagnostic_media_is_discoverable_as_host_preparation():
    rows = _rows_by_board_target()
    assert "bcb100-s19jpro" in rows, "BCB100 row must exist in the matrix"
    bcb = rows["bcb100-s19jpro"]
    assert bcb.board_family == "bcb100"
    assert bcb.sdcard_state != SDCARD_STATE_STRUCTURAL_NA
    assert bcb.sdcard_state == "diagnostic-model-verified-physical-boot-pending"
    assert bcb.toolbox_state == "qualified-diagnostic-image-local-preparation"
    assert bcb.evidence_route_host_file_materialization_available is True
    assert bcb.evidence_route_block_device_write_authorized is False
    assert bcb.install_route_available is False
    assert any("--board-target bcb100-s19jpro" in cmd and "--output" in cmd
               for cmd in bcb.sdcard_commands)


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


@pytest.mark.parametrize(("target", "ceiling"), [
    ("am2-s19-88", "independently-verified-ordinary-host-inputs"),
    ("am2-s19pro-hydro", "signed-idle-cpu-model"),
    ("am2-s19pro-plus-hydro", "signed-idle-cpu-model"),
    ("am2-s19xp-hydro", "signed-idle-cpu-model"),
    ("am2-u3s21exph", "signed-idle-cpu-model"),
    ("am2-s19xp-plus-hydro", "signed-idle-cpu-model"),
    ("am2-s19exp-hydro", "signed-idle-cpu-model"),
    ("am2-t19pro-hydro", "signed-idle-cpu-model"),
    ("am2-t19-hydro", "signed-idle-cpu-model"),
    ("am2-s19-hydro", "signed-idle-cpu-model"),
    ("am2-s21-hydro", "signed-idle-cpu-model"),
    ("am2-s19apro", "signed-idle-cpu-model"),
    ("am2-s19i", "independently-verified-ordinary-host-inputs"),
    ("am2-xil-s21e-xp-hydro", "signed-idle-cpu-model"),
    ("am2-s21xp-hydro", "signed-idle-cpu-model"),
    ("am2-s21plus-hydro", "signed-idle-cpu-model"),
    ("am2-s21e-hydro", "signed-idle-cpu-model"),
])
def test_zynq_stock_handoff_is_discoverable_without_a_write_route(target, ceiling):
    from dcent_toolbox.core.zynq_stock_boot_inputs import SUPPORTED_TARGETS

    assert target in SUPPORTED_TARGETS
    row = _rows_by_board_target()[target]
    assert row.toolbox_state == "authenticated-stock-input-export"
    assert row.proof_ceiling == ceiling
    assert row.evidence_route_host_file_materialization_available is True
    assert row.evidence_route_block_device_write_authorized is False
    assert row.install_route_available is False
    assert row.customer_writable is False
    assert row.flash_allowed is False
    assert all(f"--board-target {target} " in command for command in row.sdcard_commands[:3])
    assert all("--device" not in command for command in row.sdcard_commands)
    assert any(f"boot-inputs verify --board-target {target} " in command for command in row.sdcard_commands)
    if target == "am2-s19-88":
        assert row.control_board == "Xilinx Zynq BHB42801"
        assert row.artifacts[0] == "Antminer-S19-merge-release-20221227070716.bmu"
        assert "boot-inputs resume" in row.sdcard_commands[3]
        assert not row.mining_claimed
    if target == "am2-s19xp-hydro":
        assert "Antminer-S19-XP-Hyd.-merge-release-20230908041025.bmu" in row.artifacts
        assert "Antminer-S19-XP-Hyd.-merge-release-20240924062054.bmu" in row.artifacts
    if target == "am2-s19exp-hydro":
        assert "Antminer-S19e-XP-Hyd.-release-202406241812.bmu" in row.artifacts
        assert not row.mining_claimed
    if target == "am2-t19pro-hydro":
        assert "Antminer-T19-Pro-Hyd.-release-202404171359.bmu" in row.artifacts
        assert not row.mining_claimed
    if target == "am2-t19-hydro":
        assert "Antminer-T19-Hydro-release-202212121629.bmu" in row.artifacts
        assert not row.mining_claimed
    if target == "am2-s19-hydro":
        assert "Antminer-S19-Hydro-release-202212170935.bmu" in row.artifacts
        assert not row.mining_claimed
    if target == "am2-s21xp-hydro":
        assert "Antminer-S21-XP-Hyd.-release-202410111643.bmu" in row.artifacts
        assert "FR-1.70(260108-S21 XP Hyd.).bmu" in row.artifacts
    if target == "am2-s21-hydro":
        assert "Antminer-S21-Hyd.-release-202405191051.bmu" in row.artifacts
        assert "FR-1.20(260224-S21 Hyd.).bmu" in row.artifacts
        assert tuple(command.split()[3] for command in row.sdcard_commands) == ("inspect", "export", "verify")
    if target == "am2-s19apro":
        assert "Antminer-S19a-Pro-release-202212061831.bmu" in row.artifacts
        assert row.control_board == "Xilinx Zynq BHB28501"
        assert row.sdcard_commands[0].startswith(f"dcent sdcard install --board-target {target} ")
        assert row.sdcard_commands[0].endswith(" --dry-run")
        assert tuple(command.split()[3] for command in row.sdcard_commands if "sdcard boot-inputs" in command) == (
            "resume", "verify", "inspect", "export", "verify",
        )
    if target == "am2-s19i":
        assert "ANTMINER-S19i-release-202104272304.bmu" in row.artifacts
        assert row.control_board == "Xilinx Zynq NBS2003"
        assert row.sdcard_state == "stock-input-export-only"
        assert tuple(command.split()[3] for command in row.sdcard_commands) == ("inspect", "export", "verify")
    if target == "am2-xil-s21e-xp-hydro":
        assert "Antminer-S21e-XP-Hyd.-release-202501061507.bmu" in row.artifacts
        assert "FR-1.56(260227-S21e XP Hyd.).bmu" in row.artifacts
    if target == "am2-s21plus-hydro":
        assert "Antminer-S21+-Hyd.-merge-release-20250219073020.bmu" in row.artifacts
        assert "FR-1.23(251024-S21+ Hyd.).bmu" in row.artifacts


def test_all_exact_held_xilinx_archives_remain_visible():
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
        if profile.board_target in {"am2-s17e", "am2-s17plus", "am2-t17e", "am2-t17plus"}:
            assert any(profile.relative_path in artifact for artifact in row.artifacts)
            assert f"dcent recovery xilinx-held {profile.board_target} --json" in row.sdcard_commands
        elif profile.board_target == "am2-xil-s21e-xp-hydro":
            assert sum(entry.board_target == profile.board_target for entry in build_flash_readiness()) == 1
            assert any(profile.relative_path in artifact and profile.sha256 in artifact for artifact in row.artifacts)
            assert f"dcent recovery xilinx-held {profile.board_target} --json" in row.sdcard_commands
        elif profile.board_target == "am2-xil-s19j-xp":
            assert row.toolbox_state == "authenticated-stock-input-export"
            assert row.verdict == "idle-cpu-model-only"
            assert row.evidence_route_host_file_materialization_available
            assert not row.install_route_available and not row.evidence_route_block_device_write_authorized
            assert f"dcent recovery xilinx {profile.board_target} --json" in row.sdcard_commands
        elif profile.board_target in {"am2-xil-s19j", "am2-xil-s19xp", "am2-xil-s19jpro-plus"}:
            assert row.toolbox_state == "authenticated-stock-input-export"
            assert row.verdict == "independently-rooted-stock-inputs"
            assert row.evidence_route_host_file_materialization_available
            assert not row.install_route_available and not row.evidence_route_block_device_write_authorized
            assert f"dcent recovery xilinx {profile.board_target} --json" in row.sdcard_commands
        elif profile.board_target in AM2_XILINX_RECOVERY_PROFILES:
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


def test_qualified_native_rows_offer_exact_host_settings_and_recovery_commands():
    rows = build_flash_readiness()
    targets = {"am1-s15", "am1-t15", "am2-s17e", "am2-t17e", "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
               "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19"}
    signed = [row for row in rows if row.sdcard_state == "signed-native-sd-model-qualified"]
    assert {row.board_target for row in signed} == targets and len(signed) == len(targets)
    for row in signed:
        install, prepare, first_boot, update = row.sdcard_commands[:4]
        assert install.endswith("--release-version 0.10.0 --dry-run")
        assert all(f"--board-target {row.board_target} " in command
                   for command in (install, prepare, first_boot, update))
        assert "current-native prepare" in prepare and "sdcard first-boot" in first_boot
        assert "current-native update" in update and "--current-image" in update
        assert row.customer_writable is True and row.install_route_available is True
        assert row.flash_allowed is False and row.mining_claimed is False
        assert row.evidence_route_persistent_install_authorized is False


def test_bm1397_sd_guidance_keeps_the_stock_first_install_requirement():
    from dcent_toolbox.core.board_install_advisor import advisor_families_for_model
    from dcent_toolbox.core.stock_ota_coverage import build_stock_ota_coverage

    models = {"am2-s17p": "S17 Pro", "am2-s17plus": "S17+", "am2-t17": "T17", "am2-t17plus": "T17+"}
    stock_cases = {row["board_target"]: row for row in build_stock_ota_coverage()["rows"]}
    for target, model in models.items():
        candidates = advisor_families_for_model(model)
        exact = next(row for row in candidates if row["board_target"] == target)
        assert exact["signed_native_sd"]["plan_command"].startswith(f"dcent sdcard install --board-target {target} ")
        stock = stock_cases[target]
        assert stock["matrix_target"] == target and stock["ota_class"] == "first_install_capsule_missing"
        assert stock["authorizes_execution"] is False and stock["install_authorization"] == "lab_only"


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


def test_s21_readiness_points_to_the_exact_signed_management_check():
    rows = _rows_by_board_target()
    command = "dcent sdcard install --board-target am3-s21 --payload <image.img> --dry-run"
    assert any(command in step for step in rows["amlogic-s21"].next_steps)
    for target in ("amlogic-s21pro", "amlogic-s21xp", "s21-hydro-xil"):
        assert not any(command in step for step in rows[target].next_steps)


@pytest.mark.parametrize(("target", "note", "siblings"), [
    ("am3-s19xp-plus", "s19-xp-plus-air-amlogic-management-model.md",
     ("amlogic-s19xp", "am2-s19xp-plus-hydro", "amlogic-s21plus")),
    ("am3-s19-88", "s19-88-amlogic-management-model.md", ("am2-s19-88", "am3-s19xp-plus")),
    ("am3-s19-126", "s19-126-amlogic-management-model.md", ("am2-s19-88", "am3-s19-88")),
    ("am3-s19jplus", "s19j-plus-amlogic-management-model.md", ("am3-bb-s19j-plus", "amlogic-s19jproplus")),
    ("am3-s19pro-aml", "s19-pro-amlogic-management-model.md", ("am2-s19pro", "am3-bb-s19pro")),
])
def test_s19_management_model_readiness_lists_the_exact_verifier(target, note, siblings):
    rows = _rows_by_board_target()
    row = rows[target]
    assert row.next_steps[0] == (
        "python3 projects/dcentos/scripts/build_s21_immersion_management_model.py verify "
        f"--board {target} --output <owned-model-directory> --public-key <independently-selected-test-public.pem>"
    )
    if target in AML_S19_STOCK_TARGETS:
        assert all(f"--board-target {target} " in cmd for cmd in row.source_inspection_commands)
        assert len(row.source_inspection_commands) == 4
        assert row.next_steps[1:] == row.source_inspection_commands[:1]
        assert "signed opaque datafile" in row.proof_ceiling
    else:
        assert len(row.next_steps) == 1
        assert not row.sdcard_commands
        assert not row.source_inspection_commands
        assert row.proof_ceiling == "signed management CPU model"
    assert row.evidence_route_kind == "signed-management-cpu-model"
    assert row.artifacts[0].endswith(note)
    assert not row.toolbox_routes
    for flag in ("install_route_available", "customer_writable", "flash_allowed", "mining_claimed",
                 "evidence_route_device_contact_authorized", "evidence_route_network_contact_authorized",
                 "evidence_route_block_device_write_authorized", "evidence_route_persistent_install_authorized"):
        assert getattr(row, flag) is False
    for sibling in siblings:
        assert not any(f"--board {target} " in step for step in rows[sibling].next_steps)


def test_s19_pro_hydro_120_readiness_names_held_scope_without_a_stock_kit():
    row = _rows_by_board_target()["am2-xil-s19pro-hydro-120"]
    assert row.model == "Antminer S19 Pro Hydro (120)"
    assert row.proof_ceiling == "exact held vendor archive custody"
    assert row.install_route_available is False and not row.toolbox_routes
    assert row.next_steps == (
        "dcent recovery xilinx-held am2-xil-s19pro-hydro-120 --json",
        "dcent board-advisor --board-target am2-s19pro-hydro-120",
    )


def test_s23_amlogic_readiness_has_two_exact_stock_inputs_and_no_write_route():
    rows = _rows_by_board_target()
    for target, artifact in (
        ("amlogic-s23", "FR-1.29(260819-S23 Hyd.).bmu"),
        ("amlogic-u3s23h", "FR-1.38(260817-U3S23H).bmu"),
    ):
        row = rows[target]
        assert row.artifacts[0] == artifact
        if target == "amlogic-s23":
            assert row.artifacts[1].endswith("s23-hydro-signed-model-card.md")
            assert all(command.startswith("dcent sdcard s23-hydro-model ") for command in row.next_steps[1:3])
        else:
            assert row.artifacts[1].endswith("u3s23h-signed-model-card.md")
            assert all(command.startswith("dcent sdcard u3s23h-model ") for command in row.next_steps[1:3])
        bundle_prepare, bundle_verify, bundle_copy, bundle_resume = row.next_steps[3:]
        assert bundle_prepare.startswith(f"dcent sdcard s23-amlogic-boot-bundle prepare --board-target {target} ")
        assert bundle_verify.startswith(f"dcent sdcard s23-amlogic-boot-bundle verify --board-target {target} ")
        assert bundle_copy.startswith(f"dcent sdcard s23-amlogic-boot-bundle copy --board-target {target} ")
        assert bundle_resume.startswith(f"dcent sdcard s23-amlogic-boot-bundle resume --board-target {target} ")
        assert f"--expect-stock-board {target}" in row.next_steps[0]
        assert row.sdcard_commands == ()
        assert row.install_route_available is False
        assert row.flash_allowed is False
        assert row.mining_claimed is False
    assert "--expect-stock-board" not in " ".join(rows["am2-s23e-u2h"].next_steps)


def test_s23e_u2h_readiness_exposes_ordinary_file_export_and_model_proof():
    rows = _rows_by_board_target()
    row = rows["am2-s23e-u2h"].to_dict()
    command = "dcent sdcard install --board-target am2-s23e-u2h --payload <stock.bmu>"
    assert row["sdcard_commands"][:2] == [
        f"{command} --dry-run", f"{command} --output <new-input-dir>",
    ]
    assert [line.split()[3] for line in row["sdcard_commands"][2:5]] == ["verify", "prepare", "recover"]
    assert [line.split()[3] for line in row["sdcard_commands"][5:]] == ["inspect", "export", "resume", "verify"]
    assert all("--model-fit-checker" not in line for line in row["sdcard_commands"])
    assert all("--board-target am2-s23e-u2h" in line for line in row["sdcard_commands"])
    assert row["proof_ceiling"] == "signed-qemu-loader-kernel-and-model-data-recovery"
    assert row["evidence_route_host_file_materialization_available"] is True
    for field in (
        "install_route_available", "customer_writable", "flash_allowed", "mining_claimed",
        "evidence_route_device_contact_authorized", "evidence_route_network_contact_authorized",
        "evidence_route_block_device_write_authorized", "evidence_route_persistent_install_authorized",
    ):
        assert row[field] is False
    assert not row["toolbox_routes"]
    assert all("am2-s23e-u2h" not in cmd for cmd in rows["s21-hydro-xil"].sdcard_commands)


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
