# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import io
import json
from pathlib import Path
import socket
import subprocess
import tarfile

import pytest

from dcent_toolbox.core.am2_xilinx_recovery import (
    AM2_XILINX_RECOVERY_PROFILES,
    Am2XilinxRecoveryError,
    _tar_gzip_single_raw_image,
    analyze_am2_xilinx_recovery,
    prepare_am2_xilinx_recovery_artifact,
)
from dcent_toolbox.core.am2_xilinx_held_media_census import HELD_XILINX_MEDIA


REPO_ROOT = Path(__file__).resolve().parents[3]
ARCHIVE_ROOT = REPO_ROOT / "research/firmware-archive"
HELD_RAW_RECOVERY_TARGETS = tuple(
    sorted(set(HELD_XILINX_MEDIA) & set(AM2_XILINX_RECOVERY_PROFILES))
)


def test_t21_xilinx_recovery_identity_is_bm1368_not_bm1370() -> None:
    assert AM2_XILINX_RECOVERY_PROFILES["am2-xil-t21"].asic == "BM1368"


@pytest.mark.parametrize(
    ("target", "marker"),
    (
        ("am2-xil-l7", "dbd7"),
        ("am2-xil-s19", "10b9"),
        ("am2-xil-s19j", "fbc2"),
        ("am2-xil-s19jpro", "9cc9"),
        ("am2-xil-s19pro", "c3e5"),
        ("am2-xil-s19xp", "5ac9"),
        ("am2-xil-t19", "61cc"),
        ("am2-xil-t21", "d6cb"),
        ("am2-xil-s21-hydro", "2cc2"),
    ),
)
def test_exact_modern_xilinx_recovery_profiles_verify_without_inheritance(
    target: str,
    marker: str,
) -> None:
    analysis = analyze_am2_xilinx_recovery(target, repo_root=REPO_ROOT)

    assert analysis.state == "exact-vendor-recovery-image-verified"
    assert analysis.exact_vendor_recovery_verified is True
    assert analysis.artifact_materialization_supported is True
    assert analysis.partition_layout_state == "exact-mbr-three-partition"
    assert analysis.fat_state == "exact-fat16-anthillos-artifact-set"
    assert analysis.image_size_bytes == 52_429_312
    assert analysis.boot_marker_hex == marker
    assert len(analysis.artifacts) == 10
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.block_device_write == "none"
    assert analysis.external_media_write_authorized is False
    assert analysis.operator_boot_authorized is False
    assert analysis.vendor_nand_execution_authorized is False
    assert analysis.persistent_storage_write_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.rank38_followable is False
    assert analysis.console_proof_state.startswith("absent-")
    assert analysis.canonical_artifact_id == (
        f"vendor-recovery-image:sha256:{analysis.image_sha256}"
    )
    assert analysis.alias_of == ""
    assert "does not establish" in analysis.artifact_compatibility_invariant
    assert "sha256-pinned" in analysis.artifact_lineage_state
    assert "trust root" in analysis.signature_trust_state
    assert "no console" in analysis.boot_semantics_state
    assert "unverified" in analysis.installer_semantics_state
    assert any("target-unique" in item for item in analysis.blockers)


def test_default_workspace_root_finds_held_recovery_source() -> None:
    analysis = analyze_am2_xilinx_recovery("am2-xil-s19j")

    assert analysis.state == "exact-vendor-recovery-image-verified"
    assert analysis.source_path


def test_all_modern_held_xilinx_archives_are_exact_recovery_profiles() -> None:
    assert len(HELD_RAW_RECOVERY_TARGETS) == 19


def test_unregistered_l7_profile_is_exact_vendor_recovery_only() -> None:
    profile = AM2_XILINX_RECOVERY_PROFILES["am2-xil-l7"]
    analysis = analyze_am2_xilinx_recovery("am2-xil-l7", repo_root=REPO_ROOT)

    assert profile.dcent_build_target == ""
    assert analysis.model == "Antminer L7"
    assert analysis.state == "exact-vendor-recovery-image-verified"
    assert analysis.source_kind == "tar-gzip"
    assert analysis.source_sha256 == (
        "29818a589c72aebc5a0128ace6c7fd8366a27b64e2eed256501ec63095bfe599"
    )
    assert analysis.image_sha256 == (
        "00f38de3d8bbddbfe00e797b845874bca9a8114d4f92186843797fe7e1a0e74f"
    )
    assert analysis.boot_marker_hex == "dbd7"
    by_name = {item.name: item for item in analysis.artifacts}
    assert by_name["BOOT.BIN"].sha256 == (
        "2775a25fd9b97e7d7dcc30b8bd35eed2f9d760014a96c059eca85a638856d95e"
    )
    assert by_name["update.image.gz"].size_bytes == 13_070_075
    assert by_name["update.image.gz"].sha256 == (
        "1709924d75a9d37fe3c24c1ff6c5c736b4fe027dbfa7f0d161cd017c5a2a1b24"
    )
    assert by_name["update.image.gz.sig"].sha256 == (
        "77349e3adf0e6d8edcf4c6dc957933cf8d588abd0a0a53a21498a1ca1c1b8b1f"
    )
    assert analysis.external_media_write_authorized is False
    assert analysis.operator_boot_authorized is False
    assert analysis.vendor_nand_execution_authorized is False
    assert analysis.persistent_storage_write_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False


@pytest.mark.parametrize("target", HELD_RAW_RECOVERY_TARGETS)
def test_exact_held_tar_recovery_profiles_validate_inner_disk(target: str) -> None:
    analysis = analyze_am2_xilinx_recovery(target, repo_root=REPO_ROOT)

    assert analysis.state == "exact-vendor-recovery-image-verified"
    assert analysis.source_kind == "tar-gzip"
    assert analysis.image_size_bytes == 52_429_312
    assert len(analysis.artifacts) == 10
    assert analysis.artifact_materialization_supported is True
    assert analysis.block_device_write == "none"
    assert analysis.persistent_storage_write_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.rank38_followable is False
    assert analysis.console_proof_state == "absent-no-retained-target-console-transcript"
    assert "no DCENT boot" in analysis.proof_ceiling


@pytest.mark.parametrize("target", ("am2-xil-s17", "am2-xil-t17"))
def test_s17_t17_exact_loose_archives_remain_nonbootable(target: str) -> None:
    analysis = analyze_am2_xilinx_recovery(target, repo_root=REPO_ROOT)

    assert analysis.state == "exact-legacy-files-verified-first-stage-missing"
    assert analysis.exact_vendor_recovery_verified is False
    assert analysis.artifact_materialization_supported is False
    assert analysis.partition_layout_state == "not-present"
    assert analysis.fat_state == "loose-files-only"
    assert {item.name for item in analysis.artifacts} >= {
        "devicetree.dtb",
        "uImage",
        "uramdisk.image.gz",
    }
    assert any("no BOOT.bin" in item for item in analysis.blockers)
    assert analysis.persistent_storage_write_authorized is False


def test_only_exact_existing_dcent_targets_are_reported() -> None:
    by_target = AM2_XILINX_RECOVERY_PROFILES

    assert by_target["am2-xil-s19jpro"].dcent_build_target == "am2-s19j"
    assert by_target["am2-xil-s19pro"].dcent_build_target == "am2-s19pro"
    assert by_target["am2-xil-s17"].dcent_build_target == "am2-s17p"
    for target in (
        "am2-xil-t17",
        "am2-xil-l7",
        "am2-xil-s19",
        "am2-xil-s19j",
        "am2-xil-s19xp",
        "am2-xil-t19",
        "am2-xil-t21",
        "am2-xil-s21-hydro",
    ):
        assert by_target[target].dcent_build_target == ""


def test_cross_target_source_is_refused_before_any_output(tmp_path: Path) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19-xil-sd-v1.2.6-install.zip"
    output = tmp_path / "wrong.img"

    with pytest.raises(Am2XilinxRecoveryError, match="source SHA256"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-t19",
            source,
            output,
            execute=True,
            acknowledge_vendor_nand_installer=True,
        )

    assert not output.exists()
    assert not Path(f"{output}.manifest.json").exists()


def test_l7_profile_rejects_a_sibling_xilinx_archive_before_output(tmp_path: Path) -> None:
    source = REPO_ROOT / AM2_XILINX_RECOVERY_PROFILES["am2-xil-s19-88"].source_relative
    output = tmp_path / "wrong-l7.img"

    with pytest.raises(Am2XilinxRecoveryError, match="source SHA256"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-l7",
            source,
            output,
            execute=True,
            acknowledge_vendor_nand_installer=True,
        )

    assert not output.exists()
    assert not Path(f"{output}.manifest.json").exists()


def test_default_is_plan_only_and_ack_gate_precedes_output(tmp_path: Path) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19j-xil-sd-v1.2.6-install.zip"
    output = tmp_path / "recovery.img"

    plan = prepare_am2_xilinx_recovery_artifact(
        "am2-xil-s19j",
        source,
        output,
    )
    refused = prepare_am2_xilinx_recovery_artifact(
        "am2-xil-s19j",
        source,
        output,
        execute=True,
    )

    assert plan.state == "plan-ready-no-output"
    assert plan.success is True
    assert refused.state == "acknowledgement-required"
    assert refused.success is False
    assert not output.exists()
    assert not Path(f"{output}.manifest.json").exists()


def test_plan_preflight_refuses_stale_output_without_mutation(tmp_path: Path) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19j-xil-sd-v1.2.6-install.zip"
    output = tmp_path / "recovery.img"
    output.write_bytes(b"stale-owner-data")

    with pytest.raises(Am2XilinxRecoveryError, match="stale output refused"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-s19j",
            source,
            output,
            execute=False,
        )

    assert output.read_bytes() == b"stale-owner-data"
    assert not Path(f"{output}.manifest.json").exists()


def test_plan_preflight_refuses_stale_manifest_without_mutation(tmp_path: Path) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19j-xil-sd-v1.2.6-install.zip"
    output = tmp_path / "recovery.img"
    manifest = Path(f"{output}.manifest.json")
    manifest.write_bytes(b"stale-manifest")

    with pytest.raises(Am2XilinxRecoveryError, match="stale output refused"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-s19j",
            source,
            output,
            execute=False,
        )

    assert not output.exists()
    assert manifest.read_bytes() == b"stale-manifest"


def test_plan_preflight_refuses_output_alias_of_raw_source() -> None:
    profile = AM2_XILINX_RECOVERY_PROFILES["am2-xil-s19j"]
    source = REPO_ROOT / profile.default_raw_relative

    with pytest.raises(Am2XilinxRecoveryError, match="alias the recovery source"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-s19j",
            source,
            source,
            execute=False,
        )


@pytest.mark.parametrize(
    "output",
    (
        Path(r"\\.\PhysicalDrive0"),
        Path(r"\\?\GLOBALROOT\Device\Harddisk0\recovery.img"),
        Path("NUL.img"),
        Path("protected-source.img:recovery.img"),
    ),
)
def test_plan_preflight_refuses_device_namespace_outputs(output: Path) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19j-xil-sd-v1.2.6-install.zip"

    with pytest.raises(Am2XilinxRecoveryError, match="device|UNC|alternate data stream"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-s19j",
            source,
            output,
            execute=False,
        )


def test_exact_vendor_image_is_exclusive_created_and_readback_bound(
    tmp_path: Path,
) -> None:
    source = ARCHIVE_ROOT / "SD-awesome-s19j-xil-sd-v1.2.6-install.zip"
    output = tmp_path / "recovery.img"

    result = prepare_am2_xilinx_recovery_artifact(
        "am2-xil-s19j",
        source,
        output,
        execute=True,
        acknowledge_vendor_nand_installer=True,
    )

    assert result.state == "artifact-generated-readback-verified"
    assert result.success is True
    assert output.stat().st_size == 52_429_312
    assert result.output_sha256 == (
        "a7ae0f7b2b7c47d0586940cc9701b9b2a44f861381d01dcd31f81c618f5e5a85"
    )
    manifest = json.loads(Path(result.manifest_path).read_text(encoding="utf-8"))
    assert manifest["target"] == "am2-xil-s19j"
    assert manifest["image_sha256"] == result.output_sha256
    assert manifest["proof_stage"] == "artifact_generated"
    assert manifest["vendor_nand_mutation_possible"] is True
    assert manifest["requires_exact_hardware_identity_before_media_use"] is True
    assert manifest["dcent_payload_substitution_authorized"] is False
    assert manifest["block_device_write_authorized"] is False
    assert manifest["persistent_storage_write_authorized"] is False
    assert manifest["external_media_write_authorized"] is False
    assert manifest["operator_boot_authorized"] is False
    assert manifest["vendor_nand_execution_authorized"] is False
    assert manifest["boot_witnessed"] is False
    assert manifest["rank38_followable"] is False
    assert manifest["console_proof_state"].startswith("absent-")
    assert manifest["canonical_artifact_id"] == (
        f"vendor-recovery-image:sha256:{result.output_sha256}"
    )
    assert "does not establish" in manifest["artifact_compatibility_invariant"]

    with pytest.raises(Am2XilinxRecoveryError, match="must not already exist"):
        prepare_am2_xilinx_recovery_artifact(
            "am2-xil-s19j",
            source,
            output,
            execute=True,
            acknowledge_vendor_nand_installer=True,
        )
    assert output.stat().st_size == 52_429_312


def test_held_tar_vendor_image_materializes_exact_inner_bytes(tmp_path: Path) -> None:
    target = "am2-xil-s19-88"
    source = REPO_ROOT / HELD_XILINX_MEDIA[target].relative_path
    source_before = source.read_bytes()
    output = tmp_path / "s19-88-vendor-recovery.img"

    result = prepare_am2_xilinx_recovery_artifact(
        target,
        source,
        output,
        execute=True,
        acknowledge_vendor_nand_installer=True,
    )

    assert result.state == "artifact-generated-readback-verified"
    assert result.output_sha256 == AM2_XILINX_RECOVERY_PROFILES[target].image_sha256
    assert source.read_bytes() == source_before
    manifest = json.loads(Path(result.manifest_path).read_text(encoding="utf-8"))
    assert manifest["source_kind"] == "tar-gzip"
    assert manifest["vendor_nand_mutation_possible"] is True
    assert manifest["dcent_payload_substitution_authorized"] is False
    assert manifest["block_device_write_authorized"] is False
    assert manifest["persistent_storage_write_authorized"] is False
    assert manifest["boot_witnessed"] is False


def test_unregistered_l7_materializes_only_a_non_authorizing_host_file(
    tmp_path: Path,
) -> None:
    target = "am2-xil-l7"
    profile = AM2_XILINX_RECOVERY_PROFILES[target]
    source = REPO_ROOT / profile.source_relative
    source_before = source.read_bytes()
    output = tmp_path / "l7-vendor-recovery.img"

    result = prepare_am2_xilinx_recovery_artifact(
        target,
        source,
        output,
        execute=True,
        acknowledge_vendor_nand_installer=True,
    )

    assert result.state == "artifact-generated-readback-verified"
    assert result.output_sha256 == profile.image_sha256
    assert output.stat().st_size == 52_429_312
    assert result.analysis.dcent_build_target == ""
    assert result.external_media_write_authorized is False
    assert result.operator_boot_authorized is False
    assert result.vendor_nand_execution_authorized is False
    assert result.persistent_storage_write_authorized is False
    assert result.dcent_payload_substitution_authorized is False
    manifest = json.loads(Path(result.manifest_path).read_text(encoding="utf-8"))
    assert manifest["target"] == target
    assert manifest["image_sha256"] == profile.image_sha256
    assert manifest["block_device_write_authorized"] is False
    assert manifest["operator_boot_authorized"] is False
    assert manifest["vendor_nand_execution_authorized"] is False
    assert manifest["persistent_storage_write_authorized"] is False
    assert manifest["dcent_payload_substitution_authorized"] is False
    assert source.read_bytes() == source_before


def _synthetic_tar(*members: tarfile.TarInfo) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for member in members:
            data = None if not member.isreg() else io.BytesIO(b"x" * member.size)
            archive.addfile(member, data)
    return output.getvalue()


@pytest.mark.parametrize(
    "members",
    (
        (tarfile.TarInfo("../recovery.img"),),
        (tarfile.TarInfo("wrong.img"),),
        (tarfile.TarInfo("recovery.img"), tarfile.TarInfo("extra.img")),
    ),
)
def test_tar_recovery_parser_refuses_nonexact_member_contract(
    members: tuple[tarfile.TarInfo, ...],
) -> None:
    for member in members:
        member.size = 1

    with pytest.raises(Am2XilinxRecoveryError, match="exactly one|identity/type/size"):
        _tar_gzip_single_raw_image(_synthetic_tar(*members), "recovery.img")


def test_tar_recovery_parser_refuses_link_member() -> None:
    member = tarfile.TarInfo("recovery.img")
    member.type = tarfile.SYMTYPE
    member.linkname = "elsewhere.img"

    with pytest.raises(Am2XilinxRecoveryError, match="identity/type/size"):
        _tar_gzip_single_raw_image(_synthetic_tar(member), "recovery.img")


def test_unknown_target_and_unpinned_source_fail_typed(tmp_path: Path) -> None:
    with pytest.raises(Am2XilinxRecoveryError, match="unsupported exact"):
        analyze_am2_xilinx_recovery("am2-xil-guess", repo_root=REPO_ROOT)

    unpinned = tmp_path / "unknown.zip"
    unpinned.write_bytes(b"PK\x03\x04untrusted")
    with pytest.raises(Am2XilinxRecoveryError, match="source SHA256"):
        analyze_am2_xilinx_recovery("am2-xil-s19", unpinned)


def test_analysis_never_uses_network_or_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("offline AM2 recovery analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_am2_xilinx_recovery("am2-xil-t21", repo_root=REPO_ROOT)

    assert analysis.exact_vendor_recovery_verified is True
    assert analysis.device_contact == "none"
    assert analysis.execution_state == "not_started"
