# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import socket
import subprocess
import tarfile

import pytest

from dcent_toolbox.core.amlogic_vendor_sd_bundle import (
    AMLOGIC_L9_VENDOR_SD_PROFILE,
    MANIFEST_NAME,
    AmlogicVendorSdError,
    AmlogicVendorSdMember,
    _parse_exact_tar,
    _read_exact_source,
    _validate_autoscript,
    _validate_semantics,
    analyze_amlogic_vendor_sd_bundle,
    materialize_amlogic_vendor_sd_bundle,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / AMLOGIC_L9_VENDOR_SD_PROFILE.source_relative


def test_exact_held_l9_bundle_is_admitted_only_as_incomplete_host_evidence() -> None:
    analysis = analyze_amlogic_vendor_sd_bundle(repo_root=REPO_ROOT)

    assert analysis.state == "exact-held-incomplete-vendor-sd-bundle-verified"
    assert analysis.source_size_bytes == 41_816_275
    assert analysis.source_sha256 == (
        "0d6efc84852df14e84f09df94d7c251008e88199c47e52be8a2f193768c3c582"
    )
    assert [member.name for member in analysis.members] == [
        "aml_autoscript",
        "aml_boot_package.enc",
        "aml_sdc_burn.UBOOT.ENC",
        "aml_sdc_burn.ini",
        "aml_upgrade_package_enc.img",
    ]
    assert analysis.autoscript_format == "legacy-u-boot-script-crc-valid"
    assert "nand erase.part boot" in analysis.autoscript_destructive_commands
    assert "saveenv" in analysis.autoscript_destructive_commands
    assert analysis.burn_configuration_observations[:2] == (
        "erase_bootloader=1",
        "erase_flash=1",
    )
    assert analysis.lfs_pointer_oid_sha256 == (
        "5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691"
    )
    assert analysis.lfs_pointer_expected_size_bytes == 818_688
    assert analysis.bundle_complete is False
    assert analysis.physical_board_identity_proven is False
    assert analysis.exact_vendor_recovery_verified is False
    assert analysis.host_materialization_authorized is True
    assert analysis.external_media_write_authorized is False
    assert analysis.operator_boot_authorized is False
    assert analysis.vendor_writer_execution_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""
    assert any("LFS pointer" in blocker for blocker in analysis.blockers)
    assert any("physical board identity" in blocker for blocker in analysis.blockers)


def test_wrong_target_is_refused_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / AMLOGIC_L9_VENDOR_SD_PROFILE.source_name

    with pytest.raises(AmlogicVendorSdError, match="unsupported exact"):
        analyze_amlogic_vendor_sd_bundle("amlogic-guessed-model", missing)


def test_wrong_outer_hash_is_refused_before_tar_parsing(tmp_path: Path) -> None:
    source = tmp_path / AMLOGIC_L9_VENDOR_SD_PROFILE.source_name
    source.write_bytes(b"x" * AMLOGIC_L9_VENDOR_SD_PROFILE.source_size_bytes)

    with pytest.raises(AmlogicVendorSdError, match="source SHA256"):
        analyze_amlogic_vendor_sd_bundle(source=source)


def test_wrong_source_name_is_refused() -> None:
    with pytest.raises(AmlogicVendorSdError, match="basename"):
        analyze_amlogic_vendor_sd_bundle(source=SOURCE.with_name("renamed.tar.gz"))


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / AMLOGIC_L9_VENDOR_SD_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(AmlogicVendorSdError, match="symlink/reparse"):
        analyze_amlogic_vendor_sd_bundle(source=link)


def _tar_bytes(members: tuple[tarfile.TarInfo, ...]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for member in members:
            data = io.BytesIO(b"x" * member.size) if member.isreg() else None
            archive.addfile(member, data)
    return output.getvalue()


def _member(name: str = "exact") -> AmlogicVendorSdMember:
    return AmlogicVendorSdMember(name, 1, hashlib.sha256(b"x").hexdigest(), "test")


def test_tar_parser_accepts_only_exact_regular_profile() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1

    assert _parse_exact_tar(_tar_bytes((info,)), (_member(),)) == {"exact": b"x"}


@pytest.mark.parametrize("name", ("../exact", "/exact", "nested/exact", "wrong"))
def test_tar_parser_refuses_wrong_or_traversing_member(name: str) -> None:
    info = tarfile.TarInfo(name)
    info.size = 1

    with pytest.raises(AmlogicVendorSdError, match="order/identity"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),))


def test_tar_parser_refuses_duplicate_member() -> None:
    first = tarfile.TarInfo("exact")
    first.size = 1
    second = tarfile.TarInfo("exact")
    second.size = 1

    with pytest.raises(AmlogicVendorSdError, match="order/identity|count"):
        _parse_exact_tar(_tar_bytes((first, second)), (_member(),))


@pytest.mark.parametrize("member_type", (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE))
def test_tar_parser_refuses_links_and_special_members(member_type: bytes) -> None:
    info = tarfile.TarInfo("exact")
    info.type = member_type
    info.size = 0
    info.linkname = "elsewhere" if member_type in {tarfile.SYMTYPE, tarfile.LNKTYPE} else ""

    with pytest.raises(AmlogicVendorSdError, match="structure"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),))


def test_tar_parser_refuses_member_hash_mismatch() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1
    contract = replace(_member(), sha256="0" * 64)

    with pytest.raises(AmlogicVendorSdError, match="member SHA256"):
        _parse_exact_tar(_tar_bytes((info,)), (contract,))


def _exact_held_members() -> dict[str, bytes]:
    archive_bytes = _read_exact_source(SOURCE, AMLOGIC_L9_VENDOR_SD_PROFILE)
    return _parse_exact_tar(archive_bytes, AMLOGIC_L9_VENDOR_SD_PROFILE.members)


def test_semantics_refuse_bootloader_bytes_other_than_exact_lfs_pointer() -> None:
    members = _exact_held_members()
    members["aml_sdc_burn.UBOOT.ENC"] = b"not-the-pinned-lfs-pointer"

    with pytest.raises(AmlogicVendorSdError, match="exact LFS pointer"):
        _validate_semantics(members)


def test_semantics_refuse_autoscript_crc_or_recipe_mutation() -> None:
    members = _exact_held_members()
    autoscript = bytearray(members["aml_autoscript"])
    autoscript[-1] ^= 1

    with pytest.raises(AmlogicVendorSdError, match="legacy-image contract"):
        _validate_autoscript(bytes(autoscript))


def test_semantics_refuse_missing_destructive_burn_marker() -> None:
    members = _exact_held_members()
    members["aml_sdc_burn.ini"] = members["aml_sdc_burn.ini"].replace(
        b"erase_flash         =1", b"erase_flash         =0"
    )

    with pytest.raises(AmlogicVendorSdError, match="burn configuration"):
        _validate_semantics(members)


def test_plan_and_ack_gate_create_no_output(tmp_path: Path) -> None:
    planned_output = tmp_path / "plan"
    plan = materialize_amlogic_vendor_sd_bundle(
        planned_output,
        repo_root=REPO_ROOT,
    )
    refused_output = tmp_path / "refused"
    refused = materialize_amlogic_vendor_sd_bundle(
        refused_output,
        repo_root=REPO_ROOT,
        execute=True,
    )

    assert plan.state == "plan-ready-incomplete-host-evidence-only"
    assert plan.success is True
    assert refused.state == "acknowledgement-required"
    assert refused.success is False
    assert not planned_output.exists()
    assert not refused_output.exists()


def test_exact_members_materialize_only_to_a_new_host_directory(tmp_path: Path) -> None:
    output = tmp_path / "l9-incomplete-host-evidence"

    result = materialize_amlogic_vendor_sd_bundle(
        output,
        repo_root=REPO_ROOT,
        execute=True,
        acknowledge_incomplete_vendor_bundle=True,
    )

    assert result.state == "exact-incomplete-host-evidence-materialized-readback-verified"
    assert result.success is True
    for member in result.analysis.members:
        data = (output / member.name).read_bytes()
        assert len(data) == member.size_bytes
        assert hashlib.sha256(data).hexdigest() == member.sha256
    manifest = json.loads((output / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["host_materialization_only"] is True
    assert manifest["bundle_complete"] is False
    assert manifest["bootloader_member_is_lfs_pointer"] is True
    assert manifest["exact_vendor_recovery_verified"] is False
    assert manifest["external_media_write_authorized"] is False
    assert manifest["operator_boot_authorized"] is False
    assert manifest["vendor_writer_execution_authorized"] is False
    assert manifest["dcent_payload_substitution_authorized"] is False
    assert manifest["persistent_install_authorized"] is False

    with pytest.raises(AmlogicVendorSdError, match="must not already exist"):
        materialize_amlogic_vendor_sd_bundle(output, repo_root=REPO_ROOT)


@pytest.mark.parametrize(
    "output",
    (
        Path(r"\\.\PhysicalDrive0"),
        Path(r"\\?\GLOBALROOT\Device\Harddisk0\evidence"),
        Path("NUL.evidence"),
        Path("evidence:stream"),
    ),
)
def test_device_and_special_output_names_are_refused(output: Path) -> None:
    with pytest.raises(AmlogicVendorSdError, match="device|reserved|stream"):
        materialize_amlogic_vendor_sd_bundle(output, repo_root=REPO_ROOT)


def test_analysis_has_no_network_or_process_surface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("offline host analyzer attempted an external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_amlogic_vendor_sd_bundle(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.vendor_writer_execution_authorized is False


def test_exact_source_reader_rejects_a_synthetic_cross_profile(tmp_path: Path) -> None:
    source = tmp_path / "other.tar.gz"
    source.write_bytes(b"x")
    profile = replace(
        AMLOGIC_L9_VENDOR_SD_PROFILE,
        source_name="other.tar.gz",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(AmlogicVendorSdError, match="source SHA256"):
        _read_exact_source(source, profile)
