# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import socket
import stat
import subprocess
from zipfile import ZIP_STORED, ZipFile, ZipInfo
import zlib

import pytest

from dcent_toolbox.core.epic_umcos_beagleboard_package import (
    EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE,
    EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE,
    EpicUmcosBeagleboardNandAnalysis,
    EpicUmcosPackageError,
    EpicUmcosZipMember,
    _parse_exact_crc_cpio,
    _parse_exact_zip,
    _parse_manifest,
    _parse_writer_script,
    _read_exact_source,
    _validate_padded_image,
    analyze_epic_umcos_beagleboard_package,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.source_relative


@pytest.fixture(scope="module")
def swu_bytes() -> bytes:
    return _parse_exact_zip(SOURCE.read_bytes(), EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.zip_member)


def test_exact_held_epic_swu_is_integrity_and_destructive_recipe_evidence_only() -> None:
    analysis = analyze_epic_umcos_beagleboard_package(repo_root=REPO_ROOT)

    assert analysis.state == ("exact-held-epic-swu-integrity-verified-all-writer-authority-denied")
    assert analysis.source_size_bytes == 29_601_504
    assert analysis.source_sha256 == (
        "f36f47a718fd7ecacc0eb2461c37ae9654506eeb3846ced5cd8609c4beb4c8ec"
    )
    assert analysis.zip_member.size_bytes == 29_601_280
    assert analysis.zip_member.sha256 == (
        "128e8cc6595a862cc6c4b8bfba94c7346e40c50225c0d7958d33459cec775506"
    )
    assert analysis.cpio_format == "070702 CRC-newc"
    assert tuple(member.name for member in analysis.cpio_members) == (
        "sw-description",
        "kernel-mtd11-postinstall.sh",
        "zImage.am335x-bone-antminer.padded",
        "TRAILER!!!",
    )
    assert analysis.cpio_members[2].size_bytes == 29_599_744
    assert analysis.cpio_members[2].data_offset == 0x544
    assert analysis.cpio_tail_zero_bytes == 64
    assert analysis.version == "1.22.0"
    assert analysis.updater_product == "antminer-beagleboard-umcos-bms-nand"
    assert analysis.hardware_compatibility == ("antminer-beagleboard-umcos-bms-nand-r1",)
    assert analysis.updater_target_contract_state.startswith("exact-unsigned")
    assert analysis.declared_image_sha256 == (
        "6e19bc293cbe82cf7941d84ec6e0a48e1d2530214c5c43864eec9590f980692b"
    )
    assert analysis.declared_script_sha256 == (
        "7b5e56917a89b8b161483a1e7ee918484f75c4c2e6941f84bb82794ba1ff4b29"
    )
    assert analysis.padded_image_trailing_zero_bytes == 1591
    assert analysis.observed_writer_commands == (
        "flash_erase /dev/mtd11 0 0",
        'nandwrite -p /dev/mtd11 "${IMAGE_PATH}"',
    )
    assert analysis.observed_writer_target == "/dev/mtd11"
    assert analysis.writer_recipe_state.startswith("exact-destructive")
    assert analysis.distribution_label == "ePIC UMC OS / PowerPlay v1.22.0"
    assert analysis.provenance_state.startswith("held-archive-and-research-record-only")
    assert analysis.integrity_state.startswith("exact-zip-swu")
    assert analysis.authentication_state.startswith("absent")
    assert analysis.exact_held_package_admitted is True
    assert analysis.package_integrity_verified is True
    assert analysis.package_authenticity_verified is False
    assert analysis.signed_sw_description_present is False
    assert analysis.release_provenance_verified is False
    assert analysis.updater_target_contract_verified is True
    assert analysis.physical_board_identity_proven is False
    assert analysis.antminer_model_identity_proven is False
    assert analysis.am335x_controller_identity_proven is False
    assert analysis.mtd11_geometry_proven is False
    assert analysis.recovery_outcome_verified is False
    assert analysis.package_extraction_authorized is False
    assert analysis.package_materialization_authorized is False
    assert analysis.new_toolbox_route_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.ota_update_authorized is False
    assert analysis.external_media_write_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.recovery_execution_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""


def test_unknown_target_is_refused_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.source_name

    with pytest.raises(EpicUmcosPackageError, match="unsupported exact"):
        analyze_epic_umcos_beagleboard_package("guessed-epic-target", missing)


def test_v1284_requires_an_explicit_source_and_exact_source_sha256(tmp_path: Path) -> None:
    profile = EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE
    with pytest.raises(EpicUmcosPackageError, match="explicit local source path"):
        analyze_epic_umcos_beagleboard_package(profile.evidence_target)

    source = tmp_path / profile.source_name
    with source.open("wb") as archive:
        archive.truncate(profile.source_size_bytes)
    with pytest.raises(EpicUmcosPackageError, match="source SHA256"):
        analyze_epic_umcos_beagleboard_package(profile.evidence_target, source)


def test_exact_v1284_joins_the_appended_fdt_to_the_existing_declaration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = os.environ.get("DCENT_EPIC_BBB_V1284_ZIP")
    if not source:
        pytest.skip("set DCENT_EPIC_BBB_V1284_ZIP to the exact local release ZIP")

    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only analyzer attempted a network or process action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    analysis = analyze_epic_umcos_beagleboard_package(
        EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE.evidence_target, Path(source),
    )
    assert isinstance(analysis, EpicUmcosBeagleboardNandAnalysis)
    assert analysis.version == "1.28.4"
    assert analysis.fdt_offset == 30_258_352
    declaration = analysis.nand_declaration
    assert declaration.profile_key == "epic-umcos-bb-v1.26.3-13part-declaration/v1"
    assert declaration.dtb_sha256 == "581d9a54ae0718ce08ac3df8a95607bf4580e99d5dd60acbc3a45d01fcc172af"
    assert len(declaration.partitions) == 13
    assert declaration.declared_epickernel.declared_bytes == 32 * 1024 * 1024
    assert declaration.preserved_epicdata in declaration.preserved_partitions
    assert all(row.live_mtd_device is None for row in declaration.partitions)
    assert analysis.package_integrity_verified
    assert not analysis.package_authenticity_verified
    assert not analysis.device_write_authorized
    assert not analysis.persistent_install_authorized


def test_wrong_source_basename_is_refused() -> None:
    with pytest.raises(EpicUmcosPackageError, match="basename"):
        analyze_epic_umcos_beagleboard_package(source=SOURCE.with_name("renamed.zip"))


def test_wrong_outer_hash_is_refused_before_zip_parse(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.zip"
    source.write_bytes(b"x")
    profile = replace(
        EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE,
        source_name="synthetic.zip",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(EpicUmcosPackageError, match="source SHA256"):
        _read_exact_source(source, profile)


def test_v1204_sibling_is_not_aliased_to_v1220(tmp_path: Path) -> None:
    sibling = (
        REPO_ROOT
        / "research/firmware-archive/epic-umcos/v1.20.4"
        / "powerplay-beagleboard-epic-antminer-update-v1.20.4-297ddfd7.zip"
    )
    source = tmp_path / EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.source_name
    source.write_bytes(sibling.read_bytes())

    with pytest.raises(EpicUmcosPackageError, match="source size|source SHA256"):
        analyze_epic_umcos_beagleboard_package(source=source)


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(EpicUmcosPackageError, match="symlink/reparse"):
        analyze_epic_umcos_beagleboard_package(source=link)


def _zip_bytes(infos: tuple[ZipInfo, ...]) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, mode="w") as archive:
        for info in infos:
            archive.writestr(info, b"x")
    return output.getvalue()


def _synthetic_contract(name: str = "exact.swu") -> EpicUmcosZipMember:
    return EpicUmcosZipMember(
        name,
        1,
        1,
        zlib.crc32(b"x"),
        hashlib.sha256(b"x").hexdigest(),
    )


def _exact_zip_info(name: str = "exact.swu") -> ZipInfo:
    info = ZipInfo(name, date_time=(2026, 6, 13, 10, 3, 2))
    info.compress_type = ZIP_STORED
    info.create_system = 3
    info.create_version = 30
    info.extract_version = 10
    info.external_attr = 0x81A40000
    return info


def test_zip_parser_accepts_one_exact_stored_regular_member() -> None:
    assert _parse_exact_zip(_zip_bytes((_exact_zip_info(),)), _synthetic_contract()) == b"x"


@pytest.mark.parametrize(
    "name",
    (
        "../exact.swu",
        "/exact.swu",
        "nested/exact.swu",
        "C:exact.swu",
        "wrong.swu",
    ),
)
def test_zip_parser_refuses_wrong_or_traversing_member(name: str) -> None:
    with pytest.raises(EpicUmcosPackageError, match="identity/structure"):
        _parse_exact_zip(_zip_bytes((_exact_zip_info(name),)), _synthetic_contract())


def test_zip_parser_refuses_extra_member_or_symlink_metadata() -> None:
    with pytest.raises(EpicUmcosPackageError, match="identity/structure"):
        _parse_exact_zip(
            _zip_bytes((_exact_zip_info(), _exact_zip_info("extra.swu"))),
            _synthetic_contract(),
        )

    info = _exact_zip_info()
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(EpicUmcosPackageError, match="identity/structure"):
        _parse_exact_zip(_zip_bytes((info,)), _synthetic_contract())


def _profile_for_swu(swu: bytearray):
    member = replace(
        EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.zip_member,
        sha256=hashlib.sha256(swu).hexdigest(),
    )
    return replace(EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE, zip_member=member)


def test_cpio_refuses_wrong_magic_traversal_and_nonzero_padding(
    swu_bytes: bytes,
) -> None:
    swu = bytearray(swu_bytes)
    swu[0] = ord("1")
    with pytest.raises(EpicUmcosPackageError, match="CRC-newc magic"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))

    swu = bytearray(swu_bytes)
    swu[110:124] = b"../evil-update"
    with pytest.raises(EpicUmcosPackageError, match="path/duplicate"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))

    swu = bytearray(swu_bytes)
    swu[110:124] = b"C:evil-update1"
    with pytest.raises(EpicUmcosPackageError, match="path/duplicate"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))

    swu = bytearray(swu_bytes)
    swu[125] = 1
    with pytest.raises(EpicUmcosPackageError, match="alignment padding"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))


def test_cpio_refuses_bad_checksum_out_of_bounds_and_wrong_metadata(
    swu_bytes: bytes,
) -> None:
    swu = bytearray(swu_bytes)
    swu[0x80] ^= 1
    with pytest.raises(EpicUmcosPackageError, match="additive checksum"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))

    swu = bytearray(swu_bytes)
    swu[54:62] = b"FFFFFFFF"
    with pytest.raises(EpicUmcosPackageError, match="out of bounds"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))

    swu = bytearray(swu_bytes)
    swu[46:54] = b"00000000"
    with pytest.raises(EpicUmcosPackageError, match="identity/geometry/hash"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))


def test_cpio_refuses_nonzero_archive_tail(swu_bytes: bytes) -> None:
    swu = bytearray(swu_bytes)
    swu[-1] = 1

    with pytest.raises(EpicUmcosPackageError, match="archive tail"):
        _parse_exact_crc_cpio(bytes(swu), _profile_for_swu(swu))


def test_manifest_and_destructive_script_mutations_are_refused(
    swu_bytes: bytes,
) -> None:
    payloads = _parse_exact_crc_cpio(swu_bytes, EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE)
    manifest = payloads["sw-description"].replace(b"1.22.0", b"9.99.9")
    with pytest.raises(EpicUmcosPackageError, match="target/writer contract"):
        _parse_manifest(manifest, EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE)

    script = payloads["kernel-mtd11-postinstall.sh"].replace(b"mtd11", b"mtd10")
    with pytest.raises(EpicUmcosPackageError, match="destructive writer recipe"):
        _parse_writer_script(script)


def test_padded_image_marker_and_zero_tail_mutations_are_refused(
    swu_bytes: bytes,
) -> None:
    payloads = _parse_exact_crc_cpio(swu_bytes, EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE)
    contract = EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.cpio_members[2]

    image = bytearray(payloads[contract.name])
    image[0] = 1
    mutated = replace(contract, sha256=hashlib.sha256(image).hexdigest())
    with pytest.raises(EpicUmcosPackageError, match="ARM entry marker"):
        _validate_padded_image(bytes(image), mutated)

    image = bytearray(payloads[contract.name])
    image[-1] = 1
    mutated = replace(contract, sha256=hashlib.sha256(image).hexdigest())
    with pytest.raises(EpicUmcosPackageError, match="zero-tail geometry"):
        _validate_padded_image(bytes(image), mutated)


def test_analysis_does_not_use_network_process_ota_or_writer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only ePIC SWU analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_epic_umcos_beagleboard_package(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.package_extraction_authorized is False
    assert analysis.package_materialization_authorized is False
    assert analysis.new_toolbox_route_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.ota_update_authorized is False
    assert analysis.external_media_write_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.recovery_execution_authorized is False
    assert analysis.persistent_install_authorized is False
