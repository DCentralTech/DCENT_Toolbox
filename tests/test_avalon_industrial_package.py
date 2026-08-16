# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
from pathlib import Path
import socket
import stat
import struct
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

import pytest

from dcent_toolbox.core.avalon_industrial_package import (
    AVALON_A15XI_PACKAGE_PROFILE,
    AvalonIndustrialError,
    AvalonIndustrialMember,
    _parse_aup,
    _parse_exact_zip,
    _read_exact_source,
    analyze_avalon_industrial_package,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / AVALON_A15XI_PACKAGE_PROFILE.source_relative


def test_exact_held_a15xi_package_is_integrity_evidence_only() -> None:
    analysis = analyze_avalon_industrial_package(repo_root=REPO_ROOT)

    assert analysis.state == (
        "exact-held-avalon-aup-integrity-verified-authentication-install-denied"
    )
    assert analysis.source_size_bytes == 1_084_763
    assert analysis.source_sha256 == (
        "9fa5ad9ce40ca1284462beaeb83ba1459291a47c96d0a8fb018a8f30695ca6b9"
    )
    assert analysis.zip_member.size_bytes == 1_084_301
    assert analysis.zip_member.sha256 == (
        "f48d42c6c8942041735a209e585f6ad85d59c37ba480882ab1f521fcdec7ff75"
    )
    assert analysis.archive_product_label == "A15xI liquid-cooled"
    assert analysis.archive_asic_label == "A3197S"
    assert analysis.archive_label_state == ("filename-only-not-physical-or-cryptographic-identity")
    assert analysis.aup_format_version == 2
    assert analysis.aup_header_size_bytes == 200
    assert analysis.firmware_version == "24090201_25462b2_03d0d8f"
    assert analysis.hardware_ids == ("MM4v2_X3_LC",)
    assert analysis.software_ids == ("MM319", "MM319_OOW")
    assert analysis.updater_target_contract_state == "exact-aup-declared-identifiers-only"
    assert analysis.payload_size_bytes == 1_084_101
    assert analysis.payload_crc32 == "0x8b6a49c0"
    assert analysis.header_crc32 == "0x3f204022"
    assert analysis.aes_enable == 1
    assert analysis.app_size_bytes == 1_084_064
    assert analysis.k210_trailer_sha256 == (
        "82629c7be0c5b3812917974484942b0edd8c65aea9b1b630d647a86bca6743a6"
    )
    assert analysis.first_ciphertext_block_hex == "2a1ffede6fef83cb246788b090d2607e"
    assert analysis.payload_state.startswith("opaque-aes-enable-1")
    assert analysis.integrity_state == "zip-crc-aup-crcs-and-k210-sha256-self-consistent"
    assert analysis.authentication_state.startswith("absent-at-aup-container-layer")
    assert analysis.writer_semantics_state.startswith("absent-package")
    assert analysis.recovery_semantics_state.startswith("not-proven")
    assert analysis.exact_held_package_admitted is True
    assert analysis.package_integrity_verified is True
    assert analysis.package_authenticity_verified is False
    assert analysis.physical_product_identity_proven is False
    assert analysis.asic_identity_proven is False
    assert analysis.package_materialization_authorized is False
    assert analysis.new_toolbox_route_authorized is False
    assert analysis.live_upgrade_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""


def test_unknown_target_is_refused_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / AVALON_A15XI_PACKAGE_PROFILE.source_name

    with pytest.raises(AvalonIndustrialError, match="unsupported exact"):
        analyze_avalon_industrial_package("avalon-guessed-model", missing)


def test_wrong_source_basename_is_refused() -> None:
    with pytest.raises(AvalonIndustrialError, match="basename"):
        analyze_avalon_industrial_package(source=SOURCE.with_name("renamed.zip"))


def test_wrong_outer_hash_is_refused_before_zip_parse(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.zip"
    source.write_bytes(b"x")
    profile = replace(
        AVALON_A15XI_PACKAGE_PROFILE,
        source_name="synthetic.zip",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(AvalonIndustrialError, match="source SHA256"):
        _read_exact_source(source, profile)


def test_sibling_avalon_model_is_not_aliased_to_a15xi(tmp_path: Path) -> None:
    sibling = (
        REPO_ROOT
        / "research/firmware-archive/avalon-industrial"
        / "A15x-A3197S-Temp702408280125462b23a3e74f-93e9.zip"
    )
    source = tmp_path / AVALON_A15XI_PACKAGE_PROFILE.source_name
    source.write_bytes(sibling.read_bytes())

    with pytest.raises(AvalonIndustrialError, match="source size|source SHA256"):
        analyze_avalon_industrial_package(source=source)


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / AVALON_A15XI_PACKAGE_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(AvalonIndustrialError, match="symlink/reparse"):
        analyze_avalon_industrial_package(source=link)


def _zip_bytes(infos: tuple[ZipInfo, ...]) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, mode="w") as archive:
        for info in infos:
            archive.writestr(info, b"x")
    return output.getvalue()


def _synthetic_contract(name: str = "exact.aup") -> AvalonIndustrialMember:
    return AvalonIndustrialMember(name, 1, 3, zlib.crc32(b"x"), hashlib.sha256(b"x").hexdigest())


def _exact_zip_info(name: str = "exact.aup") -> ZipInfo:
    info = ZipInfo(name, date_time=(2024, 9, 24, 20, 52, 14))
    info.compress_type = ZIP_DEFLATED
    info.create_system = 0
    info.external_attr = 32
    return info


def test_zip_parser_accepts_one_exact_regular_member() -> None:
    assert _parse_exact_zip(_zip_bytes((_exact_zip_info(),)), _synthetic_contract()) == b"x"


@pytest.mark.parametrize("name", ("../exact.aup", "/exact.aup", "nested/exact.aup", "wrong.aup"))
def test_zip_parser_refuses_wrong_or_traversing_member(name: str) -> None:
    with pytest.raises(AvalonIndustrialError, match="identity/structure"):
        _parse_exact_zip(_zip_bytes((_exact_zip_info(name),)), _synthetic_contract())


def test_zip_parser_refuses_duplicate_or_extra_member() -> None:
    with pytest.raises(AvalonIndustrialError, match="identity/structure"):
        _parse_exact_zip(
            _zip_bytes((_exact_zip_info(), _exact_zip_info("extra.aup"))),
            _synthetic_contract(),
        )


def test_zip_parser_refuses_symlink_metadata() -> None:
    info = _exact_zip_info()
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16

    with pytest.raises(AvalonIndustrialError, match="identity/structure"):
        _parse_exact_zip(_zip_bytes((info,)), _synthetic_contract())


def _exact_aup() -> bytes:
    raw = _read_exact_source(SOURCE, AVALON_A15XI_PACKAGE_PROFILE)
    return _parse_exact_zip(raw, AVALON_A15XI_PACKAGE_PROFILE.member)


def _repair_aup_crcs(aup: bytearray) -> None:
    payload = aup[200:]
    struct.pack_into("<I", aup, 88, zlib.crc32(payload) & 0xFFFFFFFF)
    struct.pack_into("<I", aup, 196, zlib.crc32(aup[:196]) & 0xFFFFFFFF)


def _profile_for_repaired_crc(aup: bytearray):
    return replace(
        AVALON_A15XI_PACKAGE_PROFILE,
        payload_crc32=struct.unpack_from("<I", aup, 88)[0],
        header_crc32=struct.unpack_from("<I", aup, 196)[0],
    )


def test_aup_header_crc_and_target_mutation_are_refused() -> None:
    aup = bytearray(_exact_aup())
    aup[196] ^= 1
    with pytest.raises(AvalonIndustrialError, match="header/target/CRC"):
        _parse_aup(bytes(aup), AVALON_A15XI_PACKAGE_PROFILE)

    aup = bytearray(_exact_aup())
    aup[100:112] = b"MM4v2_X3_AIR"
    _repair_aup_crcs(aup)
    with pytest.raises(AvalonIndustrialError, match="header/target/CRC"):
        _parse_aup(bytes(aup), AVALON_A15XI_PACKAGE_PROFILE)


def test_k210_sha_or_aes_marker_mutation_is_refused_even_with_repaired_crcs() -> None:
    aup = bytearray(_exact_aup())
    aup[-1] ^= 1
    _repair_aup_crcs(aup)
    with pytest.raises(AvalonIndustrialError, match="K210 payload integrity"):
        _parse_aup(bytes(aup), _profile_for_repaired_crc(aup))

    aup = bytearray(_exact_aup())
    aup[200] = 0
    payload = aup[200:]
    payload[-32:] = hashlib.sha256(payload[:-32]).digest()
    aup[200:] = payload
    _repair_aup_crcs(aup)
    with pytest.raises(AvalonIndustrialError, match="K210 payload integrity"):
        _parse_aup(bytes(aup), _profile_for_repaired_crc(aup))


def test_analysis_does_not_use_network_process_or_live_upgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only AUP analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_avalon_industrial_package(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.package_materialization_authorized is False
    assert analysis.new_toolbox_route_authorized is False
    assert analysis.live_upgrade_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False
