# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import struct
import zipfile

import pytest

from dcent_toolbox.core import am2_xilinx_held_media_census as census


REGISTERED_TARGETS = {
    "am2-s17e",
    "am2-s17plus",
    "am2-t17e",
    "am2-t17plus",
}

ADDITIONAL_TARGETS = {
    "am2-xil-s19-88",
    "am2-xil-s19-hydro",
    "am2-xil-s19a",
    "am2-xil-s19apro",
    "am2-xil-s19e-xp-hydro",
    "am2-xil-s19i",
    "am2-xil-s19j-plus",
    "am2-xil-s19j-xp",
    "am2-xil-s19jpro-plus",
    "am2-xil-s19kpro",
    "am2-xil-s19pro-a",
    "am2-xil-s19pro-hydro",
    "am2-xil-s19pro-hydro-120",
    "am2-xil-s19pro-plus-hydro",
    "am2-xil-s19xp-hydro",
    "am2-xil-t19-hydro",
    "am2-xil-t19pro-hydro",
    "am2-xil-s21plus-hydro",
    "am2-xil-s21xp-hydro",
    "am2-xil-s21e-xp-hydro",
}


def _profile_for(path: Path, *, member_names: tuple[str, ...]) -> census.XilinxHeldMediaProfile:
    payload = path.read_bytes()
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
    return census.XilinxHeldMediaProfile(
        board_target="test-xilinx-media",
        model="Test Xilinx Media",
        relative_path=path.name,
        size_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        archive_format="zip",
        expected_member_count=len(infos),
        expected_regular_member_count=sum(not info.is_dir() for info in infos),
        expected_total_declared_bytes=sum(info.file_size for info in infos),
        expected_member_names=member_names,
        registered_policy_target=False,
        evidence_ceiling="synthetic test evidence only",
    )


def _write_zip(path: Path, member_name: str = "payload.img") -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member_name, b"bounded test payload")


def _write_single_bmu(path: Path) -> tuple[bytes, bytes]:
    boot = b"boot"
    kernel = b"kernel"
    header = bytearray(2048)
    header[0] = 0x26
    header[2:10] = (0x0123456789ABCDEF).to_bytes(8, "little")
    header[11:13] = struct.pack(">H", 0xC000)
    header[13:21] = b"20260809"
    header[1304] = 2
    header[1309:1314] = bytes([0]) + struct.pack(">I", len(boot))
    header[1314:1319] = bytes([2]) + struct.pack(">I", len(kernel))
    # Component bytes, two component signatures, then the master signature.
    path.write_bytes(bytes(header) + boot + kernel + bytes(3 * 256))
    return boot, kernel


def _install_profile(
    monkeypatch: pytest.MonkeyPatch,
    profile: census.XilinxHeldMediaProfile,
) -> None:
    monkeypatch.setattr(census, "HELD_XILINX_MEDIA", {profile.board_target: profile})


def test_ledger_has_four_registered_and_twenty_additional_targets() -> None:
    profiles = census.held_xilinx_media_profiles()

    assert len(profiles) == 24
    assert {profile.board_target for profile in profiles} == (
        REGISTERED_TARGETS | ADDITIONAL_TARGETS
    )
    assert {
        profile.board_target for profile in profiles if profile.registered_policy_target
    } == REGISTERED_TARGETS
    assert all(profile.size_bytes > 0 for profile in profiles)
    assert all(len(profile.sha256) == 64 for profile in profiles)


def test_s21e_xp_hydro_profile_pins_exact_single_bmu_and_components() -> None:
    profile = census.HELD_XILINX_MEDIA["am2-xil-s21e-xp-hydro"]

    assert profile.archive_format == "single-bmu"
    assert profile.size_bytes == 18_155_947
    assert profile.sha256 == ("e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491")
    assert profile.expected_firmware_version == "20250106"
    assert profile.expected_miner_type_hash == 0x7AC599F8D7CEF945
    assert profile.expected_content_bitmap == 0xFE00
    assert len(profile.expected_component_sha256) == 7
    assert profile.registered_policy_target is False
    assert "this census invocation proves" in profile.evidence_ceiling
    assert "separate read-only S21e boot/rootfs analyzer is not run here" in (
        profile.evidence_ceiling
    )


def test_registered_profiles_pin_exact_held_archives() -> None:
    expected = {
        "am2-s17plus": (
            "antminer/older_models/SD_Antminer-S17+-2.0.4-original.zip",
            34_294_608,
            "1f5ebc1fef812803a0ea8b6184bf1bb2c162a0c49bae42fc257a1d955aa2fca9",
        ),
        "am2-t17plus": (
            "antminer/older_models/SD_Antminer-T17+-2.0.4-original.zip",
            34_277_451,
            "a28b7eabcff289af1a771c216b0dc83e3d5ea716fec30d73f04c51586d3915ea",
        ),
        "am2-s17e": (
            "stock/x17/s17e/SD-S17e.zip",
            48_844_056,
            "74b8b553e39b487a382cb7f1a6def12ba06630bfb6923640650db953fe9f2bbc",
        ),
        "am2-t17e": (
            "stock/x17/t17e/SD_T17e.zip",
            48_748_519,
            "5eca68d32fbe724b43a2e66ba9d7d8102efa3f41dee67442c2bbc2d95eb8f238",
        ),
    }

    for target, (path_suffix, size, sha256) in expected.items():
        profile = census.HELD_XILINX_MEDIA[target]
        assert profile.relative_path.replace("\\", "/").endswith(path_suffix)
        assert profile.size_bytes == size
        assert profile.sha256 == sha256


def test_verified_archive_remains_analysis_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "sample.zip"
    _write_zip(archive_path)
    profile = _profile_for(archive_path, member_names=("payload.img",))
    _install_profile(monkeypatch, profile)

    result = census.analyze_xilinx_held_media(profile.board_target, tmp_path)

    assert result.archive_identity_verified is True
    assert result.archive_metadata_verified is True
    assert result.analysis_authorized is True
    assert result.materialization_authorized is False
    assert result.external_media_write_authorized is False
    assert result.operator_boot_authorized is False
    assert result.dcent_payload_substitution_authorized is False
    assert result.dcent_install_authorized is False
    assert result.persistent_install_authorized is False
    assert result.cold_boot_witnessed is False
    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert result.execution_state == "not_started"
    assert result.members[0].name == "payload.img"
    assert not (tmp_path / "payload.img").exists()


def test_single_bmu_header_and_component_hashes_are_bounded_and_pinned(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "sample.bmu"
    boot, kernel = _write_single_bmu(archive_path)
    payload = archive_path.read_bytes()
    profile = census.XilinxHeldMediaProfile(
        board_target="test-single-bmu",
        model="Test single BMU",
        relative_path=archive_path.name,
        size_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        archive_format="single-bmu",
        expected_member_count=2,
        expected_regular_member_count=2,
        expected_total_declared_bytes=len(boot) + len(kernel),
        expected_member_names=("BOOT.bin", "uImage"),
        registered_policy_target=False,
        evidence_ceiling="synthetic test evidence only",
        expected_firmware_version="20260809",
        expected_miner_type_hash=0x0123456789ABCDEF,
        expected_content_bitmap=0xC000,
        expected_component_sha256=(
            hashlib.sha256(boot).hexdigest(),
            hashlib.sha256(kernel).hexdigest(),
        ),
    )
    _install_profile(monkeypatch, profile)

    result = census.analyze_xilinx_held_media(profile.board_target, tmp_path)

    assert result.firmware_version == "20260809"
    assert result.miner_type_header_hash == 0x0123456789ABCDEF
    assert result.content_bitmap == 0xC000
    assert result.component_sha256 == profile.expected_component_sha256
    assert tuple(member.name for member in result.members) == ("BOOT.bin", "uImage")
    assert result.materialization_authorized is False


def test_hash_mismatch_is_refused_before_metadata_admission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "sample.zip"
    _write_zip(archive_path)
    profile = _profile_for(archive_path, member_names=("payload.img",))
    profile = census.XilinxHeldMediaProfile(**{**profile.__dict__, "sha256": "0" * 64})
    _install_profile(monkeypatch, profile)

    with pytest.raises(census.XilinxHeldMediaError, match="size/SHA256 ledger"):
        census.analyze_xilinx_held_media(profile.board_target, tmp_path)


def test_traversal_member_is_refused_without_materialization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "sample.zip"
    _write_zip(archive_path, "../escape.img")
    profile = _profile_for(archive_path, member_names=("../escape.img",))
    _install_profile(monkeypatch, profile)

    with pytest.raises(census.XilinxHeldMediaError, match="unsafe archive member"):
        census.analyze_xilinx_held_media(profile.board_target, tmp_path)
    assert not (tmp_path.parent / "escape.img").exists()


def test_zip_symlink_member_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "sample.zip"
    info = zipfile.ZipInfo("payload.img")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(info, "target.img")
    profile = _profile_for(archive_path, member_names=("payload.img",))
    _install_profile(monkeypatch, profile)

    with pytest.raises(census.XilinxHeldMediaError, match="ZIP symlink"):
        census.analyze_xilinx_held_media(profile.board_target, tmp_path)


def test_source_symlink_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_path = tmp_path / "real.zip"
    archive_path = tmp_path / "sample.zip"
    _write_zip(real_path)
    try:
        archive_path.symlink_to(real_path)
    except OSError:
        pytest.skip("creating symlinks is not permitted on this host")
    profile = _profile_for(real_path, member_names=("payload.img",))
    profile = census.XilinxHeldMediaProfile(
        **{**profile.__dict__, "relative_path": archive_path.name}
    )
    _install_profile(monkeypatch, profile)

    with pytest.raises(census.XilinxHeldMediaError, match="non-symlink"):
        census.analyze_xilinx_held_media(profile.board_target, tmp_path)


def test_source_hardlink_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_path = tmp_path / "real.zip"
    archive_path = tmp_path / "sample.zip"
    _write_zip(real_path)
    try:
        os.link(real_path, archive_path)
    except OSError:
        pytest.skip("creating hard links is not permitted on this host")
    profile = _profile_for(archive_path, member_names=("payload.img",))
    _install_profile(monkeypatch, profile)

    with pytest.raises(census.XilinxHeldMediaError, match="hard-link aliases"):
        census.analyze_xilinx_held_media(profile.board_target, tmp_path)


def test_unknown_target_is_refused_without_filesystem_contact(tmp_path: Path) -> None:
    with pytest.raises(census.XilinxHeldMediaError, match="unsupported held"):
        census.analyze_xilinx_held_media("am2-not-held", tmp_path / "missing")
