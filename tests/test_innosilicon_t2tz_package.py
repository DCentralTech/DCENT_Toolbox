# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
from pathlib import Path
import socket
import subprocess
import tarfile

import pytest

from dcent_toolbox.core.innosilicon_t2tz_package import (
    INNOSILICON_T2TZ_PACKAGE_PROFILE,
    InnosiliconT2tzError,
    InnosiliconT2tzMember,
    _parse_exact_tar,
    _read_exact_source,
    _validate_rootfs,
    _validate_uimage,
    _validate_writer,
    _verify,
    analyze_innosilicon_t2tz_package,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_relative


def test_exact_held_package_is_vnish_t2tz_integrity_evidence_only() -> None:
    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)

    assert analysis.state == "exact-held-vnish-t2tz-package-integrity-verified-install-denied"
    assert analysis.source_size_bytes == 15_605_760
    assert analysis.source_sha256 == (
        "381208bb47789d4886e2d52d2b910c5b7b360facc094b951854962785249c166"
    )
    assert analysis.hardware_model_claim == "Innosilicon T2TZ"
    assert analysis.software_vendor == "VNish"
    assert analysis.software_version == "3.1.9"
    assert "misleading" in analysis.archive_filename_attribution
    assert analysis.exact_payload_identity_state == "exact-rootfs-marker-inno-t2tz-vnish-3.1.9"
    assert analysis.payload_signature_state == "verified-rsa-pkcs1v15-sha256"
    assert analysis.signer_signature_state == "verified-against-held-vnish-master"
    assert analysis.bootstrap_signature_state == "verified-against-held-vnish-master"
    assert analysis.signer_integrity_state == "internally-consistent-held-vnish-chain"
    assert analysis.external_provenance_state == "not-independently-first-party-anchored"
    assert analysis.signer_key_spki_sha256 == (
        "5d7e27a3dd13f5fc639c5dd34e3c4204a8e10f24f6b2b1d17a81fa291514ea49"
    )
    assert analysis.held_master_key_spki_sha256 == (
        "3c85a88f006b7a4b8866296068faaca2889177f0049468151da6728b6b59af4b"
    )
    assert analysis.rootfs_format == "ubi-v1-exact-159-peb"
    assert analysis.rootfs_peb_size_bytes == 131_072
    assert analysis.rootfs_peb_count == 159
    assert analysis.kernel_name == "Linux-4.14.0-inno-g8c75082"
    assert analysis.model_gate_state == "absent-in-exact-writer"
    assert analysis.exact_held_package_admitted is True
    assert analysis.vendor_package_integrity_verified is True
    assert analysis.vendor_package_provenance_verified is False
    assert analysis.physical_board_identity_proven is False
    assert analysis.package_materialization_authorized is False
    assert analysis.toolbox_route_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""


def test_exact_writer_map_is_descriptive_and_complete() -> None:
    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    by_device = {write.device: write for write in analysis.storage_writes}

    assert set(by_device) == {
        "/dev/mtd0",
        "/dev/mtd1",
        "/dev/mtd2",
        "/dev/mtd4",
        "/dev/mtd5",
        "/dev/mtd6",
        "/dev/mtd7",
    }
    assert by_device["/dev/mtd0"].payload == "spl.bin"
    assert by_device["/dev/mtd0"].payload_size_bytes == 4_096
    assert by_device["/dev/mtd1"].payload == "u-boot.bin"
    assert by_device["/dev/mtd2"].payload == "u-boot.bin"
    assert by_device["/dev/mtd4"].payload == "uImage"
    assert by_device["/dev/mtd5"].payload == "uImage"
    assert by_device["/dev/mtd6"].payload == "rootfs.ubi"
    assert by_device["/dev/mtd7"].payload == "rootfs.ubi"
    assert all(
        "target" in write.condition or write.device == "/dev/mtd0" for write in by_device.values()
    )
    assert analysis.environment_mutations == (
        "fw_setenv update_flag 1 after u-boot write",
        "fw_setenv image_flag to the opposite A/B slot",
    )
    assert any("no T2TZ" in blocker for blocker in analysis.blockers)
    assert analysis.device_write_authorized is False


def test_unknown_target_fails_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name

    with pytest.raises(InnosiliconT2tzError, match="unsupported exact"):
        analyze_innosilicon_t2tz_package("innosilicon-guessed-model", missing)


def test_wrong_source_basename_is_refused() -> None:
    with pytest.raises(InnosiliconT2tzError, match="basename"):
        analyze_innosilicon_t2tz_package(source=SOURCE.with_name("renamed.tar"))


def test_wrong_outer_hash_is_refused_before_tar_parse(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.tar"
    source.write_bytes(b"x")
    profile = replace(
        INNOSILICON_T2TZ_PACKAGE_PROFILE,
        source_name="synthetic.tar",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(InnosiliconT2tzError, match="source SHA256"):
        _read_exact_source(source, profile)


def test_similarly_named_gzip_variant_is_not_aliased_to_exact_profile(
    tmp_path: Path,
) -> None:
    sibling = (
        REPO_ROOT
        / "research/firmware-archive/vnish-farm-2026-05-01"
        / "inno-t2tz-original-v3.1.9-update.tar.gz"
    )
    source = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name
    source.write_bytes(sibling.read_bytes())

    with pytest.raises(InnosiliconT2tzError, match="source size|source SHA256"):
        analyze_innosilicon_t2tz_package(source=source)


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(InnosiliconT2tzError, match="symlink/reparse"):
        analyze_innosilicon_t2tz_package(source=link)


def _member(name: str = "exact") -> InnosiliconT2tzMember:
    return InnosiliconT2tzMember(name, 1, hashlib.sha256(b"x").hexdigest(), "test")


def _tar_bytes(members: tuple[tarfile.TarInfo, ...], *, mode: str = "w:") -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as archive:
        for member in members:
            data = io.BytesIO(b"x" * member.size) if member.isreg() else None
            archive.addfile(member, data)
    return output.getvalue()


def test_exact_tar_parser_accepts_one_exact_regular_member() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1

    assert _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar") == {
        "exact": b"x"
    }


@pytest.mark.parametrize("name", ("../exact", "/exact", "nested/exact", "wrong"))
def test_tar_parser_refuses_wrong_or_traversing_member(name: str) -> None:
    info = tarfile.TarInfo(name)
    info.size = 1

    with pytest.raises(InnosiliconT2tzError, match="order/identity"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar")


def test_tar_parser_refuses_duplicate_member() -> None:
    first = tarfile.TarInfo("exact")
    first.size = 1
    second = tarfile.TarInfo("exact")
    second.size = 1

    with pytest.raises(InnosiliconT2tzError, match="order/identity|count"):
        _parse_exact_tar(_tar_bytes((first, second)), (_member(),), mode="r:", label="test tar")


@pytest.mark.parametrize("member_type", (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE))
def test_tar_parser_refuses_links_and_special_members(member_type: bytes) -> None:
    info = tarfile.TarInfo("exact")
    info.type = member_type
    info.size = 0
    info.linkname = "elsewhere" if member_type in {tarfile.SYMTYPE, tarfile.LNKTYPE} else ""

    with pytest.raises(InnosiliconT2tzError, match="structure"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar")


def test_tar_parser_refuses_member_hash_mismatch() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1

    with pytest.raises(InnosiliconT2tzError, match="member SHA256"):
        _parse_exact_tar(
            _tar_bytes((info,)),
            (replace(_member(), sha256="0" * 64),),
            mode="r:",
            label="test tar",
        )


def _exact_inner() -> dict[str, bytes]:
    raw = _read_exact_source(SOURCE, INNOSILICON_T2TZ_PACKAGE_PROFILE)
    outer = _parse_exact_tar(
        raw,
        INNOSILICON_T2TZ_PACKAGE_PROFILE.outer_members,
        mode="r:",
        label="outer tar",
    )
    return _parse_exact_tar(
        outer["fw.tar.gz"],
        INNOSILICON_T2TZ_PACKAGE_PROFILE.inner_members,
        mode="r:gz",
        label="nested tar",
    )


def test_rootfs_marker_or_ubi_crc_mutation_is_refused() -> None:
    rootfs = bytearray(_exact_inner()["rootfs.ubi"])
    rootfs[1_710_500] ^= 1

    with pytest.raises(InnosiliconT2tzError, match="T2TZ/VNish/3.1.9"):
        _validate_rootfs(bytes(rootfs))

    rootfs = bytearray(_exact_inner()["rootfs.ubi"])
    rootfs[60] ^= 1
    with pytest.raises(InnosiliconT2tzError, match="CRC"):
        _validate_rootfs(bytes(rootfs))


def test_kernel_crc_mutation_is_refused() -> None:
    image = bytearray(_exact_inner()["uImage"])
    image[-1] ^= 1

    with pytest.raises(InnosiliconT2tzError, match="kernel image contract"):
        _validate_uimage(bytes(image))


def test_writer_mutation_or_invented_model_gate_is_refused() -> None:
    writer = _exact_inner()["install.sh"]

    with pytest.raises(InnosiliconT2tzError, match="writer contract"):
        _validate_writer(writer.replace(b"/dev/mtd7", b"/dev/mtd8"))
    with pytest.raises(InnosiliconT2tzError, match="writer contract"):
        _validate_writer(writer + b"\n# T2TZ model gate\n")


def test_signature_mutation_is_invalid_against_exact_signer() -> None:
    raw = _read_exact_source(SOURCE, INNOSILICON_T2TZ_PACKAGE_PROFILE)
    outer = _parse_exact_tar(
        raw,
        INNOSILICON_T2TZ_PACKAGE_PROFILE.outer_members,
        mode="r:",
        label="outer tar",
    )
    from dcent_toolbox.core.innosilicon_t2tz_package import _rsa_key

    signer = _rsa_key(outer["sign-public.pem"], "test signer")
    signature = bytearray(outer["fw.tar.gz.sig"])
    signature[0] ^= 1

    assert _verify(signer, bytes(signature), outer["fw.tar.gz"]) is False


def test_analysis_does_not_use_network_process_or_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.package_materialization_authorized is False
    assert analysis.toolbox_route_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False
