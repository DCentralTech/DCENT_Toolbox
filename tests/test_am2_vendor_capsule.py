# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import tarfile

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from dcent_toolbox.core.am2_vendor_capsule import (
    AM2_WRITER_CAPABILITIES,
    Am2CapsuleError,
    Am2WriterEvidenceState,
    KNOWN_AM2_WRITER_SHA256,
    MAX_CAPSULE_BYTES,
    MAX_KEY_BYTES,
    analyze_am2_vendor_capsule,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
HELD_ROOT = (
    REPO_ROOT / "research/extractions/vnish-s19-xil-1.2.7/rootfs/etc/keys/master-public.pem"
)


def test_writer_capability_ceiling_is_exhaustive_and_non_authorizing() -> None:
    assert {row.writer_sha256 for row in AM2_WRITER_CAPABILITIES} == set(KNOWN_AM2_WRITER_SHA256)
    for row in AM2_WRITER_CAPABILITIES:
        profile = KNOWN_AM2_WRITER_SHA256[row.writer_sha256]
        assert row.profile_id == profile.profile_id
        assert row.migration_observed is bool(profile.migrations)
        expected_state = (
            Am2WriterEvidenceState.ExactDigestSerialMigrationObserved
            if profile.migrations
            else Am2WriterEvidenceState.ExactDigestWriterProfileObserved
        )
        assert row.evidence_state is expected_state
        assert row.host_analysis_authorized is True
        assert row.standalone_trust_authorized is False
        assert row.physical_identity_authorized is False
        assert row.device_contact_authorized is False
        assert row.writer_execution_authorized is False
        assert row.persistent_install_authorized is False
        assert row.dcent_payload_substitution_authorized is False


def _tar_bytes(files: dict[str, bytes], *, mode: str = "w:gz") -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode=mode) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(data))
    return stream.getvalue()


def _sign(key: rsa.RSAPrivateKey, payload: bytes) -> bytes:
    return key.sign(payload, padding.PKCS1v15(), hashes.SHA256())


def _pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture(scope="module")
def keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    return (
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    )


def _modern_capsule(
    path: Path,
    keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    *,
    writer: bytes,
    bad_payload_signature: bool = False,
) -> bytes:
    root, signer = keys
    rootfs = b"\xd0\x0d\xfe\xed" + b"FIT-rootfs"
    manifest = (
        f"{hashlib.md5(rootfs, usedforsecurity=False).hexdigest()}  uramdisk.image.gz\n"
        f"{hashlib.md5(writer, usedforsecurity=False).hexdigest()}  install.sh\n"
    ).encode("ascii")
    firmware = _tar_bytes(
        {
            "fw.md5": manifest,
            "install.sh": writer,
            "uramdisk.image.gz": rootfs,
        }
    )
    signer_pem = _pem(signer)
    runme = b"#!/bin/sh\nexec sh /tmp/fw/install.sh\n"
    payload_for_signature = firmware + b"tamper" if bad_payload_signature else firmware
    outer = _tar_bytes(
        {
            "fw.tar.gz": firmware,
            "fw.tar.gz.sig": _sign(signer, payload_for_signature),
            "runme.sh": runme,
            "runme.sh.sig": _sign(root, runme),
            "sign-public.pem": signer_pem,
            "sign-public.pem.sig": _sign(root, signer_pem),
        }
    )
    path.write_bytes(outer)
    return _pem(root)


def test_verified_capsule_proves_vendor_contract_but_never_dcent_install(
    tmp_path: Path,
    keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writer = b"synthetic exact XIL writer fixture"
    known_profile = KNOWN_AM2_WRITER_SHA256[
        "c658623bf01fd172d9726d15b5d3810b88383c6653a7164c915104f00234fd63"
    ]
    monkeypatch.setitem(KNOWN_AM2_WRITER_SHA256, hashlib.sha256(writer).hexdigest(), known_profile)
    capsule = tmp_path / "update.tar.gz"
    root_pem = _modern_capsule(capsule, keys, writer=writer)

    result = analyze_am2_vendor_capsule(capsule, trusted_root_pem=root_pem)

    assert result.envelope == "modern-sign-public-fw-tar"
    assert result.signer_chain_state == "verified"
    assert result.payload_signature_state == "verified"
    assert result.bootstrap_signature_state == "verified"
    assert result.nested_checksum_state == "verified"
    assert result.writer_profile == "xil-nand-rootfs-mtd1-stock-serial-migration"
    assert result.rootfs_container == "u-boot-fit"
    assert result.vendor_capsule_contract_proven is True
    assert result.dcent_persistent_install_authorized is False
    assert result.device_contact == "none"
    assert result.execution_state == "not_started"
    assert result.storage_writes[0].device == "/dev/mtd1"
    assert result.storage_writes[0].effective_for_held_members is True
    assert result.migrations[0].scope == "serial-number-only"


def test_missing_explicit_root_fails_closed_even_when_payload_signature_verifies(
    tmp_path: Path,
    keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writer = b"known fixture without caller trust root"
    profile = next(iter(KNOWN_AM2_WRITER_SHA256.values()))
    monkeypatch.setitem(KNOWN_AM2_WRITER_SHA256, hashlib.sha256(writer).hexdigest(), profile)
    capsule = tmp_path / "no-root.tar.gz"
    _modern_capsule(capsule, keys, writer=writer)

    result = analyze_am2_vendor_capsule(capsule)

    assert result.payload_signature_state == "verified"
    assert result.signer_chain_state == "not-checked"
    assert result.vendor_capsule_contract_proven is False
    assert any("explicitly supplied trust root" in blocker for blocker in result.blockers)


def test_bad_payload_signature_is_reported_and_refused(
    tmp_path: Path,
    keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writer = b"known fixture with bad payload signature"
    profile = next(iter(KNOWN_AM2_WRITER_SHA256.values()))
    monkeypatch.setitem(KNOWN_AM2_WRITER_SHA256, hashlib.sha256(writer).hexdigest(), profile)
    capsule = tmp_path / "bad-signature.tar.gz"
    root_pem = _modern_capsule(capsule, keys, writer=writer, bad_payload_signature=True)

    result = analyze_am2_vendor_capsule(capsule, trusted_root_pem=root_pem)

    assert result.payload_signature_state == "invalid"
    assert result.vendor_capsule_contract_proven is False
    assert "nested payload signature is invalid" in result.blockers


def test_unsigned_rootfs_only_tar_is_evidence_not_an_install_capsule(tmp_path: Path) -> None:
    capsule = tmp_path / "rootfs-only.tar.gz"
    capsule.write_bytes(_tar_bytes({"uramdisk.image.gz": b"\xd0\x0d\xfe\xedpayload"}))

    result = analyze_am2_vendor_capsule(capsule)

    assert result.envelope == "unsigned-rootfs-image-only"
    assert result.rootfs_container == "u-boot-fit"
    assert result.writer_profile == "unknown"
    assert result.vendor_capsule_contract_proven is False
    assert result.dcent_persistent_install_authorized is False
    assert any("rootfs-only NAND tar" in blocker for blocker in result.blockers)


def test_unsafe_tar_member_is_rejected_before_content_use(tmp_path: Path) -> None:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        data = b"not executed"
        member = tarfile.TarInfo("../runme.sh")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    capsule = tmp_path / "unsafe.tar.gz"
    capsule.write_bytes(stream.getvalue())

    with pytest.raises(Am2CapsuleError, match="unsafe tar member path"):
        analyze_am2_vendor_capsule(capsule)


def test_capsule_and_explicit_root_reads_are_bounded(tmp_path: Path) -> None:
    oversized_capsule = tmp_path / "oversized.tar"
    with oversized_capsule.open("wb") as handle:
        handle.truncate(MAX_CAPSULE_BYTES + 1)
    with pytest.raises(Am2CapsuleError, match="capsule exceeds"):
        analyze_am2_vendor_capsule(oversized_capsule)

    capsule = tmp_path / "rootfs-only.tar.gz"
    capsule.write_bytes(_tar_bytes({"uramdisk.image.gz": b"\xd0\x0d\xfe\xedpayload"}))
    with pytest.raises(Am2CapsuleError, match="trusted root exceeds"):
        analyze_am2_vendor_capsule(
            capsule,
            trusted_root_pem=b"x" * (MAX_KEY_BYTES + 1),
        )


@pytest.mark.skipif(not HELD_ROOT.is_file(), reason="offline VNish trust-root evidence absent")
@pytest.mark.parametrize(
    ("filename", "capsule_sha256", "profile", "write_devices"),
    (
        (
            "Antminer-S17-awesome-incl-license-2.0.4.tar.gz",
            "50c5e2423429bb62c57cd22164de7094fb14cb026d6ce3850ab6c18952afc124",
            "legacy-am2-conditional-mtd0-rootfs-mirror",
            {"/dev/mtd1", "/dev/mtd4"},
        ),
        (
            "Antminer-T17-awesome-incl-license-2.0.4.tar.gz",
            "cb58fc88c115078caa5c33e98d9f9c123f989637d0187141cffca5f0649a30f9",
            "legacy-am2-conditional-mtd0-rootfs-mirror",
            {"/dev/mtd1", "/dev/mtd4"},
        ),
        (
            "awesome-s19-xil-nand-v1.2.6-update.tar.gz",
            "1f2a25d1d1e757582d5639ddaec8ee22dcd531bd818df6b8e885725738cc8507",
            "xil-nand-rootfs-mtd1-stock-serial-migration",
            {"/dev/mtd1"},
        ),
    ),
)
def test_held_raw_capsules_match_pinned_signature_and_writer_contract(
    filename: str,
    capsule_sha256: str,
    profile: str,
    write_devices: set[str],
) -> None:
    capsule = REPO_ROOT / "research/firmware-archive" / filename
    if not capsule.is_file():
        pytest.skip(f"offline capsule absent: {filename}")

    result = analyze_am2_vendor_capsule(capsule, trusted_root_pem=HELD_ROOT)

    assert result.capsule_sha256 == capsule_sha256
    assert result.signer_chain_state == "verified"
    assert result.payload_signature_state == "verified"
    assert result.bootstrap_signature_state == "verified"
    assert result.writer_profile == profile
    assert result.vendor_capsule_contract_proven is True
    assert result.dcent_persistent_install_authorized is False
    assert {
        write.device for write in result.storage_writes if write.effective_for_held_members
    } == write_devices
    if filename.startswith("awesome-s19-"):
        assert [migration.scope for migration in result.migrations] == ["serial-number-only"]
