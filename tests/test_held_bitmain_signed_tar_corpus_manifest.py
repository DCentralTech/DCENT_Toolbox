# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import gzip
import io
import json
from pathlib import Path
import struct
import tarfile
import zlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import pytest

import dcent_toolbox.core.held_bitmain_signed_tar_corpus_manifest as subject
from dcent_toolbox.core.held_bitmain_signed_tar_corpus_manifest import (
    EmbeddedRootPin,
    HeldBitmainSignedTarManifestError,
    SignedTarProfile,
    inspect_signed_tar,
    render_held_bitmain_signed_tar_corpus_manifest,
)


def _tar_gz(members):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.GNU_FORMAT) as archive:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if kind == "file":
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            elif kind == "directory":
                info.type = tarfile.DIRTYPE
                info.size = 0
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "target"
                info.size = 0
                archive.addfile(info)
            else:  # pragma: no cover - test helper misuse
                raise AssertionError(kind)
    return output.getvalue()


@pytest.fixture(scope="module")
def signer():
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert len(pem) == 800
    return key, pem


def _envelope(signer, *, payload_signature_valid=True, extra_outer=()):
    key, pem = signer
    nested_members = (
        ("runme.sh", b"#!/bin/sh\nexit 0\n", "file"),
        ("version", b"test-1\n", "file"),
    )
    nested = _tar_gz(nested_members)
    signature = key.sign(nested, padding.PKCS1v15(), hashes.SHA256())
    if not payload_signature_valid:
        signature = bytes(len(signature))
    outer_members = (
        ("cert.pem", pem, "file"),
        ("cert.pem.sig", b"C" * 512, "file"),
        ("fw.tar.gz", nested, "file"),
        ("fw.tar.gz.sig", signature, "file"),
        ("runme.sh", b"#!/bin/sh\nexit 0\n", "file"),
        ("runme.sh.sig", b"R" * 512, "file"),
        ("version_number", b"test-outer\n", "file"),
    ) + tuple(extra_outer)
    return _tar_gz(outer_members), nested, outer_members, nested_members


def _profile(filename, outer, nested, outer_members, nested_members):
    return SignedTarProfile(
        filename=filename,
        model_claim="synthetic-model-claim",
        release_timestamp_claim="synthetic-timestamp-claim",
        filename_suffix_claim="synthetic-suffix-claim",
        outer_size_bytes=len(outer),
        outer_sha256=hashlib.sha256(outer).hexdigest(),
        nested_size_bytes=len(nested),
        nested_sha256=hashlib.sha256(nested).hexdigest(),
        outer_version="test-outer",
        nested_version="test-1",
        outer_members=tuple(item[0].lstrip("./") for item in outer_members),
        nested_members=tuple(item[0].lstrip("./") for item in nested_members),
        root_id=None,
    )


def test_synthetic_signed_envelope_is_bounded_deterministic_and_has_no_authority(tmp_path, signer):
    outer, nested, outer_members, nested_members = _envelope(signer)
    path = tmp_path / "synthetic.tar.gz"
    path.write_bytes(outer)
    profile = _profile(path.name, outer, nested, outer_members, nested_members)

    first = inspect_signed_tar(path, profile)
    second = inspect_signed_tar(path, profile)
    assert first == second
    assert first["signature"]["payload_signature_state"] == "verified"
    assert first["signature"]["signer_chain_state"] == "not-checked"
    assert first["signature"]["root_evidence"]["state"] == "not-held"
    assert first["identity_provenance"]["hardware_identity_authorized"] is False
    assert first["proof_scope"] == {
        "archive_extraction_to_filesystem": False,
        "boarddesc_authority": False,
        "classification": "offline-held-artifact-evidence-only",
        "device_contact": "none",
        "execution_state": "not_started",
        "filesystem_mutation": False,
        "install_authority": False,
        "network_contact": "none",
        "output_file_writer_provided": False,
        "payload_substitution_authority": False,
        "recovery_authority": False,
        "writer_semantics_authority": False,
    }


@pytest.mark.parametrize(
    ("bad_member", "match"),
    [
        (("../escape", b"x", "file"), "traversal/absolute"),
        (("link", b"", "symlink"), "not a regular file/directory"),
    ],
)
def test_unsafe_outer_members_fail_closed(tmp_path, signer, bad_member, match):
    outer, nested, outer_members, nested_members = _envelope(signer, extra_outer=(bad_member,))
    path = tmp_path / "unsafe.tar.gz"
    path.write_bytes(outer)
    profile = _profile(path.name, outer, nested, outer_members, nested_members)
    with pytest.raises(HeldBitmainSignedTarManifestError, match=match):
        inspect_signed_tar(path, profile)


def test_duplicate_member_fails_closed(tmp_path, signer):
    outer, nested, outer_members, nested_members = _envelope(
        signer, extra_outer=(("cert.pem", b"duplicate", "file"),)
    )
    path = tmp_path / "duplicate.tar.gz"
    path.write_bytes(outer)
    profile = _profile(path.name, outer, nested, outer_members, nested_members)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="duplicate member"):
        inspect_signed_tar(path, profile)


def test_declared_member_bound_fails_closed(tmp_path, signer, monkeypatch):
    outer, nested, outer_members, nested_members = _envelope(signer)
    path = tmp_path / "bounded.tar.gz"
    path.write_bytes(outer)
    profile = _profile(path.name, outer, nested, outer_members, nested_members)
    monkeypatch.setattr(subject, "MAX_MEMBER_BYTES", 12)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="unsafe size"):
        inspect_signed_tar(path, profile)


def test_hidden_pax_body_counts_against_global_declared_budget(monkeypatch):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("payload")
        info.size = 0
        info.pax_headers = {"comment": "P" * 65_536}
        archive.addfile(info, io.BytesIO())
    monkeypatch.setattr(subject, "MAX_DECLARED_BYTES", 10)
    with pytest.raises(
        HeldBitmainSignedTarManifestError, match="physical payload and metadata bodies"
    ):
        subject._read_tar(output.getvalue(), "PAX adversarial tar")


def test_directory_body_cannot_bypass_declared_budget(monkeypatch):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo("directory")
        info.type = tarfile.DIRTYPE
        info.size = 1_024
        archive.addfile(info, io.BytesIO(b"D" * 1_024))
    monkeypatch.setattr(subject, "MAX_DECLARED_BYTES", 1)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="metadata bodies"):
        subject._read_tar(output.getvalue(), "directory-body adversarial tar")


def test_entire_decompressed_tar_stream_is_bounded(monkeypatch):
    payload = _tar_gz((("small", b"x", "file"),))
    monkeypatch.setattr(subject, "MAX_TAR_UNCOMPRESSED_BYTES", 1_024)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="expands beyond bounded policy"):
        subject._read_tar(payload, "globally bounded tar")


def test_payload_signature_drift_fails_closed(tmp_path, signer):
    outer, nested, outer_members, nested_members = _envelope(signer, payload_signature_valid=False)
    path = tmp_path / "bad-signature.tar.gz"
    path.write_bytes(outer)
    profile = _profile(path.name, outer, nested, outer_members, nested_members)
    with pytest.raises(
        HeldBitmainSignedTarManifestError, match="fw.tar.gz signature is not verified"
    ):
        inspect_signed_tar(path, profile)


def test_profile_hash_drift_fails_before_archive_interpretation(tmp_path, signer):
    outer, nested, outer_members, nested_members = _envelope(signer)
    path = tmp_path / "drift.tar.gz"
    path.write_bytes(outer + b"drift")
    profile = _profile(path.name, outer, nested, outer_members, nested_members)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="outer size/SHA-256 drift"):
        inspect_signed_tar(path, profile)


def _uboot_gzip_ramdisk(raw):
    payload = gzip.compress(raw, mtime=0)
    header = bytearray(64)
    struct.pack_into(">I", header, 0, subject.UBOOT_MAGIC)
    struct.pack_into(">I", header, 12, len(payload))
    struct.pack_into(">I", header, 24, zlib.crc32(payload) & 0xFFFFFFFF)
    header[28:32] = bytes((5, 2, 3, 1))
    struct.pack_into(">I", header, 4, zlib.crc32(header) & 0xFFFFFFFF)
    return bytes(header) + payload


def test_payload_contained_root_is_exact_and_uboot_crc_bounded(signer):
    _key, pem = signer
    offset = 257
    raw = b"\x00" * offset + pem + b"\x00" * 91
    image = _uboot_gzip_ramdisk(raw)
    key = serialization.load_pem_public_key(pem)
    spki = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pin = EmbeddedRootPin(
        root_id="synthetic-payload-root",
        nested_member="uramdisk.image.gz",
        uncompressed_size_bytes=len(raw),
        uncompressed_offset=offset,
        size_bytes=len(pem),
        sha256=hashlib.sha256(pem).hexdigest(),
        spki_sha256=hashlib.sha256(spki).hexdigest(),
    )
    assert subject._payload_contained_root({pin.nested_member: image}, pin) == pem

    corrupted = bytearray(image)
    corrupted[-1] ^= 0x01
    with pytest.raises(HeldBitmainSignedTarManifestError, match="payload CRC/size drift"):
        subject._payload_contained_root({pin.nested_member: bytes(corrupted)}, pin)


def test_filesystem_symlink_fails_closed(tmp_path, signer):
    outer, nested, outer_members, nested_members = _envelope(signer)
    target = tmp_path / "target.tar.gz"
    target.write_bytes(outer)
    link = tmp_path / "link.tar.gz"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("filesystem symlinks are unavailable")
    profile = _profile(link.name, outer, nested, outer_members, nested_members)
    with pytest.raises(HeldBitmainSignedTarManifestError, match="filesystem symlink"):
        inspect_signed_tar(link, profile)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_CORPUS = _REPO_ROOT / "Latest Bitmain FW"


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held tar corpus not present")
def test_exact_operator_held_signed_tar_corpus_manifest():
    rendered = render_held_bitmain_signed_tar_corpus_manifest(
        _HELD_CORPUS,
        workspace_root=_REPO_ROOT,
    )
    assert hashlib.sha256(rendered.encode("ascii")).hexdigest() == (
        "f34d747f502a035a8ba1747d0ed5b00b33702e757f29c011ec9cbf1a7f18e6a5"
    )
    manifest = json.loads(rendered)
    assert manifest["summary"] == {
        "artifact_count": 11,
        "archive_count_with_payload_contained_circular_root": 4,
        "archive_count_with_separate_held_root": 7,
        "nested_member_count": 73,
        "nested_total_bytes": 224_936_889,
        "outer_member_count": 78,
        "outer_total_bytes": 224_869_539,
        "payload_signature_verified_count": 11,
        "payload_contained_root_self_consistency_count": 4,
        "root_evidence_state_counts": {
            "held-local-evidence": 7,
            "payload-contained-circular-evidence": 4,
        },
        "separate_held_root_chain_verified_count": 7,
    }
    assert len(manifest["duplicate_member_payload_groups"]) == 12
    by_model = {item["identity_provenance"]["model_claim"]: item for item in manifest["artifacts"]}
    assert by_model["Antminer L3+"]["outer"]["sha256"] == (
        "5b3fbe1132f050d770f25f91a97312b098496aba856f76e52c336c69c31953c1"
    )
    assert by_model["Antminer S11"]["nested"]["sha256"] == (
        "6161bbcf842e09194fc6b8f8a0792792233995ba0082ccc343c9e39689ba0280"
    )
    assert by_model["Antminer S17+"]["signature"]["signer_chain_state"] == (
        "verified-to-separate-held-root-evidence"
    )
    for model in ("Antminer S17e", "Antminer T17+", "Antminer T17", "Antminer T17e"):
        artifact = by_model[model]
        assert artifact["signature"]["payload_signature_state"] == "verified"
        assert artifact["signature"]["signer_chain_state"] == (
            "self-consistent-payload-contained-root"
        )
        assert artifact["signature"]["bootstrap_signature_state"] == (
            "self-consistent-payload-contained-root"
        )
        assert artifact["signature"]["root_evidence"]["state"] == (
            "payload-contained-circular-evidence"
        )
        assert artifact["signature"]["root_evidence"]["separate_held_artifact"] is False
        assert artifact["signature"]["production_trust_authorized"] is False
