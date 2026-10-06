import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tarfile
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from dcent_toolbox.core import am3_bb_recovery_bundle as bundle
from dcent_toolbox.core.am3_bb_nand_transaction import load_boot_capsule

spec = importlib.util.spec_from_file_location("_bb_runtime_fixture", Path(__file__).with_name("test_am3_bb_recovery_ramdisk.py"))
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
ARTIFACTS = Path(__file__).resolve().parents[2]/"dcentos/output/i02-recovery-artifacts-v4"


@pytest.fixture
def payloads():
    if not (ARTIFACTS/"uImage").is_file():
        pytest.skip("source-built v4 kernel and DTB required")
    # Syntactic ELF fixture tests custody/signatures only, not executable behavior.
    helper = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01"+bytes(9), 2, 40, 1,
                         0x8000, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)+struct.pack("<8I", 1, 0, 0x8000, 0x8000, 84, 84, 5, 4096)
    members = []
    for name, mode, data in fixtures.runtime_members():
        if name == fixtures.ramdisk.HELPER:
            data = helper
        if name == fixtures.ramdisk.METADATA:
            receipt = json.loads(data)
            receipt["files"]["/"+fixtures.ramdisk.HELPER] = bundle.sha(helper)
            data = json.dumps(receipt).encode()
        members.append((name, mode, data))
    gzip = fixtures.newc(members)
    header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(gzip), 0, 0, zlib.crc32(gzip), 5, 2, 3, 0, b"TEST FIXTURE")
    ramdisk = header[:4]+struct.pack(">I", zlib.crc32(header))+header[8:]+gzip
    return {bundle.RECOVERY_FILES[0]: (ARTIFACTS/"uImage").read_bytes(),
            bundle.RECOVERY_FILES[1]: (ARTIFACTS/"devicetree.dtb").read_bytes(),
            bundle.RECOVERY_FILES[2]: ramdisk, bundle.HELPER_MEMBER: helper}


def write_bundle(tmp_path, payloads, signature=None, *, manifest=None):
    manifest = manifest or bundle.manifest_bytes(payloads, sorted(bundle.KNOWN_BOOTLOADER_IMAGES)[0])
    files = dict(payloads, **{"manifest.json": manifest})
    if signature is not None:
        files["manifest.sig"] = signature(manifest)
    path = tmp_path/"recovery.tar.gz"
    path.write_bytes(bundle.archive_bytes(files))
    return path


def test_unsigned_preparation_requires_explicit_scope_and_cannot_be_native_install(tmp_path, payloads):
    path = write_bundle(tmp_path, payloads)
    with pytest.raises(ValueError, match="release signature"):
        bundle.load_bundle(path)
    loaded = bundle.load_bundle(path, signing_preparation=True)
    assert loaded["signature_state"] == "awaiting_release_signature"
    assert loaded["native_install_authority"] is False
    with pytest.raises(ValueError, match="trusted transition capsule"):
        load_boot_capsule(path)


def test_detached_signature_requires_configured_trust_and_identifies_test_override(tmp_path, payloads, monkeypatch):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    path = write_bundle(tmp_path, payloads, key.sign)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    with pytest.raises(ValueError, match="signature INVALID"):
        bundle.load_bundle(path, signing_preparation=True)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    loaded = bundle.load_bundle(path)
    assert loaded["signature_state"] == "verified_explicit_test_or_override_pin"
    assert loaded["verified_signer_public_key_sha256"] == hashlib.sha256(public).hexdigest()
    assert loaded["native_install_authority"] is False
    raw = bytearray(path.read_bytes()); raw[len(raw)//2] ^= 1; path.write_bytes(raw)
    with pytest.raises((ValueError, zlib.error)):
        bundle.load_bundle(path)


def test_signed_contract_cannot_enable_auto_install_or_unknown_load_profile(tmp_path, payloads, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
    original = json.loads(bundle.manifest_bytes(payloads, sorted(bundle.KNOWN_BOOTLOADER_IMAGES)[0]))
    for field, value in (("automatic_installation", True), ("native_install_authority", True), ("load_profile", "old-addresses")):
        manifest = json.dumps(dict(original, **{field: value}), sort_keys=True, separators=(",", ":")).encode()+b"\n"
        path = write_bundle(tmp_path, payloads, key.sign, manifest=manifest)
        with pytest.raises(ValueError, match="canonical recovery-only"):
            bundle.load_bundle(path)


def test_duplicate_or_aliased_archive_entry_refused_before_signature(tmp_path):
    for names in (("manifest.json", "manifest.json"), ("./manifest.json",), ("../manifest.json",)):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name in names:
                entry = tarfile.TarInfo(name); entry.size = 2
                archive.addfile(entry, io.BytesIO(b"{}"))
        path = tmp_path/"bad.tar.gz"; path.write_bytes(output.getvalue())
        with pytest.raises(ValueError, match="duplicate, aliased or unknown"):
            bundle.load_bundle(path)


def test_signing_request_hashes_exact_bytes_without_borrowing_test_trust(payloads, monkeypatch):
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "11"*32)
    manifest = bundle.manifest_bytes(payloads, sorted(bundle.KNOWN_BOOTLOADER_IMAGES)[0])
    request = bundle.signing_request(manifest)
    assert request["manifest_sha256"] == hashlib.sha256(manifest).hexdigest()
    assert request["required_release_public_key_hex"] == bundle.get_pinned_release_pubkey_hex()
    assert request["required_release_public_key_hex"] != "11"*32
    assert request["publication_authorized"] is False
