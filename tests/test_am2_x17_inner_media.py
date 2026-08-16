from __future__ import annotations

import binascii
from dataclasses import replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import zipfile

import pytest

from dcent_toolbox.core import am2_x17_inner_media as x17


WORKSPACE = Path(__file__).resolve().parents[3]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _uboot(payload: bytes, image_type: int, name: bytes) -> bytes:
    data_crc = binascii.crc32(payload) & 0xFFFFFFFF
    padded_name = name[:32].ljust(32, b"\x00")
    header = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        0,
        len(payload),
        0x8000,
        0x8000,
        data_crc,
        5,
        2,
        image_type,
        1 if image_type == 3 else 0,
        padded_name,
    )
    header_crc = binascii.crc32(header) & 0xFFFFFFFF
    return header[:4] + struct.pack(">I", header_crc) + header[8:] + payload


def _zynq_boot() -> bytes:
    image = bytearray(768)
    words = [0xEAFFFFFE] * 8 + [
        0xAA995566,
        0x584C4E58,
        0,
        0x01010000,
        0x1700,
        0x100,
        0,
        0,
        0x100,
        1,
    ]
    words.append((~sum(words[8:18])) & 0xFFFFFFFF)
    struct.pack_into("<19I", image, 0, *words)
    contract = (
        b"kernel_image=uImage\x00"
        b"ramdisk_image=uramdisk.image.gz\x00"
        b"devicetree_image=devicetree.dtb\x00"
        b"fatload mmc 0\x00sdboot=run load\x00"
    )
    image[0x80 : 0x80 + len(contract)] = contract
    return bytes(image)


def _fixture_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    script = b"#!/bin/sh\necho fixture\n"
    ext = bytearray(4096)
    ext[1080:1082] = b"\x53\xef"
    ext[1144:1151] = b"ramdisk"
    ext[2048 : 2048 + len(script)] = script
    ramdisk = _uboot(gzip.compress(bytes(ext), mtime=0), 3, b"fixture ramdisk")
    kernel = _uboot(b"fixture-kernel", 2, b"fixture kernel")
    dtb = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 8)
    files = {
        "BOOT.bin": _zynq_boot(),
        "devicetree.dtb": dtb,
        "uImage": kernel,
        "uramdisk.image.gz": ramdisk,
    }
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    archive_path = corpus / "fixture.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("fixture/", b"")
        for name, data in files.items():
            archive.writestr(f"fixture/{name}", data)
    archive_bytes = archive_path.read_bytes()
    pins = tuple(
        x17.X17MemberPin(
            name,
            len(data),
            _sha256(data),
            {
                "BOOT.bin": "sd-first-stage",
                "devicetree.dtb": "sd-device-tree",
                "uImage": "sd-kernel",
                "uramdisk.image.gz": "sd-recovery-ramdisk",
            }[name],
        )
        for name, data in files.items()
    )
    target = "am2-test-x17e"
    monkeypatch.setitem(
        x17.X17_PROFILES,
        target,
        x17._Profile(
            target,
            "Test X17e",
            "fixture.zip",
            len(archive_bytes),
            _sha256(archive_bytes),
            "single-directory",
            pins,
            complete_vendor_tree=True,
            recovery_script_sha256=_sha256(script),
            recovery_script_bytes=len(script),
            recovery_ramdisk_uncompressed_sha256=_sha256(bytes(ext)),
        ),
    )
    return corpus, target


def test_profile_registry_keeps_registered_s17_conflation_closed() -> None:
    assert set(x17.x17_inner_media_profiles()) == {
        "am2-xil-s17-original",
        "am2-t17",
        "am2-s17plus",
        "am2-t17plus",
        "am2-s17e",
        "am2-t17e",
    }
    assert "am2-s17p" not in x17.X17_PROFILES
    assert "am2-s17pro" not in x17.X17_PROFILES


@pytest.mark.parametrize(
    ("target", "complete", "artifact_count"),
    (
        ("am2-xil-s17-original", False, 5),
        ("am2-t17", False, 5),
        ("am2-s17plus", False, 5),
        ("am2-t17plus", False, 5),
        ("am2-s17e", True, 11),
        ("am2-t17e", True, 9),
    ),
)
def test_held_x17_inner_profiles_are_exact_when_corpus_is_present(
    target: str,
    complete: bool,
    artifact_count: int,
) -> None:
    source = WORKSPACE / x17.X17_PROFILES[target].relative_path
    if not source.is_file():
        pytest.skip("private held firmware corpus is not present")
    analysis = x17.analyze_am2_x17_inner_media(target, WORKSPACE)
    assert analysis.archive_identity_verified is True
    assert analysis.inner_members_verified is True
    assert len(analysis.artifacts) == artifact_count
    assert ("complete-loose-file-tree" in analysis.vendor_tree_state) is complete
    assert analysis.host_artifact_materialization_authorized is True
    assert analysis.external_media_write_authorized is False
    assert analysis.operator_boot_authorized is False
    assert analysis.vendor_storage_write_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.dcent_install_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    if not complete:
        assert analysis.nested_capsule is not None
        assert analysis.nested_capsule.signer_key_bits == 4096
        assert analysis.nested_capsule.payload_signature_state == "verified-by-embedded-key"
        assert analysis.nested_capsule.external_trust_state.startswith(
            "cryptographically-verified-against-held-root-artifact"
        )
        assert analysis.nested_capsule.held_root_pem_sha256 == (
            "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071"
        )
        assert any(
            write.device == "/config/dropbear"
            and write.erase_blocks == "unlink"
            and write.condition == "path is a symbolic link"
            for write in analysis.storage_writes
        )
        if target == "am2-xil-s17-original":
            assert analysis.nested_capsule.writer_sha256 == (
                "f3717784caff75065b75aeefc4b9610ba4f79de5351f40cd557e9c3ae040aa9c"
            )
        elif target == "am2-t17":
            assert analysis.nested_capsule.writer_sha256 == (
                "75e5e09d02240cc0346f9768bb4996846efb23a16882f85a0976e11297221712"
            )
        else:
            assert analysis.nested_capsule.writer_sha256 == (
                "6dd75978a67451c04c12eab1be2bbbf153962f1ec3e143786c8addb818e976be"
            )
    else:
        assert analysis.nested_capsule is None
        assert analysis.first_stage_state.startswith("exact-zynq")
        assert any(
            write.device == "/config" and write.erase_blocks == "recursive-delete"
            for write in analysis.storage_writes
        )


def test_s17_original_profile_is_evidence_specific_and_ramdisk_only() -> None:
    source = WORKSPACE / x17.X17_PROFILES["am2-xil-s17-original"].relative_path
    if not source.is_file():
        pytest.skip("private held firmware corpus is not present")

    analysis = x17.analyze_am2_x17_inner_media("am2-xil-s17-original", WORKSPACE)

    assert analysis.board_target == "am2-xil-s17-original"
    assert analysis.model == "Antminer S17"
    assert analysis.archive_size_bytes == 29_645_253
    assert analysis.archive_sha256 == (
        "54b0857bf5e3f8324cda9ce47a4fac3dce2b5f6d7500beb8b3cebf644a48fede"
    )
    assert analysis.first_stage_state == "no-root-or-nested-first-stage-pinned"
    assert analysis.nested_capsule is not None
    assert {item.path for item in analysis.nested_capsule.inner_artifacts} == {
        "runme.sh",
        "uramdisk.image.gz",
    }
    assert analysis.nested_capsule.writer_state == (
        "exact-conditional-mtd1-mtd4-ramdisk-writer-pinned"
    )
    assert {write.device for write in analysis.storage_writes} == {
        "/dev/mtd1",
        "/dev/mtd4",
        "/config/dropbear",
        "/config/scanfreqdone",
    }
    assert all(write.device != "/dev/mtd0" for write in analysis.storage_writes)
    assert analysis.external_media_write_authorized is False
    assert analysis.vendor_storage_write_authorized is False
    assert analysis.dcent_install_authorized is False


def test_t17_signed_capsule_pins_ramdisk_only_writer_scope() -> None:
    source = WORKSPACE / x17.X17_PROFILES["am2-t17"].relative_path
    if not source.is_file():
        pytest.skip("private held firmware corpus is not present")

    analysis = x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)

    assert analysis.model == "Antminer T17"
    assert analysis.archive_size_bytes == 42_057_503
    assert analysis.archive_sha256 == (
        "18dddab5ddb1e899a0b4eb7c88ff2fb3faf250ae157389a3f66ad93be6baab73"
    )
    assert analysis.first_stage_state == "no-root-or-nested-first-stage-pinned"
    assert analysis.nested_capsule is not None
    assert {item.path for item in analysis.nested_capsule.inner_artifacts} == {
        "runme.sh",
        "uramdisk.image.gz",
    }
    assert analysis.nested_capsule.writer_state == (
        "exact-conditional-mtd1-mtd4-ramdisk-writer-pinned"
    )
    assert {write.device for write in analysis.storage_writes} == {
        "/dev/mtd1",
        "/dev/mtd4",
        "/config/dropbear",
        "/config/scanfreqdone",
    }
    assert all(write.device != "/dev/mtd0" for write in analysis.storage_writes)
    assert analysis.external_media_write_authorized is False
    assert analysis.vendor_storage_write_authorized is False
    assert analysis.dcent_install_authorized is False


def test_t17_profile_rejects_the_s17_labelled_archive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t17 = x17.X17_PROFILES["am2-t17"]
    s17_relative = t17.relative_path.replace("T17-2.0.4", "S17-2.0.4")
    if not (WORKSPACE / s17_relative).is_file():
        pytest.skip("private held S17 firmware corpus is not present")
    monkeypatch.setitem(
        x17.X17_PROFILES,
        "am2-t17",
        replace(t17, relative_path=s17_relative),
    )

    with pytest.raises(x17.Am2X17InnerMediaError, match="exact profile"):
        x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)


def test_s17_original_profile_rejects_the_t17_labelled_archive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s17 = x17.X17_PROFILES["am2-xil-s17-original"]
    t17_relative = s17.relative_path.replace("S17-2.0.4", "T17-2.0.4")
    if not (WORKSPACE / t17_relative).is_file():
        pytest.skip("private held T17 firmware corpus is not present")
    monkeypatch.setitem(
        x17.X17_PROFILES,
        "am2-xil-s17-original",
        replace(s17, relative_path=t17_relative),
    )

    with pytest.raises(x17.Am2X17InnerMediaError, match="exact profile"):
        x17.analyze_am2_x17_inner_media("am2-xil-s17-original", WORKSPACE)


def test_s17e_and_t17e_share_the_exact_root_recovery_quartet() -> None:
    sources = [
        WORKSPACE / x17.X17_PROFILES[target].relative_path for target in ("am2-s17e", "am2-t17e")
    ]
    if not all(source.is_file() for source in sources):
        pytest.skip("private held firmware corpus is not present")
    analyses = [
        x17.analyze_am2_x17_inner_media(target, WORKSPACE) for target in ("am2-s17e", "am2-t17e")
    ]
    root_names = {"BOOT.bin", "devicetree.dtb", "uImage", "uramdisk.image.gz"}
    root_sets = [
        {
            (item.path, item.size_bytes, item.sha256)
            for item in analysis.artifacts
            if item.path in root_names
        }
        for analysis in analyses
    ]
    assert root_sets[0] == root_sets[1]
    assert len(root_sets[0]) == 4


def test_dry_run_does_not_contact_output_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    output = tmp_path / "does-not-exist" / "artifact"
    result = x17.prepare_am2_x17_host_artifact(target, corpus, output, execute=False)
    assert result.state == "plan-ready-no-output"
    assert result.executed is False
    assert not output.parent.exists()


def test_materializer_writes_wrapper_and_non_authorizing_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    output = tmp_path / "artifact"
    result = x17.prepare_am2_x17_host_artifact(target, corpus, output, execute=True)
    assert result.state == "host-artifact-generated-readback-verified"
    assert result.executed is True
    assert (output / "media" / "BOOT.bin").read_bytes() == _zynq_boot()
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["proof_stage"] == "host_artifact_generated"
    assert manifest["media_subdirectory"] == "media"
    assert manifest["external_media_write_authorized"] is False
    assert manifest["operator_boot_authorized"] is False
    assert manifest["vendor_storage_write_authorized"] is False
    assert manifest["dcent_install_authorized"] is False
    assert manifest["persistent_install_authorized"] is False
    assert manifest["device_contact"] == "none"


def test_materializer_refuses_existing_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    output = tmp_path / "artifact"
    output.mkdir()
    with pytest.raises(x17.Am2X17InnerMediaError, match="must not already exist"):
        x17.prepare_am2_x17_host_artifact(target, corpus, output, execute=True)


def test_analyzer_rejects_hard_linked_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    source = corpus / "fixture.zip"
    alias = corpus / "alias.zip"
    try:
        os.link(source, alias)
    except OSError as exc:
        pytest.skip(f"hard links unavailable: {exc}")
    with pytest.raises(x17.Am2X17InnerMediaError, match="hard-link aliases"):
        x17.analyze_am2_x17_inner_media(target, corpus)


def test_analyzer_rejects_symlinked_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    source = corpus / "fixture.zip"
    real = tmp_path / "real.zip"
    source.replace(real)
    try:
        source.symlink_to(real)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    with pytest.raises(x17.Am2X17InnerMediaError, match="escapes|real regular file"):
        x17.analyze_am2_x17_inner_media(target, corpus)


def test_analyzer_rejects_traversal_member(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    archive_path = corpus / "fixture.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("fixture/../BOOT.bin", b"unsafe")
    data = archive_path.read_bytes()
    profile = x17.X17_PROFILES[target]
    monkeypatch.setitem(
        x17.X17_PROFILES,
        target,
        x17._Profile(
            profile.board_target,
            profile.model,
            profile.relative_path,
            len(data),
            _sha256(data),
            profile.prefix_mode,
            profile.members,
            complete_vendor_tree=True,
            recovery_script_sha256=profile.recovery_script_sha256,
            recovery_script_bytes=profile.recovery_script_bytes,
            recovery_ramdisk_uncompressed_sha256=profile.recovery_ramdisk_uncompressed_sha256,
        ),
    )
    with pytest.raises(x17.Am2X17InnerMediaError, match="unsafe archive member"):
        x17.analyze_am2_x17_inner_media(target, corpus)


def test_analyzer_rejects_hash_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    archive = corpus / "fixture.zip"
    with archive.open("ab") as handle:
        handle.write(b"tamper")
    profile = x17.X17_PROFILES[target]
    monkeypatch.setitem(
        x17.X17_PROFILES,
        target,
        x17._Profile(
            profile.board_target,
            profile.model,
            profile.relative_path,
            archive.stat().st_size,
            profile.sha256,
            profile.prefix_mode,
            profile.members,
            complete_vendor_tree=True,
            recovery_script_sha256=profile.recovery_script_sha256,
            recovery_script_bytes=profile.recovery_script_bytes,
            recovery_ramdisk_uncompressed_sha256=profile.recovery_ramdisk_uncompressed_sha256,
        ),
    )
    with pytest.raises(x17.Am2X17InnerMediaError, match="SHA256"):
        x17.analyze_am2_x17_inner_media(target, corpus)
