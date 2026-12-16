from __future__ import annotations

import ast
import binascii
from dataclasses import fields, replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from types import SimpleNamespace
import zipfile

import pytest

from dcent_toolbox.core import am2_x17_inner_media as x17


WORKSPACE = Path(__file__).resolve().parents[3]


def _held_source(target: str) -> Path:
    if not (WORKSPACE / "knowledge-base").is_dir():
        pytest.skip("private held firmware corpus is not exported")
    source = WORKSPACE / x17.X17_PROFILES[target].relative_path
    assert source.is_file(), f"partial internal corpus loss: {source}"
    return source


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _changed_stat(result: os.stat_result, *, mtime_delta: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        st_dev=result.st_dev,
        st_ino=result.st_ino,
        st_mode=result.st_mode,
        st_nlink=result.st_nlink,
        st_size=result.st_size,
        st_mtime_ns=result.st_mtime_ns + mtime_delta,
        st_ctime_ns=result.st_ctime_ns,
        st_file_attributes=getattr(result, "st_file_attributes", 0),
    )


def _os_view(**overrides) -> SimpleNamespace:
    values = vars(os).copy()
    values.update(overrides)
    return SimpleNamespace(**values)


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


def test_module_has_no_process_network_or_device_executor_surface() -> None:
    source = Path(x17.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden_imports = {
        "ctypes",
        "requests",
        "socket",
        "subprocess",
        "urllib",
    }
    imported = set()
    forbidden_calls = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.func.attr in {"popen", "spawnl", "spawnv", "startfile", "system"}:
                    forbidden_calls.add(node.func.attr)
    assert not imported.intersection(forbidden_imports)
    assert not forbidden_calls


def test_output_parent_locator_allows_only_mkdir_metadata_deltas() -> None:
    before = (1, 2, 0o40700, 5, 4096, 10, 11, 0)
    after_mkdir = (1, 2, 0o40700, 6, 8192, 12, 13, 0)
    assert x17._directory_locator(before) == x17._directory_locator(after_mkdir)
    for changed in (
        (9, 2, 0o40700, 6, 8192, 12, 13, 0),
        (1, 9, 0o40700, 6, 8192, 12, 13, 0),
        (1, 2, 0o100600, 6, 8192, 12, 13, 0),
        (1, 2, 0o40700, 6, 8192, 12, 13, 0x400),
    ):
        assert x17._directory_locator(before) != x17._directory_locator(changed)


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
    _held_source(target)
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
    _held_source("am2-xil-s17-original")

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
    _held_source("am2-t17")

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


def test_public_t17_profile_mutation_cannot_redirect_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _held_source("am2-t17")
    t17 = x17.X17_PROFILES["am2-t17"]
    s17_relative = t17.relative_path.replace("T17-2.0.4", "S17-2.0.4")
    monkeypatch.setitem(
        x17.X17_PROFILES,
        "am2-t17",
        replace(t17, relative_path=s17_relative),
    )

    analysis = x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)
    assert analysis.archive_sha256 == (
        "18dddab5ddb1e899a0b4eb7c88ff2fb3faf250ae157389a3f66ad93be6baab73"
    )
    assert "SD_Antminer-T17-2.0.4-original.zip" in analysis.archive_path


def test_public_s17_profile_deep_mutation_cannot_redirect_admission() -> None:
    _held_source("am2-xil-s17-original")
    s17 = x17.X17_PROFILES["am2-xil-s17-original"]
    original = (s17.relative_path, s17.sha256, s17.members[0].path)
    try:
        object.__setattr__(s17, "relative_path", "does/not/exist.zip")
        object.__setattr__(s17, "sha256", "f" * 64)
        object.__setattr__(s17.members[0], "path", "forged")

        analysis = x17.analyze_am2_x17_inner_media("am2-xil-s17-original", WORKSPACE)
        assert analysis.archive_sha256 == (
            "54b0857bf5e3f8324cda9ce47a4fac3dce2b5f6d7500beb8b3cebf644a48fede"
        )
        assert analysis.artifacts[0].path == "Antminer-S17-2.0.4-original.tar.gz"
    finally:
        object.__setattr__(s17, "relative_path", original[0])
        object.__setattr__(s17, "sha256", original[1])
        object.__setattr__(s17.members[0], "path", original[2])


def test_s17e_and_t17e_share_the_exact_root_recovery_quartet() -> None:
    for target in ("am2-s17e", "am2-t17e"):
        _held_source(target)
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


def test_t17e_exact_profile_is_the_existing_nine_member_no_runme_tree() -> None:
    _held_source("am2-t17e")
    analysis = x17.analyze_am2_x17_inner_media("am2-t17e", WORKSPACE)
    assert analysis.archive_size_bytes == 48_748_519
    assert analysis.archive_sha256 == (
        "5eca68d32fbe724b43a2e66ba9d7d8102efa3f41dee67442c2bbc2d95eb8f238"
    )
    assert tuple(item.path for item in analysis.artifacts) == (
        "BOOT.bin",
        "devicetree.dtb",
        ".DS_Store",
        "uImage",
        "uramdisk.image.gz",
        "bin/BOOT.bin",
        "bin/devicetree.dtb",
        "bin/uImage",
        "bin/uramdisk.image.gz",
    )
    assert not any(item.path.endswith("runme.sh") for item in analysis.artifacts)


def test_dry_run_does_not_contact_output_path(tmp_path: Path) -> None:
    _held_source("am2-t17e")
    output = tmp_path / "does-not-exist" / "artifact"
    result = x17.prepare_am2_x17_host_artifact("am2-t17e", WORKSPACE, output, execute=False)
    assert result.state == "plan-ready-no-output"
    assert result.executed is False
    assert result.receipt_verified is True
    assert result.host_artifact_written_verified is False
    assert result.external_media_write_authorized is False
    assert not output.parent.exists()


def test_materializer_writes_wrapper_and_non_authorizing_manifest(
    tmp_path: Path,
) -> None:
    # Real-write execution form (restored 2026-10-13, test-debt lane). The
    # b792ef8e1 rewrite forged _write_exclusive into a no-op and os.open into
    # an OSError thrower, then asserted real readback bytes on disk -- a
    # contradiction: with writes forged, nothing lands and the module's own
    # readback + receipt verification (fail-close by design in b792ef8e1)
    # refuses to publish. The forged form has failed everywhere since
    # (toolbox per-file migration baseline records this exact failure). This
    # restoration keeps every postcondition the b792ef8e1 form asserted --
    # published state, executed/receipt/written flags, frozen-result
    # immutability, the exact BOOT.bin digest, and the full non-authorizing
    # manifest field set -- and exercises the exclusive-writer path for real.
    _held_source("am2-t17e")
    output = tmp_path / "artifact"

    result = x17.prepare_am2_x17_host_artifact("am2-t17e", WORKSPACE, output, execute=True)
    assert result.state == "host-artifact-generated-readback-verified"
    assert result.executed is True
    assert result.receipt_verified is True
    assert result.host_artifact_written_verified is True
    with pytest.raises(AttributeError):
        object.__setattr__(result, "host_artifact_written_verified", True)
    assert _sha256((output / "media" / "BOOT.bin").read_bytes()) == (
        "1bb18abbecbd45c33f81a9d5d3175b7f723d3fa87fb5d18a79462680e8c486bf"
    )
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
    tmp_path: Path,
) -> None:
    _held_source("am2-t17e")
    output = tmp_path / "artifact"
    output.mkdir()
    with pytest.raises(x17.Am2X17InnerMediaError, match="must not already exist"):
        x17.prepare_am2_x17_host_artifact("am2-t17e", WORKSPACE, output, execute=True)


def test_exact_reader_rejects_hard_link_and_hash_mismatch(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"exact-reader-fixture")
    alias = tmp_path / "alias.bin"
    try:
        os.link(source, alias)
    except OSError as exc:
        pytest.skip(f"hard links unavailable: {exc}")
    with pytest.raises(x17.Am2X17InnerMediaError, match="singly-linked"):
        x17._snapshot_exact_regular_file(
            source,
            source.stat().st_size,
            _sha256(b"exact-reader-fixture"),
            1024,
            "fixture",
        )
    alias.unlink()
    with pytest.raises(x17.Am2X17InnerMediaError, match="SHA256"):
        x17._snapshot_exact_regular_file(
            source,
            source.stat().st_size,
            "f" * 64,
            1024,
            "fixture",
        )


def test_exact_reader_checks_size_and_ceiling_before_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"held")
    reads = 0

    def forbidden_read(descriptor: int, count: int) -> bytes:
        nonlocal reads
        del descriptor, count
        reads += 1
        raise AssertionError("reader must not be reached")

    with monkeypatch.context() as patcher:
        patcher.setattr(x17, "os", _os_view(read=forbidden_read))
        with pytest.raises(x17.Am2X17InnerMediaError, match="size"):
            x17._snapshot_exact_regular_file(source, 5, "f" * 64, 1024, "fixture")
    assert reads == 0
    with pytest.raises(x17.Am2X17InnerMediaError, match="ceiling"):
        x17._snapshot_exact_regular_file(source, 1025, "f" * 64, 1024, "fixture")


def test_exact_reader_rejects_symlinked_parent(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    source = real / "source.bin"
    source.write_bytes(b"held")
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(real, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    with pytest.raises(x17.Am2X17InnerMediaError, match="component symlink"):
        x17._snapshot_exact_regular_file(
            alias / source.name,
            4,
            _sha256(b"held"),
            1024,
            "fixture",
        )


def test_exact_reader_rejects_growth_and_metadata_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.bin"
    data = b"bounded-reader"
    source.write_bytes(data)
    real_read = os.read

    def growing_read(descriptor: int, count: int) -> bytes:
        if count == 1:
            return b"x"
        return real_read(descriptor, count)

    with monkeypatch.context() as patcher:
        patcher.setattr(x17, "os", _os_view(read=growing_read))
        with pytest.raises(x17.Am2X17InnerMediaError, match="grew"):
            x17._snapshot_exact_regular_file(source, len(data), _sha256(data), 1024, "fixture")

    real_fstat = os.fstat
    calls = 0

    def changing_fstat(descriptor: int):
        nonlocal calls
        calls += 1
        result = real_fstat(descriptor)
        if calls == 2:
            return _changed_stat(result)
        return result

    with monkeypatch.context() as patcher:
        patcher.setattr(x17, "os", _os_view(fstat=changing_fstat))
        with pytest.raises(x17.Am2X17InnerMediaError, match="identity changed"):
            x17._snapshot_exact_regular_file(source, len(data), _sha256(data), 1024, "fixture")


def test_exact_reader_rechecks_every_locator_component_after_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.bin"
    data = b"locator-reader"
    source.write_bytes(data)
    real_lstat = os.lstat
    component_count = len(x17._component_paths(source))
    calls = 0

    def changing_lstat(path):
        nonlocal calls
        calls += 1
        result = real_lstat(path)
        if calls > component_count and Path(path) == source.parent:
            return _changed_stat(result)
        return result

    monkeypatch.setattr(x17, "os", _os_view(lstat=changing_lstat))
    with pytest.raises(x17.Am2X17InnerMediaError, match="path changed"):
        x17._snapshot_exact_regular_file(source, len(data), _sha256(data), 1024, "fixture")


def test_failed_exclusive_write_removes_its_unregistered_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "artifact.bin"
    calls = 0

    def poisoned_read(descriptor: int, count: int) -> bytes:
        nonlocal calls
        del descriptor, count
        calls += 1
        return b"x" * 7 if calls == 1 else b""

    monkeypatch.setattr(x17, "os", _os_view(read=poisoned_read))
    with pytest.raises(x17.Am2X17InnerMediaError, match="readback mismatch"):
        x17._write_exclusive(destination, b"payload")
    assert not destination.exists()


def test_final_materialized_sweep_rejects_post_manifest_member_poison(tmp_path: Path) -> None:
    output = tmp_path / "output"
    media = output / "media"
    media.mkdir(parents=True)
    expected = b"canonical-boot"
    member = media / "BOOT.bin"
    member.write_bytes(expected)
    manifest = b"{}\n"
    (output / "manifest.json").write_bytes(manifest)
    member.write_bytes(b"forged-payload")

    with pytest.raises(x17.Am2X17InnerMediaError, match="SHA256"):
        x17._verify_materialized_files(
            output,
            {"BOOT.bin": expected},
            manifest,
        )


def test_archive_path_grammar_rejects_traversal() -> None:
    with pytest.raises(x17.Am2X17InnerMediaError, match="unsafe archive member"):
        x17._safe_path("fixture/../BOOT.bin")

    with pytest.raises(x17.Am2X17InnerMediaError, match="output path traversal"):
        x17._output_allowed(Path("parent") / ".." / "artifact")
    with pytest.raises(x17.Am2X17InnerMediaError, match="device namespace"):
        x17._output_allowed(Path(r"\\.\PhysicalDrive0"))


def test_public_profile_insertion_cannot_create_a_new_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus, target = _fixture_profile(tmp_path, monkeypatch)
    with pytest.raises(x17.Am2X17InnerMediaError, match="unsupported X17 target"):
        x17.analyze_am2_x17_inner_media(target, corpus)


def test_direct_and_replace_construction_cannot_mint_trust() -> None:
    _held_source("am2-t17e")
    genuine = x17.analyze_am2_x17_inner_media("am2-t17e", WORKSPACE)
    init_values = {
        item.name: getattr(genuine, item.name)
        for item in fields(x17.X17InnerMediaAnalysis)
        if item.init
    }
    direct = x17.X17InnerMediaAnalysis(**init_values)
    forged = replace(genuine, model="forged")
    for receipt in (direct, forged):
        assert receipt.receipt_verified is False
        assert receipt.archive_identity_verified is False
        assert receipt.inner_members_verified is False
        assert receipt.host_artifact_materialization_authorized is False
        assert receipt.external_media_write_authorized is False
        assert receipt.vendor_storage_write_authorized is False
        assert receipt.dcent_install_authorized is False
        assert receipt.proof_scope == "unverified"
    with pytest.raises(TypeError):
        x17.X17InnerMediaAnalysis(**init_values, archive_identity_verified=True)


def test_public_globals_helpers_and_builtins_do_not_feed_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _held_source("am2-t17e")

    def forged_reader(source, expected_size, expected_sha256, maximum_size, label):
        del source, expected_size, expected_sha256, maximum_size, label
        return b"forged"

    monkeypatch.setitem(x17.X17_PROFILES, "am2-t17e", x17.X17_PROFILES["am2-s17e"])
    monkeypatch.setattr(x17, "str", lambda value: "forged", raising=False)
    monkeypatch.setattr(x17, "tuple", lambda value=(): ("forged",), raising=False)
    monkeypatch.setattr(x17, "len", lambda value: 0, raising=False)
    monkeypatch.setattr(x17, "X17Artifact", lambda *args, **kwargs: "forged")
    monkeypatch.setattr(x17, "X17InnerMediaAnalysis", lambda *args, **kwargs: "forged")
    monkeypatch.setattr(x17, "_SIGNED_WRITES", {"am2-t17e": ("forged",)})
    monkeypatch.setattr(
        x17._snapshot_exact_regular_file,
        "__code__",
        forged_reader.__code__,
    )
    monkeypatch.setattr(
        x17._snapshot_exact_regular_file,
        "__defaults__",
        ("forged",),
    )

    analysis = x17.analyze_am2_x17_inner_media("am2-t17e", WORKSPACE)
    assert analysis.receipt_verified is True
    assert analysis.board_target == "am2-t17e"
    assert analysis.archive_sha256 == (
        "5eca68d32fbe724b43a2e66ba9d7d8102efa3f41dee67442c2bbc2d95eb8f238"
    )
    assert len(analysis.artifacts) == 9


def test_prior_receipt_nested_objects_are_fresh_and_cannot_poison_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _held_source("am2-t17")
    first = x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)
    assert first.nested_capsule is not None
    object.__setattr__(first.artifacts[0], "sha256", "f" * 64)
    object.__setattr__(first.storage_writes[0], "device", "/dev/forged")
    object.__setattr__(first.proof_facets[0], "state", "forged")
    object.__setattr__(first.nested_capsule.inner_artifacts[0], "path", "forged")
    monkeypatch.setitem(x17._SIGNED_WRITER_STATES, "am2-t17", "forged")
    monkeypatch.setitem(
        x17._SIGNED_CAPSULE_VARIABLES["am2-t17"],
        "fw.tar.gz",
        (1, "f" * 64),
    )
    assert first.receipt_verified is False
    assert first.archive_identity_verified is False
    assert first.proof_scope == "unverified"
    poisoned = first.to_dict()
    assert poisoned["receipt_verified"] is False
    assert poisoned["host_artifact_materialization_authorized"] is False
    assert poisoned["nested_capsule"]["inner_artifacts"][0]["path"] == "forged"

    second = x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)
    assert second.receipt_verified is True
    assert second.artifacts[0].sha256 != "f" * 64
    assert second.storage_writes[0].device == "/dev/mtd1"
    assert second.proof_facets[0].state == "proven"
    assert second.nested_capsule is not None
    assert second.nested_capsule.inner_artifacts[0].path == "runme.sh"


def test_verified_receipt_authority_properties_resist_object_setattr() -> None:
    _held_source("am2-t17e")
    analysis = x17.analyze_am2_x17_inner_media("am2-t17e", WORKSPACE)
    for name in (
        "receipt_verified",
        "archive_identity_verified",
        "host_artifact_materialization_authorized",
        "external_media_write_authorized",
        "vendor_storage_write_authorized",
        "dcent_install_authorized",
        "to_dict",
    ):
        with pytest.raises(AttributeError):
            object.__setattr__(analysis, name, True)
    assert analysis.receipt_verified is True
    object.__setattr__(analysis.artifacts[0], "sha256", "f" * 64)
    assert analysis.receipt_verified is False
    assert analysis.to_dict()["receipt_verified"] is False
    assert analysis.to_dict()["external_media_write_authorized"] is False


def test_private_mints_ignore_every_public_dataclass_constructor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _held_source("am2-t17")

    def forged_code():
        marker = None

        def forged(self, *args, **kwargs):
            del self, args, kwargs
            return marker

        return forged.__code__

    classes = (
        x17.X17MemberPin,
        x17.X17ProofFacet,
        x17.X17StorageWrite,
        x17.X17Artifact,
        x17.X17NestedCapsule,
        x17.X17InnerMediaAnalysis,
        x17.X17HostArtifactResult,
        x17._Profile,
    )
    for item_type in classes:
        monkeypatch.setattr(item_type.__init__, "__code__", forged_code())
    for name in (
        "X17MemberPin",
        "X17ProofFacet",
        "X17StorageWrite",
        "X17Artifact",
        "X17NestedCapsule",
        "X17InnerMediaAnalysis",
        "X17HostArtifactResult",
        "_Profile",
    ):
        monkeypatch.setattr(x17, name, lambda *args, **kwargs: "forged")

    analysis = x17.analyze_am2_x17_inner_media("am2-t17", WORKSPACE)
    result = x17.prepare_am2_x17_host_artifact(
        "am2-t17", WORKSPACE, tmp_path / "unused", execute=False
    )
    assert analysis.receipt_verified is True
    assert analysis.nested_capsule is not None
    assert analysis.nested_capsule.inner_artifacts[0].path == "runme.sh"
    assert result.receipt_verified is True


def test_private_mints_ignore_every_public_dataclass_new_in_isolated_process() -> None:
    _held_source("am2-t17e")
    script = """
from pathlib import Path
from dcent_toolbox.core import am2_x17_inner_media as x
classes = (
    x.X17MemberPin, x.X17ProofFacet, x.X17StorageWrite, x.X17Artifact,
    x.X17NestedCapsule, x.X17InnerMediaAnalysis, x.X17HostArtifactResult, x._Profile,
)
for item_type in classes:
    item_type.__new__ = staticmethod(
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("public new used"))
    )
analysis = x.analyze_am2_x17_inner_media("am2-t17e", Path.cwd())
result = x.prepare_am2_x17_host_artifact(
    "am2-t17e", Path.cwd(), Path("unused"), execute=False
)
assert analysis.receipt_verified is True
assert analysis.artifacts[0].path == "BOOT.bin"
assert result.receipt_verified is True
"""
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(WORKSPACE / "projects/dcent-toolbox/src")
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=WORKSPACE,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr


def test_host_result_direct_and_replace_construction_cannot_mint_write_receipt(
    tmp_path: Path,
) -> None:
    _held_source("am2-t17e")
    genuine = x17.prepare_am2_x17_host_artifact(
        "am2-t17e", WORKSPACE, tmp_path / "unused", execute=False
    )
    direct = x17.X17HostArtifactResult(
        genuine.analysis,
        genuine.state,
        genuine.output_directory,
        True,
        genuine.message,
    )
    forged = replace(genuine, executed=True)
    for result in (direct, forged):
        assert result.receipt_verified is False
        assert result.host_artifact_written_verified is False
        assert result.external_media_write_authorized is False
        assert result.vendor_storage_write_authorized is False
        assert result.dcent_payload_substitution_authorized is False
        assert result.dcent_install_authorized is False
        assert result.persistent_install_authorized is False
        assert result.cold_boot_witnessed is False
        assert result.device_contact == "none"
        assert result.network_contact == "none"
    with pytest.raises(TypeError):
        x17.X17HostArtifactResult(
            genuine.analysis,
            genuine.state,
            genuine.output_directory,
            True,
            genuine.message,
            host_artifact_written_verified=True,
        )
    with pytest.raises(AttributeError):
        object.__setattr__(genuine, "dcent_install_authorized", True)
    with pytest.raises(AttributeError):
        object.__setattr__(genuine, "to_dict", lambda: {"receipt_verified": True})
    object.__setattr__(genuine, "state", "forged")
    assert genuine.receipt_verified is False
    assert genuine.host_artifact_written_verified is False
    serialized = genuine.to_dict()
    assert serialized["receipt_verified"] is False
    assert serialized["dcent_install_authorized"] is False


def test_execute_requires_an_exact_boolean(tmp_path: Path) -> None:
    class Truthy:
        def __bool__(self) -> bool:
            return True

    with pytest.raises(x17.Am2X17InnerMediaError, match="plain boolean"):
        x17.prepare_am2_x17_host_artifact(
            "am2-t17e",
            WORKSPACE,
            tmp_path / "artifact",
            execute=Truthy(),
        )

    class ForgedPath:
        contacted = False

        def __fspath__(self) -> str:
            self.contacted = True
            return str(WORKSPACE)

    forged = ForgedPath()
    with pytest.raises(x17.Am2X17InnerMediaError, match="plain string or Path"):
        x17.analyze_am2_x17_inner_media("am2-t17e", forged)
    assert forged.contacted is False
