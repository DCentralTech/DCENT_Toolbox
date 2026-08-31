"""Exact Nano 3S UBI patch-plan and replacement-only KDIMG regressions."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

import pytest

from dcent_toolbox.core.k230_ubi_patch import (
    K230UbiPatchError,
    NANO3S_MM319_ROOTFS_PROFILE,
    build_nano3s_rootfs_mutation_kdimg,
    plan_k230_rootfs_patch,
    rootfs_patch_profile_for,
    validate_k230_rootfs_candidate,
    validate_nano3s_rootfs_content_inventory,
)


ROOT = Path(__file__).resolve().parents[3]
STOCK_DIR = ROOT / "research/firmware-archive/avalon-k230/stock"
STOCK_ROOTFS = STOCK_DIR / "nano3s-aup-payloads/rootfs.bin"
STOCK_AUP = STOCK_DIR / "nano3s-udisk-extract/USB_UP.AUP"


def _ubi_crc32(data: bytes) -> int:
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _resequenced_valid_ubi(raw: bytes) -> bytes:
    """Change only the UBI image sequence, retaining a valid UBIFS payload."""
    result = bytearray(raw)
    peb_size = NANO3S_MM319_ROOTFS_PROFILE.peb_size
    for base in range(0, len(result), peb_size):
        old = struct.unpack_from(">I", result, base + 24)[0]
        struct.pack_into(">I", result, base + 24, (old + 1) & 0xFFFFFFFF)
        struct.pack_into(">I", result, base + 60, _ubi_crc32(result[base : base + 60]))
    return bytes(result)


@pytest.mark.skipif(
    not STOCK_ROOTFS.exists() or not STOCK_AUP.exists(),
    reason="held exact Nano 3S AUP/rootfs donors not present",
)
class TestNano3sRootfsPatchProfile:
    def test_exact_sparse_donor_yields_reproducible_tool_plan(self):
        raw = STOCK_ROOTFS.read_bytes()
        plan = plan_k230_rootfs_patch(raw, "nano3s")

        assert plan.profile == NANO3S_MM319_ROOTFS_PROFILE
        assert plan.profile.donor_size == len(raw) == 21_495_808
        assert hashlib.sha256(raw).hexdigest() == plan.profile.donor_sha256
        assert plan.profile.serialized_peb_count == 164
        assert plan.profile.physical_data_peb_count == 162
        assert plan.profile.reserved_pebs == 331
        assert plan.profile.ubifs_max_leb_count == 330
        assert plan.profile.slot_offset == 0x1200000
        assert plan.profile.slot_size == 0x3000000
        assert plan.profile.access_payload_policy == "external-static-key-only-service-required"
        assert plan.mkfs_ubifs_argv_template == (
            "mkfs.ubifs",
            "-q",
            "-r",
            "<EXTRACTED_ROOT>",
            "-o",
            "rootfs.ubifs",
            "-m",
            "2048",
            "-e",
            "126976",
            "-c",
            "330",
        )
        assert plan.ubinize_argv_template == (
            "ubinize",
            "-o",
            "rootfs.ubi",
            "-m",
            "2048",
            "-p",
            "131072",
            "ubinize.cfg",
        )
        assert plan.ubinize_config_template == (
            "[rootfs]\n"
            "mode=ubi\n"
            "image=rootfs.ubifs\n"
            "vol_id=0\n"
            "vol_type=dynamic\n"
            "vol_name=ubi_rootfs_part\n"
            "vol_alignment=1\n"
            "vol_size=42029056\n"
            "vol_flags=autoresize\n"
        )
        assert plan.release_authority is False
        assert plan.install_authority is False
        assert plan.write_authority is False
        assert plan.device_io is False

    def test_complete_extracted_content_pins_stock_owner_and_access_gap(self):
        extracted = STOCK_DIR / "nano3s-rootfs"
        files = {
            path.relative_to(extracted).as_posix(): path.read_bytes()
            for path in extracted.rglob("*")
            if path.is_file()
        }
        evidence = validate_nano3s_rootfs_content_inventory(files)

        assert evidence.file_count == 1_521
        assert evidence.init_anchor_count == 7
        assert evidence.stock_access_binaries_present == ()
        assert evidence.stock_owner_launch_preserved is True
        assert evidence.filesystem_metadata_verified is False
        assert evidence.static_access_payload_present is False
        assert evidence.patch_ready is False
        assert evidence.release_authority is False
        assert evidence.install_authority is False
        assert evidence.write_authority is False

        wrong_rcs = dict(files)
        wrong_rcs["etc/init.d/rcS"] += b"\n# drift\n"
        with pytest.raises(K230UbiPatchError, match="wrong stock rcS"):
            validate_nano3s_rootfs_content_inventory(wrong_rcs)

        fake_access = dict(files)
        removed_name = next(
            name for name in fake_access if name not in {"etc/init.d/rcS", "bin/busybox"}
        )
        del fake_access[removed_name]
        fake_access["usr/sbin/sshd"] = b"not-an-access-server"
        with pytest.raises(K230UbiPatchError, match="access policy drifted"):
            validate_nano3s_rootfs_content_inventory(fake_access)

    def test_candidate_geometry_accepts_valid_sparse_resequence(self):
        plan = plan_k230_rootfs_patch(STOCK_ROOTFS.read_bytes(), "nano3s")
        candidate_bytes = _resequenced_valid_ubi(STOCK_ROOTFS.read_bytes())
        candidate = validate_k230_rootfs_candidate(candidate_bytes, plan)

        assert candidate.changed_from_donor is True
        assert candidate.serialized_peb_count == 164
        assert candidate.physical_data_peb_count == 162
        assert candidate.ubifs_leb_count == 162
        assert candidate.ubifs_max_leb_count == 330
        assert candidate.image_sha256 == hashlib.sha256(candidate_bytes).hexdigest()
        assert candidate.release_authority is False
        assert candidate.install_authority is False
        assert candidate.write_authority is False

    def test_end_to_end_kdimg_contains_only_rootfs(self):
        candidate_bytes = _resequenced_valid_ubi(STOCK_ROOTFS.read_bytes())
        built = build_nano3s_rootfs_mutation_kdimg(STOCK_AUP.read_bytes(), candidate_bytes)

        assert built.candidate.changed_from_donor is True
        assert [part.name for part in built.kdimg.image.partitions] == ["rootfs"]
        part = built.kdimg.image.partitions[0]
        assert part.nand_offset == 0x1200000
        assert part.part_size == 0x3000000
        flashed = built.kdimg.image.read_part_data(part)
        assert flashed[: len(candidate_bytes)] == candidate_bytes
        assert flashed[len(candidate_bytes) :] == b"\xff" * (part.part_size - len(candidate_bytes))
        built.kdimg.image.verify_all()

    def test_unchanged_donor_is_not_a_mutation(self):
        with pytest.raises(K230UbiPatchError, match="byte-identical"):
            build_nano3s_rootfs_mutation_kdimg(STOCK_AUP.read_bytes(), STOCK_ROOTFS.read_bytes())

    def test_wrong_volume_name_and_corrupt_ubifs_geometry_fail_closed(self):
        raw = STOCK_ROOTFS.read_bytes()
        plan = plan_k230_rootfs_patch(raw, "nano3s")

        wrong_name = bytearray(raw)
        for table_base in (4096, 131_072 + 4096):
            name_offset = table_base + 16
            wrong_name[name_offset] = ord("x")
            record = wrong_name[table_base : table_base + 168]
            struct.pack_into(">I", wrong_name, table_base + 168, _ubi_crc32(record))
        with pytest.raises(K230UbiPatchError, match="volume geometry"):
            validate_k230_rootfs_candidate(bytes(wrong_name), plan)

        wrong_ubifs = bytearray(raw)
        first_data = 2 * 131_072 + 4096
        struct.pack_into("<I", wrong_ubifs, first_data + 44, 329)
        with pytest.raises(K230UbiPatchError, match="volume geometry"):
            validate_k230_rootfs_candidate(bytes(wrong_ubifs), plan)

    def test_wrong_donor_model_and_unadmitted_package_fail_closed(self):
        raw = STOCK_ROOTFS.read_bytes()
        with pytest.raises(K230UbiPatchError, match="no admitted"):
            plan_k230_rootfs_patch(raw, "avalonq")
        with pytest.raises(K230UbiPatchError, match="exact admitted donor"):
            plan_k230_rootfs_patch(raw[:-1], "nano3s")
        with pytest.raises(K230UbiPatchError, match="AUP donor is not admitted"):
            build_nano3s_rootfs_mutation_kdimg(STOCK_AUP.read_bytes()[:-1], raw)


def test_only_nano3s_patch_profile_is_admitted():
    assert rootfs_patch_profile_for("nano3s") is NANO3S_MM319_ROOTFS_PROFILE
    for model in ("nano3", "avalonq", "a15x-k230"):
        with pytest.raises(K230UbiPatchError, match="no admitted"):
            rootfs_patch_profile_for(model)


@pytest.mark.parametrize("bad", [bytearray(b"UBI#"), memoryview(b"UBI#"), "UBI#", b""])
def test_candidate_requires_nonempty_immutable_bytes(bad):
    profile = NANO3S_MM319_ROOTFS_PROFILE
    # Constructing an untrusted plan is insufficient: exact plan type/profile
    # is checked before candidate bytes, so use the real held donor when present.
    if not STOCK_ROOTFS.exists():
        pytest.skip("held exact Nano 3S rootfs donor not present")
    plan = plan_k230_rootfs_patch(STOCK_ROOTFS.read_bytes(), profile.model_key)
    with pytest.raises(K230UbiPatchError, match="nonempty immutable bytes"):
        validate_k230_rootfs_candidate(bad, plan)
