"""Real FAT interoperability, geometry and reproducibility regression checks.

All images and extracted payloads are ordinary files under tmp_path. These
tests never mount a filesystem, write removable media, or contact a miner.
"""

from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import time
from pathlib import Path

import pytest

from dcent_toolbox.unlocks import sd_card_builder as b


def _boot_files(root: Path) -> dict[str, bytes]:
    root.mkdir()
    boot = bytearray(b"B" * 9000)
    boot[0x20:0x28] = b"\x66\x55\x99\xaaXNLX"
    payloads = {
        "BOOT.bin": bytes(boot),
        "uImage": b"\x27\x05\x19\x56" + b"K" * 13000,
        "devicetree.dtb": b"\xd0\x0d\xfe\xed" + b"D" * 700,
        "uramdisk.image.gz": b"\x27\x05\x19\x56" + b"R" * 19000,
        "uEnv.txt": b"bootargs=console=ttyPS0\n",
        "system.bit": b"test-only-bitstream",
    }
    for name, payload in payloads.items():
        (root / name).write_bytes(payload)
    return payloads


def test_all_supported_sizes_have_spec_valid_cluster_counts():
    for size_mb in range(b.MIN_IMAGE_MB, b.MAX_IMAGE_MB + 1):
        sectors = size_mb * 2048 - b.PARTITION_START_SECTOR
        bits, spc, fat_sectors = b._fat_geometry(sectors)
        reserved, root_sectors = (32, 0) if bits == 32 else (1, 32)
        clusters = (sectors - reserved - 2 * fat_sectors - root_sectors) // spc
        assert (65525 <= clusters) if bits == 32 else (4085 <= clusters < 65525)
        assert fat_sectors * b.SECTOR_SIZE // (bits // 8) >= clusters + 2


@pytest.mark.parametrize("size_mb", [32, 33, 34, 64, 128, 512])
@pytest.mark.parametrize("backend", [b.BACKEND_HANDROLLED, b.BACKEND_MTOOLS])
def test_real_filesystems_are_fsck_clean_and_mcopy_payload_exact(tmp_path, size_mb, backend):
    if not shutil.which("mcopy") or not shutil.which("fsck.fat"):
        pytest.skip("independent mtools/fsck.fat readers unavailable")
    if backend == b.BACKEND_MTOOLS and not b.detect_sd_tools()["mtools"]:
        pytest.skip("mtools formatter unavailable")
    source = tmp_path / "boot"
    payloads = _boot_files(source)
    image = tmp_path / "card.img"
    result = b.build_sd_image(
        source, image, target_model="S19j Pro", image_size_mb=size_mb, backend=backend,
        allow_unpinned_boot="BOOT.bin",
    )
    assert result.backend == backend  # An unnoticed fallback cannot pass this test.
    assert result.verified is True
    assert result.verify_method == "fsck.fat"
    assert image.stat().st_size == size_mb * 1024 * 1024
    layout = b.validate_image_layout(image)
    assert layout.partition_type == (
        b.FAT16_PARTITION_TYPE if size_mb < 34 else b.FAT32_PARTITION_TYPE
    )
    for name, expected in payloads.items():
        extracted = tmp_path / (name + ".readback")
        subprocess.run(
            ["mcopy", "-i", f"{image}@@1M", f"::{name}", str(extracted)],
            check=True, capture_output=True,
        )
        assert extracted.read_bytes() == expected


@pytest.mark.parametrize("backend", [b.BACKEND_HANDROLLED, b.BACKEND_MTOOLS])
def test_build_is_reproducible_across_clock_and_source_mtime_changes(tmp_path, monkeypatch, backend):
    if backend == b.BACKEND_MTOOLS and not b.detect_sd_tools()["mtools"]:
        pytest.skip("mtools formatter unavailable")
    source = tmp_path / "boot"
    _boot_files(source)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1792022400")
    first, second = tmp_path / "first.img", tmp_path / "second.img"
    b.build_sd_image(source, first, target_model="S19j Pro", backend=backend,
                     allow_unpinned_boot="BOOT.bin")
    # FAT stores two-second resolution. This distinguishes actual output
    # reproducibility from two builds that accidentally share a clock tick.
    time.sleep(2.1)
    import os

    for path in source.iterdir():
        os.utime(path, (946684800, 946684800))
    b.build_sd_image(source, second, target_model="S19j Pro", backend=backend,
                     allow_unpinned_boot="BOOT.bin")
    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest()


def test_layout_rejects_small_fat32_even_without_external_checker(tmp_path, monkeypatch):
    image = tmp_path / "old-invalid.img"
    b._build_image_handrolled(image, 64 * 1024 * 1024, [("BOOT.bin", b"B" * 9000)])
    data = bytearray(image.read_bytes())
    data[b.PARTITION_START_SECTOR * b.SECTOR_SIZE + 13] = 8  # Old, invalid 4 KiB clusters.
    image.write_bytes(data)
    monkeypatch.setattr(b, "_which", lambda name: None)
    result = b.verify_sd_image(image, ["BOOT.bin"])
    assert result.ok is False
    assert "cluster count" in result.detail


def test_fat32_allocations_above_16bit_cluster_boundary_do_not_overlap(tmp_path):
    if not shutil.which("mcopy"):
        pytest.skip("independent mtools payload reader unavailable")
    image = tmp_path / "large-clusters.img"
    payloads = [
        ("BOOT.bin", b"B" * (34 * 1024 * 1024)),
        ("second.bin", b"S" * 1800),
        ("third.bin", b"T" * 2500),
        ("empty.bin", b""),
    ]
    b._build_image_handrolled(image, 64 * 1024 * 1024, payloads)
    assert b.verify_sd_image(image, [name for name, _ in payloads]).ok
    data = image.read_bytes()
    part = b.PARTITION_START_SECTOR * b.SECTOR_SIZE
    fat_sectors = struct.unpack_from("<I", data, part + 36)[0]
    root = part + (32 + 2 * fat_sectors) * b.SECTOR_SIZE
    second_entry = data[root + 64 : root + 96]
    second_cluster = (
        struct.unpack_from("<H", second_entry, 20)[0] << 16
        | struct.unpack_from("<H", second_entry, 26)[0]
    )
    assert second_cluster > 65535
    for name, expected in payloads[1:]:
        target = tmp_path / (name + ".readback")
        subprocess.run(
            ["mcopy", "-i", f"{image}@@1M", f"::{name}", str(target)],
            check=True, capture_output=True,
        )
        assert target.read_bytes() == expected


def test_fat32_root_grows_for_full_am2_roster_and_lfns_across_cluster_boundaries(tmp_path):
    if not shutil.which("mcopy") or not shutil.which("fsck.fat"):
        pytest.skip("independent mtools/fsck.fat readers unavailable")
    names = [
        "am2-fabric.itb", "boot.bin", "u-boot.img", "system.bit.gz",
        "system_bm.bit.gz", "miner.btm", "miner.btm.sig", "uImage",
        "devicetree.dtb", "uEnv.txt",
    ]
    names += [f"per-board-profile-number-{i:02d}.json" for i in range(20)]
    names += ["x" * 250 + ".json"]  # 255 chars needs 20 LFN entries + SFN.
    payloads = [(name, (name.encode("ascii") + b"\n") * 50) for name in names]
    image = tmp_path / "many-files.img"
    b._build_image_handrolled(image, 64 * 1024 * 1024, payloads)
    result = b.verify_sd_image(image, names)
    assert result.ok is True
    assert result.method == "fsck.fat"
    for i, (name, expected) in enumerate(payloads):
        target = tmp_path / f"readback-{i}"
        subprocess.run(
            ["mcopy", "-i", f"{image}@@1M", f"::{name}", str(target)],
            check=True, capture_output=True,
        )
        assert target.read_bytes() == expected
