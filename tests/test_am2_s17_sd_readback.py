# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only readback tests for the S17-family AM2 SD media contract.

Every fixture image is synthesized in memory from the exact layout that
dcentos/scripts/build_sd_s19pro.sh writes (MBR geometry, FAT32
boot partition, member set, uEnv SD-TRIAL contract, raw squashfs second
partition). No block device, mount, miner, or network is touched.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from dcent_toolbox.core.am2_s17_sd_readback import (
    Am2S17SdReadbackError,
    S17_SD_MEDIA_TARGETS,
    readback_am2_s17_sd_image,
)

_BPS = 512
_SPC = 8
_RESERVED = 32
_FATS = 2
_FAT_SECTORS = 256
_TOTAL_SECTORS = 196608  # exactly 96 MiB
_DATA_SECTOR = _RESERVED + _FATS * _FAT_SECTORS
_CLUSTER_BYTES = _BPS * _SPC
_ROOT_CLUSTER = 2
_P1_OFFSET_SECTORS = 2048
_P2_OFFSET_SECTORS = _P1_OFFSET_SECTORS + _TOTAL_SECTORS
_P2_SECTORS = 2048

_UENV_CONTRACT = b"""\
# DCENT_OS lab SD boot for AM2 Zynq S17 Pro / S19 Pro control boards
bootargs=mem=228M console=ttyPS0,115200 root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait earlyprintk
bm_kernel_addr=0x2000000
bm_devicetree_addr=0x3000000
uenvcmd=load mmc 0 0x3FFFFC0 u-boot.img && go 0x4000000
bm_bitstream_load_addr=0x1000000
bm_bitstream_addr=0x1800000
bm_load_bitstream=load mmc 0 ${bm_bitstream_load_addr} system.bit.gz && unzip ${bm_bitstream_load_addr} ${bm_bitstream_addr} && fpga loadb 0 ${bm_bitstream_addr} ${filesize}
bm_set_bootargs=setenv bootargs mem=228M console=ttyPS0,115200 root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait earlyprintk
bm_load_sd_images=fatload mmc 0 ${bm_kernel_addr} uImage && fatload mmc 0 ${bm_devicetree_addr} devicetree.dtb
sd_uenvcmd=echo === DCENT_OS Booting from SD ===; if run bm_load_bitstream; then echo FPGA programmed; else echo FPGA load failed - booting anyway; fi; run bm_load_sd_images && run bm_set_bootargs && bootm ${bm_kernel_addr} - ${bm_devicetree_addr}
"""


def _zynq_boot_blob() -> bytes:
    words = [0xEAFFFFFE] * 8 + [0xAA995566, 0x584C4E58] + [0] * 8
    words.append((~sum(words[8:18])) & 0xFFFFFFFF)
    return struct.pack("<19I", *words) + b"\x00" * 0x20


def _dtb_blob(total: int = 64) -> bytes:
    return b"\xd0\x0d\xfe\xed" + struct.pack(">I", total) + b"\x00" * (total - 8)


def _default_members() -> dict[str, bytes]:
    return {
        "boot.bin": _zynq_boot_blob(),
        "u-boot.img": b"uboot-payload",
        "system.bit.gz": b"\x1f\x8b" + b"\x00" * 30,
        "system_bm.bit.gz": b"\x1f\x8b" + b"\x00" * 30,
        "miner.btm": b"btm-payload",
        "miner.btm.sig": b"signature",
        "uImage": b"\x27\x05\x19\x56" + b"kernel",
        "devicetree.dtb": _dtb_blob(),
        "uEnv.txt": _UENV_CONTRACT,
        "am2-fabric.itb": _dtb_blob(128),
    }


def _short_checksum(short: bytes) -> int:
    value = 0
    for byte in short:
        value = (((value & 1) << 7) + (value >> 1) + byte) & 0xFF
    return value


def _is_short_name(name: str) -> bool:
    base, dot, ext = name.partition(".")
    return (
        bool(dot)
        and base.isascii()
        and ext.isascii()
        and len(base) <= 8
        and len(ext) <= 3
        and all(c.isalnum() or c in "_-~" for c in base + ext)
    )


def _short_entry_bytes(name: str, cluster: int, size: int) -> bytes:
    base, _, ext = name.upper().partition(".")
    short = base.ljust(8).encode("ascii")[:8] + ext.ljust(3).encode("ascii")[:3]
    entry = bytearray(32)
    entry[0:11] = short
    entry[11] = 0x20  # archive attribute
    struct.pack_into(">H", entry, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def _lfn_entries(name: str) -> list[bytes]:
    base, _, ext = name.upper().partition(".")
    short = base.ljust(8).encode("ascii")[:8] + ext.ljust(3).encode("ascii")[:3]
    checksum = _short_checksum(short)
    units = [ord(c) for c in name] + [0x0000]
    while len(units) % 13:
        units.append(0xFFFF)
    count = len(units) // 13
    entries: list[bytes] = []
    for seq in range(count, 0, -1):
        chunk = units[(seq - 1) * 13 : seq * 13]
        entry = bytearray(32)
        entry[0] = seq | (0x40 if seq == count else 0)
        entry[11] = 0x0F
        entry[13] = checksum
        payload = b"".join(struct.pack("<H", unit) for unit in chunk)
        entry[1:11] = payload[0:10]
        entry[14:26] = payload[10:22]
        entry[28:32] = payload[22:26]
        entries.append(bytes(entry))
    return entries


def _entry_bytes(name: str, cluster: int, size: int) -> list[bytes]:
    if _is_short_name(name):
        return [_short_entry_bytes(name, cluster, size)]
    return _lfn_entries(name) + [_short_entry_bytes(name, cluster, size)]


def build_exact_s17_image() -> bytes:
    """Synthesize the exact builder-layout SD image (host bytes only)."""
    return _assemble(_default_members())


def _write_image(tmp_path: Path, payload: bytes, name: str = "dcentos-s17p-sd.img") -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


def test_exact_builder_image_reads_back_verified(tmp_path: Path) -> None:
    path = _write_image(tmp_path, build_exact_s17_image())

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_verified"
    assert result.board_target == "am2-s17p"
    assert [p["type"] for p in result.partitions[:2]] == [0x0C, 0x83]
    assert result.partitions[0]["bootable"] is True
    assert result.partitions[0]["start_sector"] == _P1_OFFSET_SECTORS
    assert result.partitions[0]["sectors"] == _TOTAL_SECTORS
    assert result.partitions[1]["start_sector"] == _P2_OFFSET_SECTORS
    assert result.fat_label == "DCENTOS"
    assert [m["name"] for m in result.members] == [
        "boot.bin",
        "u-boot.img",
        "system.bit.gz",
        "system_bm.bit.gz",
        "miner.btm",
        "miner.btm.sig",
        "uImage",
        "devicetree.dtb",
        "uEnv.txt",
        "am2-fabric.itb",
    ]
    assert "mbr-partition-geometry-verified" in result.checks
    assert result.uenv_state == "sd-trial-zero-nand-write-contract-verified"
    assert result.rootfs_magic_state == "squashfs-root-magic-verified"
    assert result.image_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result.proof_scope == "local_artifact_only"
    assert result.device_contact == "none"
    assert result.block_device_write == "none"
    assert result.persistent_install_authorized is False
    assert result.nand_mutation_authorized is False
    assert result.to_dict()["state"] == "readback_verified"


@pytest.mark.parametrize("target", S17_SD_MEDIA_TARGETS)
def test_all_four_s17_targets_share_the_layout_contract(tmp_path: Path, target: str) -> None:
    path = _write_image(tmp_path, build_exact_s17_image())

    result = readback_am2_s17_sd_image(path, target)

    assert result.state == "readback_verified"
    assert result.board_target == target


def test_missing_required_member_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    del members["miner.btm.sig"]
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-t17plus")

    assert result.state == "readback_refused"
    assert "missing required boot members: miner.btm.sig" in result.message


def test_uenv_storage_mutation_command_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    members["uEnv.txt"] = _UENV_CONTRACT + b"saveenv\n"
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "saveenv" in result.message
    assert "persistent-storage mutation" in result.message


def test_uenv_missing_squashfs_root_token_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    members["uEnv.txt"] = _UENV_CONTRACT.replace(b"root=/dev/mmcblk0p2", b"root=/dev/ram0")
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-s17plus")

    assert result.state == "readback_refused"
    assert "root=/dev/mmcblk0p2" in result.message


def test_non_squashfs_second_partition_is_refused(tmp_path: Path) -> None:
    image = bytearray(build_exact_s17_image())
    image[_P2_OFFSET_SECTORS * _BPS : _P2_OFFSET_SECTORS * _BPS + 4] = b"NOPE"
    path = _write_image(tmp_path, bytes(image))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "raw squashfs" in result.message


def test_non_bootable_first_partition_is_refused(tmp_path: Path) -> None:
    image = bytearray(build_exact_s17_image())
    image[446] = 0x00  # clear the bootable flag
    path = _write_image(tmp_path, bytes(image))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "not the bootable FAT32 boot partition" in result.message


def test_wrong_boot_partition_size_is_refused(tmp_path: Path) -> None:
    image = bytearray(build_exact_s17_image())
    # Rewrite p1's sector count to 32 MiB (the old non-builder geometry).
    struct.pack_into("<I", image, 446 + 12, 65536)
    path = _write_image(tmp_path, bytes(image))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "96 MiB" in result.message


def test_unexpected_fat_entry_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    members["hacked.txt"] = b"payload"
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-t17")

    assert result.state == "readback_refused"
    assert "hacked.txt" in result.message


def test_bad_uimage_magic_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    members["uImage"] = b"\x00\x00\x00\x00kernel"
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "uImage" in result.message


def test_bad_zynq_boot_header_is_refused(tmp_path: Path) -> None:
    members = _default_members()
    blob = bytearray(members["boot.bin"])
    blob[32:36] = b"XXXX"  # break the XLNX boot header magic
    members["boot.bin"] = bytes(blob)
    path = _write_image(tmp_path, _build_image_with(members))

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "boot.bin" in result.message


def test_truncated_image_is_refused(tmp_path: Path) -> None:
    path = _write_image(tmp_path, build_exact_s17_image()[:512])

    result = readback_am2_s17_sd_image(path, "am2-s17p")

    assert result.state == "readback_refused"
    assert "96 MiB" in result.message or "boot partition" in result.message


def test_unknown_target_and_missing_file_raise(tmp_path: Path) -> None:
    with pytest.raises(Am2S17SdReadbackError):
        readback_am2_s17_sd_image(tmp_path / "absent.img", "am2-s17p")
    path = _write_image(tmp_path, build_exact_s17_image())
    with pytest.raises(Am2S17SdReadbackError):
        readback_am2_s17_sd_image(path, "am2-s19pro-zynq")
    with pytest.raises(Am2S17SdReadbackError):
        readback_am2_s17_sd_image(path, "am2-s17p-extra")


def _build_image_with(members: dict[str, bytes]) -> bytes:
    """Variant image with a custom FAT member set (same MBR/FAT geometry)."""
    return _assemble(members)


def _assemble(members: dict[str, bytes]) -> bytes:
    partition = bytearray(_TOTAL_SECTORS * _BPS)
    bs = bytearray(_BPS)
    struct.pack_into("<HBHB", bs, 11, _BPS, _SPC, _RESERVED, _FATS)
    struct.pack_into("<I", bs, 32, _TOTAL_SECTORS)  # BPB_TotSec32
    struct.pack_into("<I", bs, 36, _FAT_SECTORS)  # BPB_FATSz32
    struct.pack_into("<H", bs, 40, 0)  # BPB_ExtFlags
    struct.pack_into("<H", bs, 42, 0)  # BPB_FSVer
    struct.pack_into("<I", bs, 44, _ROOT_CLUSTER)  # BPB_RootClus
    struct.pack_into("<H", bs, 48, 1)  # BPB_FSInfo
    struct.pack_into("<H", bs, 50, 6)  # BPB_BkBootSec
    bs[64] = 0x80  # BS_DrvNum
    bs[66] = 0x29  # BS_BootSig
    struct.pack_into("<I", bs, 67, 0x1234ABCD)  # BS_VolID
    bs[71:82] = b"DCENTOS    "  # BS_VolLab
    bs[82:90] = b"FAT32   "  # BS_FilSysType
    bs[510:512] = b"\x55\xaa"
    partition[0:_BPS] = bs
    partition[6 * _BPS : 7 * _BPS] = bs

    # FSInfo sector (sector 1) with the mkfs.vfat signature structure.
    fsinfo = bytearray(_BPS)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)
    struct.pack_into("<I", fsinfo, 484, 0x61417272)
    struct.pack_into("<I", fsinfo, 488, 0xFFFFFFFF)
    struct.pack_into("<I", fsinfo, 492, 0xFFFFFFFF)
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)
    partition[1 * _BPS : 2 * _BPS] = fsinfo

    fat = bytearray(_FAT_SECTORS * _BPS)
    struct.pack_into("<I", fat, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 2 * 4, 0x0FFFFFFF)  # root directory cluster
    for index in range(len(members)):
        struct.pack_into("<I", fat, (3 + index) * 4, 0x0FFFFFFF)
    partition[_RESERVED * _BPS : _DATA_SECTOR * _BPS] = fat
    partition[(_RESERVED + _FAT_SECTORS) * _BPS : _DATA_SECTOR * _BPS] = fat

    root_offset = _DATA_SECTOR * _BPS
    directory = bytearray()
    label = bytearray(32)
    label[0:11] = b"DCENTOS    "
    label[11] = 0x08
    directory += label
    for index, (name, data) in enumerate(members.items()):
        directory += b"".join(_entry_bytes(name, 3 + index, len(data)))
    partition[root_offset : root_offset + len(directory)] = directory
    for index, (name, data) in enumerate(members.items()):
        cluster = 3 + index
        offset = (_DATA_SECTOR + (cluster - 2) * _SPC) * _BPS
        partition[offset : offset + len(data)] = data

    image = bytearray((_P2_OFFSET_SECTORS + _P2_SECTORS) * _BPS)
    image[_P1_OFFSET_SECTORS * _BPS : (_P1_OFFSET_SECTORS + _TOTAL_SECTORS) * _BPS] = partition
    image[510:512] = b"\x55\xaa"
    for index, (bootable, ptype, lba, sectors) in enumerate(
        (
            (0x80, 0x0C, _P1_OFFSET_SECTORS, _TOTAL_SECTORS),
            (0x00, 0x83, _P2_OFFSET_SECTORS, _P2_SECTORS),
        )
    ):
        entry = bytearray(16)
        entry[0] = bootable
        entry[4] = ptype
        struct.pack_into("<II", entry, 8, lba, sectors)
        image[446 + index * 16 : 446 + (index + 1) * 16] = entry
    image[_P2_OFFSET_SECTORS * _BPS : _P2_OFFSET_SECTORS * _BPS + 4] = b"hsqs"
    return bytes(image)
