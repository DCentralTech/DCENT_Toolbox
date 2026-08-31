# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Evidence contract for held S19+ SD packages plus a cross-model loader pin.

The install/update packages are exact S19+ artifacts.  The separately admitted
resident NAND snapshot is held S19j Pro evidence: matching it to ``BOOT.bin``
proves only byte compatibility of the referenced U-Boot layout, never S19+
resident-boot provenance.  This module cannot open an archive, path, block
device, or network connection and exposes no install or recovery operation.
The state emulator models possible on-media observations; it never performs
them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import binascii
import gzip
import hashlib
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class S19PlusXilinxRecoveryEvidenceError(ValueError):
    """Raised when bytes do not match the exact held evidence set."""


@dataclass(frozen=True)
class PartitionObservation:
    index: int
    bootable: bool
    type_code: int
    first_lba: int
    sectors: int
    size_bytes: int
    sha256: str
    filesystem: str
    label: str
    uuid_hex: str


@dataclass(frozen=True)
class NandPartitionObservation:
    label: str
    offset: int
    size_bytes: int


@dataclass(frozen=True)
class MemberObservation:
    container: str
    name: str
    size_bytes: int
    sha256: str
    data_offset: int | None = None


@dataclass(frozen=True)
class FunctionWindowObservation:
    component: str
    virtual_address: int
    file_offset: int
    window_size: int
    window_sha256: str
    interpretation: str


@dataclass(frozen=True)
class PatchObservation:
    target_virtual_address: int
    target_file_offset: int
    expected_instruction: int
    replacement_instruction: int
    original_call_target_virtual_address: int
    containing_window_file_offset: int
    containing_window_sha256: str
    effect: str


@dataclass(frozen=True)
class SignatureEdgeObservation:
    signed_member: str
    signature_member: str
    key_sha256: str
    signature_size_bytes: int
    scheme: str
    offline_math_verified: bool
    checked_by_runtime_path: bool


@dataclass(frozen=True)
class ScriptObservation:
    path: str
    size_bytes: int
    sha256: str
    effects: tuple[str, ...]


@dataclass(frozen=True)
class S19PlusXilinxRecoveryEvidenceReceipt:
    install_archive_size_bytes: int
    install_archive_sha256: str
    install_image_size_bytes: int
    install_image_sha256: str
    update_archive_size_bytes: int
    update_archive_sha256: str
    resident_boot_size_bytes: int
    resident_boot_sha256: str
    resident_boot_source_context: str
    resident_uboot_offset: int
    resident_uboot_size_bytes: int
    resident_uboot_sha256: str
    partitions: tuple[PartitionObservation, ...]
    nand_partitions: tuple[NandPartitionObservation, ...]
    boot_files: tuple[MemberObservation, ...]
    update_members: tuple[MemberObservation, ...]
    inner_update_members: tuple[MemberObservation, ...]
    loader_windows: tuple[FunctionWindowObservation, ...]
    loader_patches: tuple[PatchObservation, ...]
    boot_commands: tuple[str, ...]
    loader_failure_semantics: tuple[str, ...]
    update_stage_order: tuple[str, ...]
    signatures: tuple[SignatureEdgeObservation, ...]
    scripts: tuple[ScriptObservation, ...]
    config_import_files: tuple[str, ...]
    model: str
    platform: str
    install_type: str
    decoded_ramdisk_sha256: str
    decoded_cpio_size_bytes: int
    decoded_cpio_sha256: str
    decoded_cpio_entries: int
    uimage_header_crc32: int
    uimage_data_crc32: int
    kernel_format: str
    kernel_name: str
    kernel_data_size_bytes: int
    kernel_header_crc32: int
    kernel_data_crc32: int
    rootfs_format: str
    rootfs_compression: str
    evidence_method: str = field(default="unverified-construction", init=False)
    evidence_verified: bool = field(default=False, init=False)
    exact_install_association_verified: bool = field(default=False, init=False)
    exact_update_association_verified: bool = field(default=False, init=False)
    cross_model_resident_loader_byte_compatibility_verified: bool = field(default=False, init=False)
    resident_boot_from_s19plus_proven: bool = field(default=False, init=False)
    nested_member_identity_verified: bool = field(default=False, init=False)
    signature_math_observation_reproduced: bool = field(default=False, init=False)
    uimage_crc_observation_reproduced: bool = field(default=False, init=False)
    fit_container_observed: bool = field(default=False, init=False)
    fat_signatures_loaded_by_boot_stub: bool = field(default=False, init=False)
    vendor_root_authenticity_proven: bool = field(default=False, init=False)
    hardware_serial_preservation_observed: bool = field(default=False, init=False)
    mac_and_config_import_observed: bool = field(default=False, init=False)
    loader_watchdog_handling_observed: bool = field(default=False, init=False)
    update_readback_observed: bool = field(default=False, init=False)
    atomic_update_observed: bool = field(default=False, init=False)
    backup_or_rollback_observed: bool = field(default=False, init=False)
    archive_extraction_authorized: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    external_media_write_authorized: bool = field(default=False, init=False)
    flash_write_authorized: bool = field(default=False, init=False)
    install_authorized: bool = field(default=False, init=False)
    update_authorized: bool = field(default=False, init=False)
    recovery_authorized: bool = field(default=False, init=False)
    runtime_support_verified: bool = field(default=False, init=False)


@dataclass(frozen=True)
class UpdateInterruptionObservation:
    failure_point: str
    payload_state: str
    signature_state: str
    updater_result: str
    next_boot_observation: str
    durability: str
    rollback: str
    evidence_package_sha256: str
    emulation_method: str = field(default="unverified-construction", init=False)
    emulation_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    external_media_write_authorized: bool = field(default=False, init=False)
    flash_write_authorized: bool = field(default=False, init=False)
    install_authorized: bool = field(default=False, init=False)
    update_authorized: bool = field(default=False, init=False)
    recovery_authorized: bool = field(default=False, init=False)


# Temporary construction data.  The public functions below close over detached
# immutable primitives, then these module names are cleared so reassigning
# public/module globals cannot change admission or emulation.
_CANONICAL = (
    (15_001_178, "26ad55b668fd64b825a102636e847a26568de76f58e89249713a528b5b6fd518"),
    (52_429_312, "8876a69c159cddbee624d96dfc0cb73e6f9b6c66450bd2f110ec2d9cb36dd5a8"),
    (10_387_930, "8965c8e11d4cc4c484caa1bf751c397d791e657019fd5fe15f5d48a6a74ba606"),
    (8_388_608, "5dc89d1a853a9c63f5ef12cc02d9bc95173662298f2bb01993e65acbed3900be"),
    (0x21F080, 562_140, "f547e56d1c6b0b7562acec789e797708e1f54b240250871f4544b56c0ca825cd"),
    (
        (
            "vnishfarm-s19plus-xil-sd-v1.2.0-rc4-install.img",
            52_429_312,
            "8876a69c159cddbee624d96dfc0cb73e6f9b6c66450bd2f110ec2d9cb36dd5a8",
        ),
    ),
    (
        (
            "fw.tar.gz",
            10_383_067,
            "d18fa8df579d0a9c19589001dd0a641d89e552ea8f28793087694dc99e77c2da",
        ),
        ("fw.tar.gz.sig", 512, "0034977481fe13755191f110af2c09a0c15d59cb0a6c358b0d6bd0181017d27e"),
        ("runme.sh", 1_154, "c79ee754aa05613c74743a917444662aabf2545e60854a21fe2b21ab4ddb9985"),
        ("runme.sh.sig", 512, "38399633778eb9916748d8e10fe77302a02455969c6263c42f47274a45f3e8d0"),
        (
            "sign-public.pem",
            800,
            "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4",
        ),
        (
            "sign-public.pem.sig",
            512,
            "c82b7eea0b5147f04f898c7e7f7ff86b39fd144e5a96d87c7234e66b73b531db",
        ),
    ),
    (
        ("fw.md5", 153, "5b42be7380ce842c28aa37f0cd4602349c9f617d8a1f81ebac176f2bbc47d466"),
        ("install.sh", 1_456, "ff0f9b659b91e2909e0df7e279f159fee26d2e1e834a1c11b8fed9a1931e4ece"),
        (
            "uramdisk.image.gz",
            10_403_579,
            "888a79f4d31d8a3cfe319560b0da52aeb88f2326ddb7930e78b2271050319899",
        ),
        (
            "uramdisk.image.gz.sig",
            256,
            "5ab12d17b0f76a50c23ede57c134c08da44e247dd789a6cbf59155c39d847299",
        ),
    ),
    (
        (
            0,
            True,
            0x0C,
            1,
            65_536,
            "cf8e553b9386e0253ac6b2446a5a94c2f6a60c5bc1bc3b34be3e5357f41eee9d",
            "fat16",
            "ANTHILLOS",
            "",
        ),
        (
            1,
            False,
            0x83,
            65_537,
            4_096,
            "3ed7506d49b490f37cc2be2bb54129266a20695928e658b338ad6dffb5412018",
            "ext2",
            "config",
            "c7a28eaaa0704c75a483814d3caed816",
        ),
        (
            2,
            False,
            0x83,
            69_633,
            32_768,
            "353442bc5540c5c4d2edf8078661e0d84147a232b65692f6c3837a1ce9f02fb2",
            "ext2",
            "data",
            "444b63532e974c60ae945bcc605c8ba9",
        ),
    ),
    (
        (
            "BOOT.BIN",
            524_288,
            "9e1e3475a62f26d74cc95b05683dba2cac6a4d9b9a9be59aa21f2f8aec7f5245",
            84_480,
        ),
        (
            "devicetree.dtb",
            8_043,
            "89c8fc15d63c29aed9921551ce96f56edb85db79033de77101b57b0f4bd6dd9b",
            608_768,
        ),
        (
            "devicetree.dtb.sig",
            256,
            "41aa0568962ab26c72cb74eca2bbdc035422237cb27880ef794067149e227be4",
            616_960,
        ),
        (
            "MINER.BTM",
            2_048,
            "a5443fbfebd548332e31e23576bdd62e5c6607724ed344d9b36d76a0e0a017ce",
            619_008,
        ),
        (
            "miner.btm.sig",
            256,
            "4e81c666b82a0096fff729b32e0bb93a47efc3d21cbc3bf6e3162ecd313d0533",
            621_056,
        ),
        (
            "uEnv.txt",
            70,
            "ece8824a0bb8032935ba992129d9fac59d26a5759ed95dc3a4d42a207064bdc5",
            623_104,
        ),
        (
            "uImage",
            4_057_312,
            "c9c4d287896946a0f1387d047f93d799dc38d7591090b4e7cc947874a8eb5fd7",
            625_152,
        ),
        (
            "uImage.sig",
            256,
            "f96bbc804262be15f96305ec5224af0510335584980f1096ef641585516114fd",
            4_684_288,
        ),
        (
            "uramdisk.image.gz",
            10_403_579,
            "888a79f4d31d8a3cfe319560b0da52aeb88f2326ddb7930e78b2271050319899",
            4_686_336,
        ),
        (
            "uramdisk.image.gz.sig",
            256,
            "5ab12d17b0f76a50c23ede57c134c08da44e247dd789a6cbf59155c39d847299",
            15_090_176,
        ),
    ),
    (
        ("BOOT.bin-dts-marker-kernel", 0x00000000, 0x02800000),
        ("ramfs", 0x02800000, 0x02000000),
        ("configs", 0x04800000, 0x00800000),
        ("sig", 0x05000000, 0x00200000),
        ("reserve1", 0x05200000, 0x00E00000),
        ("upgrade-ramfs", 0x06000000, 0x01000000),
        ("upgrade-file", 0x07000000, 0x03800000),
        ("reserve2", 0x0A800000, 0x05800000),
    ),
    (
        (
            "BOOT.bin",
            0x010002F4,
            0x2F4,
            64,
            "d7e47e15104e3192cb4bb17d9d60c9795d70aeaffb93237b88f27b731277dc7f",
            "RC4 KSA",
        ),
        (
            "BOOT.bin",
            0x01000368,
            0x368,
            64,
            "87c9ac6f59f3cab8b975849b6d23c188221292003698c883a736d3e387c109cc",
            "RC4 PRGA",
        ),
        (
            "BOOT.bin",
            0x010003EC,
            0x3EC,
            64,
            "20ba9352e7880334397a49bed6a0bdd1c83d9623e80fd9b12116da48191b9c66",
            "decrypt loader with first 16 resident U-Boot bytes",
        ),
        (
            "BOOT.bin decoded",
            0x01000488,
            0x488,
            64,
            "4ae27693ed5e8f7c7578bfc9b20c8c2e0bc36c577cc25e50a4597d0cd5cab313",
            "decrypt ramdisk prefix and require uImage magic",
        ),
        (
            "BOOT.bin decoded",
            0x010004E0,
            0x4E0,
            64,
            "182ee65ea2f398c02ce63986c49b05af7fb75729c66cdbd97c540442c501e571",
            "FAT loads, patch loop, and bootm driver",
        ),
        (
            "BOOT.bin decoded",
            0x0100054C,
            0x54C,
            64,
            "0775de44eae9602b105e7a52965b951895f867ec4baf6609601a41128f07fc1d",
            "ordered compare-before-NOP patch loop",
        ),
    ),
    (
        (
            0x0EF33BB4,
            0x18BB4,
            0xEBFFA75E,
            0xE320F000,
            0x0EF1D934,
            0x18B94,
            "487b4f458f52676b3bcdfe8ffa9feff299b2fe240530ae27d9f7e3b0b77da298",
            "bypass kernel RSA verifier",
        ),
        (
            0x0EF2C274,
            0x11274,
            0xEBFFC62B,
            0xE320F000,
            0x0EF1DB28,
            0x11254,
            "e262c4345560fd2b8f410e0f190cb8543f7f4d964a5d7374056442c13b6ea7ef",
            "bypass FDT RSA verifier",
        ),
        (
            0x0EF346F4,
            0x196F4,
            0xEBFFA57E,
            0xE320F000,
            0x0EF1DCF4,
            0x196D4,
            "6a88571acf782d15d7a8179a57e9a34536e3945ed39e63d379bbc6b8db87afb6",
            "bypass root-key initialization",
        ),
    ),
    (
        "dcache on",
        "icache on",
        "fatload mmc 0:1 0x2000000 uImage",
        "fatload mmc 0:1 0x3000000 devicetree.dtb",
        "fatload mmc 0:1 0x4000000 uramdisk.image.gz",
        "bootm 0x2000000 0x4000000 0x3000000",
    ),
    (
        "mount /dev/mmcblk0p1 as vfat",
        "extract outer update archive",
        "verify runme.sh under resident master key",
        "verify delegated sign-public.pem under resident master key",
        "verify fw.tar.gz under delegated key",
        "extract inner fw.tar.gz",
        "require platform xil and install_type sd when fields are nonempty",
        "verify fw.md5",
        "cp -f uramdisk.image.gz to FAT",
        "cp -f uramdisk.image.gz.sig to FAT",
        "sync",
    ),
    (
        "system.conf",
        "network.conf",
        "mac",
        "ssh.conf",
        "dashd.conf",
        "password",
        "cgminer.conf",
        "hotelfee.json",
    ),
)


def _make_api(
    canonical,
    error_type,
    partition_type,
    nand_partition_type,
    member_type,
    function_type,
    patch_type,
    signature_type,
    script_type,
    receipt_type,
    outcome_type,
    *,
    bytes_type,
    sha256,
    md5,
    crc32,
    gzip_decompress,
    unpack_from,
    load_pem_public_key,
    pkcs1v15,
    sha256_algorithm,
    set_frozen,
):
    (
        install_pin,
        image_pin,
        update_pin,
        resident_pin,
        uboot_pin,
        install_member_rows,
        update_member_rows,
        inner_member_rows,
        partition_rows,
        fat_rows,
        nand_rows,
        function_rows,
        patch_rows,
        boot_commands,
        update_stages,
        import_names,
    ) = canonical
    install_pin = tuple(install_pin)
    image_pin = tuple(image_pin)
    update_pin = tuple(update_pin)
    resident_pin = tuple(resident_pin)
    uboot_pin = tuple(uboot_pin)
    install_member_rows = tuple(tuple(row) for row in install_member_rows)
    update_member_rows = tuple(tuple(row) for row in update_member_rows)
    inner_member_rows = tuple(tuple(row) for row in inner_member_rows)
    partition_rows = tuple(tuple(row) for row in partition_rows)
    fat_rows = tuple(tuple(row) for row in fat_rows)
    nand_rows = tuple(tuple(row) for row in nand_rows)
    function_rows = tuple(tuple(row) for row in function_rows)
    patch_rows = tuple(tuple(row) for row in patch_rows)
    boot_commands = tuple(boot_commands)
    update_stages = tuple(update_stages)
    import_names = tuple(import_names)

    def digest(data):
        return sha256(data).hexdigest()

    def require_exact(data, pin, label):
        if type(data) is not bytes_type:
            raise error_type(f"{label} must be immutable bytes")
        if len(data) != pin[0]:
            raise error_type(f"{label} does not match the exact held artifact size")
        if digest(data) != pin[1]:
            raise error_type(f"{label} does not match the exact held artifact")

    def parse_tar_gz(data, expected_rows, max_plaintext, label):
        plain = gzip_decompress(data)
        if len(plain) > max_plaintext or len(plain) % 512:
            raise error_type(f"{label} tar geometry exceeds the exact bound")
        rows = []
        offset = 0
        zero_blocks = 0
        while offset + 512 <= len(plain):
            header = plain[offset : offset + 512]
            offset += 512
            if header == bytes_type(512):
                zero_blocks += 1
                if zero_blocks == 2:
                    break
                continue
            if zero_blocks:
                raise error_type(f"{label} has data after a zero tar header")
            stored_checksum = int(header[148:156].strip(b" \0") or b"0", 8)
            checksum_header = header[:148] + b" " * 8 + header[156:]
            if sum(checksum_header) != stored_checksum:
                raise error_type(f"{label} tar header checksum mismatch")
            name = header[:100].split(b"\0", 1)[0].decode("utf-8")
            prefix = header[345:500].split(b"\0", 1)[0].decode("utf-8")
            if prefix:
                name = f"{prefix}/{name}"
            size = int(header[124:136].strip(b" \0") or b"0", 8)
            if header[156:157] not in (b"\0", b"0"):
                raise error_type(f"{label} contains a non-regular tar member")
            end = offset + size
            if end > len(plain):
                raise error_type(f"{label} tar member exceeds EOF")
            payload = plain[offset:end]
            rows.append((name, size, digest(payload), payload))
            offset = (end + 511) & ~511
        observed = tuple((name, size, hash_value) for name, size, hash_value, _ in rows)
        if zero_blocks != 2 or observed != expected_rows:
            raise error_type(f"{label} member topology differs from the exact held archive")
        return tuple(rows)

    def parse_partitions(image):
        if image[510:512] != b"\x55\xaa":
            raise error_type("install image MBR signature mismatch")
        observations = []
        for expected in partition_rows:
            index, bootable, type_code, first_lba, sectors, expected_hash, fs, label, uuid = (
                expected
            )
            row = image[446 + index * 16 : 462 + index * 16]
            observed_lba, observed_sectors = unpack_from("<II", row, 8)
            if (row[0] == 0x80, row[4], observed_lba, observed_sectors) != (
                bootable,
                type_code,
                first_lba,
                sectors,
            ):
                raise error_type("install image partition table mismatch")
            payload = image[first_lba * 512 : (first_lba + sectors) * 512]
            if len(payload) != sectors * 512 or digest(payload) != expected_hash:
                raise error_type("install image partition payload mismatch")
            if fs == "fat16":
                if payload[54:62] != b"FAT16   " or payload[43:54].rstrip() != label.encode():
                    raise error_type("install FAT identity mismatch")
            else:
                superblock = payload[1024:2048]
                if superblock[56:58] != b"\x53\xef":
                    raise error_type("install ext2 magic mismatch")
                if superblock[104:120].hex() != uuid:
                    raise error_type("install ext2 UUID mismatch")
                if superblock[120:136].split(b"\0", 1)[0].decode() != label:
                    raise error_type("install ext2 label mismatch")
            observations.append(
                partition_type(
                    index,
                    bootable,
                    type_code,
                    first_lba,
                    sectors,
                    sectors * 512,
                    expected_hash,
                    fs,
                    label,
                    uuid,
                )
            )
        if image[446 + 3 * 16 : 446 + 4 * 16] != bytes_type(16):
            raise error_type("install image unexpected fourth partition")
        return tuple(observations)

    def parse_fat(image):
        partition_start = 512
        boot_sector = image[partition_start : partition_start + 512]
        bytes_per_sector = unpack_from("<H", boot_sector, 11)[0]
        sectors_per_cluster = boot_sector[13]
        reserved = unpack_from("<H", boot_sector, 14)[0]
        fat_count = boot_sector[16]
        root_entries = unpack_from("<H", boot_sector, 17)[0]
        sectors_per_fat = unpack_from("<H", boot_sector, 22)[0]
        geometry = (
            bytes_per_sector,
            sectors_per_cluster,
            reserved,
            fat_count,
            root_entries,
            sectors_per_fat,
        )
        if geometry != (512, 4, 4, 2, 512, 64):
            raise error_type("install FAT geometry mismatch")
        root_sectors = (root_entries * 32 + 511) // 512
        fat_offset = partition_start + reserved * 512
        root_offset = partition_start + (reserved + fat_count * sectors_per_fat) * 512
        data_offset = root_offset + root_sectors * 512
        fat = image[fat_offset : fat_offset + sectors_per_fat * 512]

        def cluster_chain(first):
            chain = []
            current = first
            while 2 <= current < 0xFFF8:
                if current in chain or len(chain) > 16_384:
                    raise error_type("install FAT cluster chain is invalid")
                chain.append(current)
                current = unpack_from("<H", fat, current * 2)[0]
            return tuple(chain)

        entries = []
        long_name = []
        for offset in range(root_offset, root_offset + root_entries * 32, 32):
            entry = image[offset : offset + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0xE5:
                long_name = []
                continue
            if entry[11] == 0x0F:
                chars = entry[1:11] + entry[14:26] + entry[28:32]
                part = chars.decode("utf-16le").split("\0", 1)[0].replace("\uffff", "")
                long_name.insert(0, part)
                continue
            if entry[11] & 0x08:
                long_name = []
                continue
            stem = entry[:8].decode("ascii").rstrip()
            extension = entry[8:11].decode("ascii").rstrip()
            short_name = stem + (f".{extension}" if extension else "")
            name = "".join(long_name) or short_name
            long_name = []
            first_cluster = unpack_from("<H", entry, 26)[0]
            size = unpack_from("<I", entry, 28)[0]
            chain = cluster_chain(first_cluster)
            chunks = tuple(
                image[data_offset + (cluster - 2) * 2_048 : data_offset + (cluster - 1) * 2_048]
                for cluster in chain
            )
            payload = b"".join(chunks)[:size]
            absolute_offset = data_offset + (chain[0] - 2) * 2_048 if chain else None
            entries.append((name, size, digest(payload), absolute_offset, payload))
        observed = tuple(
            (name, size, hash_value, offset) for name, size, hash_value, offset, _ in entries
        )
        if observed != fat_rows:
            raise error_type("install FAT member topology differs from exact held image")
        return tuple(entries)

    def parse_nand_partitions(dtb):
        if len(dtb) < 40:
            raise error_type("install DTB is truncated")
        header = tuple(unpack_from(">10I", dtb, 0))
        magic, total_size, struct_offset, strings_offset, _, _, _, _, strings_size, struct_size = (
            header
        )
        if magic != 0xD00DFEED or total_size != len(dtb):
            raise error_type("install DTB header mismatch")
        if struct_offset + struct_size > len(dtb) or strings_offset + strings_size > len(dtb):
            raise error_type("install DTB blocks exceed EOF")
        structure = dtb[struct_offset : struct_offset + struct_size]
        strings = dtb[strings_offset : strings_offset + strings_size]
        stack = []
        rows = []
        properties = {}
        offset = 0
        while offset + 4 <= len(structure):
            token = unpack_from(">I", structure, offset)[0]
            offset += 4
            if token == 1:
                end = structure.find(b"\0", offset)
                if end < 0:
                    raise error_type("install DTB node name is unterminated")
                stack.append(structure[offset:end].decode("utf-8"))
                offset = (end + 4) & ~3
            elif token == 2:
                if not stack:
                    raise error_type("install DTB node stack underflow")
                node = stack.pop()
                if node.startswith("partition@"):
                    label = properties.pop((tuple(stack), node, "label"), None)
                    reg = properties.pop((tuple(stack), node, "reg"), None)
                    if label is None or reg is None or len(reg) != 8:
                        raise error_type("install DTB NAND partition property mismatch")
                    rows.append(
                        (
                            label.rstrip(b"\0").decode("utf-8"),
                            unpack_from(">I", reg, 0)[0],
                            unpack_from(">I", reg, 4)[0],
                        )
                    )
            elif token == 3:
                if offset + 8 > len(structure):
                    raise error_type("install DTB property header exceeds EOF")
                size, name_offset = unpack_from(">II", structure, offset)
                offset += 8
                end = offset + size
                if end > len(structure) or name_offset >= len(strings):
                    raise error_type("install DTB property exceeds EOF")
                name_end = strings.find(b"\0", name_offset)
                if name_end < 0:
                    raise error_type("install DTB property name is unterminated")
                name = strings[name_offset:name_end].decode("utf-8")
                if stack and stack[-1].startswith("partition@") and name in ("label", "reg"):
                    properties[(tuple(stack[:-1]), stack[-1], name)] = structure[offset:end]
                offset = (end + 3) & ~3
            elif token == 4:
                continue
            elif token == 9:
                break
            else:
                raise error_type("install DTB structure token mismatch")
        if tuple(rows) != nand_rows:
            raise error_type("install DTB NAND partition topology mismatch")
        return tuple(nand_partition_type(*row) for row in rows)

    def rc4(data, key):
        state = list(range(256))
        j = 0
        for i in range(256):
            j = (j + state[i] + key[i % len(key)]) & 0xFF
            state[i], state[j] = state[j], state[i]
        output = bytearray(data)
        i = 0
        j = 0
        for index, value in enumerate(output):
            i = (i + 1) & 0xFF
            j = (j + state[i]) & 0xFF
            state[i], state[j] = state[j], state[i]
            output[index] = value ^ state[(state[i] + state[j]) & 0xFF]
        return bytes_type(output)

    def parse_cpio(data):
        entries = []
        offset = 0
        while offset + 110 <= len(data):
            header = data[offset : offset + 110]
            if header[:6] not in (b"070701", b"070702"):
                raise error_type("decoded ramdisk CPIO header mismatch")
            values = tuple(int(header[6 + index * 8 : 14 + index * 8], 16) for index in range(13))
            size = values[6]
            name_size = values[11]
            name_start = offset + 110
            name_end = name_start + name_size
            if name_size < 1 or name_end > len(data):
                raise error_type("decoded ramdisk CPIO name exceeds EOF")
            name = data[name_start : name_end - 1].decode("utf-8")
            payload_start = (name_end + 3) & ~3
            payload_end = payload_start + size
            if payload_end > len(data):
                raise error_type("decoded ramdisk CPIO payload exceeds EOF")
            if name == "TRAILER!!!":
                return tuple(entries)
            entries.append((name, values[1], data[payload_start:payload_end]))
            if len(entries) > 1_024:
                raise error_type("decoded ramdisk CPIO entry bound exceeded")
            offset = (payload_end + 3) & ~3
        raise error_type("decoded ramdisk CPIO trailer absent")

    def verify_signature(public_pem, message, signature):
        try:
            key = load_pem_public_key(public_pem)
            key.verify(signature, message, pkcs1v15(), sha256_algorithm())
            return True
        except Exception:
            return False

    def mint_receipt(**kwargs):
        receipt = receipt_type(**kwargs)
        set_frozen(
            receipt,
            "evidence_method",
            "exact-S19plus-packages+cross-model-S19jPro-U-Boot-byte-compatibility",
        )
        for name in (
            "evidence_verified",
            "exact_install_association_verified",
            "exact_update_association_verified",
            "cross_model_resident_loader_byte_compatibility_verified",
            "nested_member_identity_verified",
            "signature_math_observation_reproduced",
            "uimage_crc_observation_reproduced",
            "mac_and_config_import_observed",
        ):
            set_frozen(receipt, name, True)
        return receipt

    def inspect_recovery_evidence(install_archive, update_archive, resident_boot):
        """Admit only the exact three held immutable artifacts."""

        require_exact(install_archive, install_pin, "install archive")
        require_exact(update_archive, update_pin, "update archive")
        require_exact(resident_boot, resident_pin, "cross-model S19j Pro NAND boot snapshot")

        install_members = parse_tar_gz(
            install_archive, install_member_rows, 64 * 1_024 * 1_024, "install archive"
        )
        image = install_members[0][3]
        require_exact(image, image_pin, "install image member")
        update_members = parse_tar_gz(
            update_archive, update_member_rows, 16 * 1_024 * 1_024, "update archive"
        )
        update_map = {name: payload for name, _, _, payload in update_members}
        inner_members = parse_tar_gz(
            update_map["fw.tar.gz"],
            inner_member_rows,
            16 * 1_024 * 1_024,
            "inner update archive",
        )
        inner_map = {name: payload for name, _, _, payload in inner_members}

        partitions = parse_partitions(image)
        fat_entries = parse_fat(image)
        fat_map = {name: payload for name, _, _, _, payload in fat_entries}
        nand_partitions = parse_nand_partitions(fat_map["devicetree.dtb"])
        if fat_map["uramdisk.image.gz"] != inner_map["uramdisk.image.gz"]:
            raise error_type("update payload is not byte-identical to held FAT ramdisk")
        if fat_map["uramdisk.image.gz.sig"] != inner_map["uramdisk.image.gz.sig"]:
            raise error_type("update signature is not byte-identical to held FAT signature")

        uboot_offset, uboot_size, uboot_hash = uboot_pin
        uboot = resident_boot[uboot_offset : uboot_offset + uboot_size]
        if len(uboot) != uboot_size or digest(uboot) != uboot_hash:
            raise error_type("resident U-Boot component mismatch")
        boot = fat_map["BOOT.BIN"]
        if uboot[:16].hex() != "b80000ea14f09fe514f09fe514f09fe5":
            raise error_type("resident U-Boot loader key prefix mismatch")
        decoded_loader = rc4(boot[0x488:0x6FC], uboot[:16])
        if (
            digest(decoded_loader)
            != "cbc21bc3a3cee9dd9c89325f4d65295e84396b1c2d6a395a6d9d52c48be7d1d6"
        ):
            raise error_type("BOOT.bin decoded loader mismatch")
        loader_full = boot[:0x488] + decoded_loader + boot[0x6FC:]
        for row in function_rows:
            component, _, offset, window_size, expected_hash, _ = row
            source = loader_full if component == "BOOT.bin decoded" else boot
            if digest(source[offset : offset + window_size]) != expected_hash:
                raise error_type("BOOT.bin function window mismatch")
        for row in patch_rows:
            _, target_offset, expected, _, _, window_offset, window_hash, _ = row
            if unpack_from("<I", uboot, target_offset)[0] != expected:
                raise error_type("resident U-Boot patch instruction mismatch")
            if digest(uboot[window_offset : window_offset + 64]) != window_hash:
                raise error_type("resident U-Boot patch window mismatch")

        kernel = fat_map["uImage"]
        if unpack_from(">I", kernel, 0)[0] != 0x27051956:
            raise error_type("kernel legacy uImage magic mismatch")
        kernel_header_crc = unpack_from(">I", kernel, 4)[0]
        kernel_size = unpack_from(">I", kernel, 12)[0]
        kernel_data_crc = unpack_from(">I", kernel, 24)[0]
        kernel_header = kernel[:4] + bytes_type(4) + kernel[8:64]
        kernel_payload = kernel[64 : 64 + kernel_size]
        kernel_name = kernel[32:64].split(b"\0", 1)[0].decode("ascii")
        if (
            kernel_header_crc,
            kernel_size,
            kernel_data_crc,
            kernel_name,
            len(kernel_payload),
            crc32(kernel_header) & 0xFFFFFFFF,
            crc32(kernel_payload) & 0xFFFFFFFF,
        ) != (
            0xA5DCE139,
            4_057_248,
            0x677C24F4,
            "Linux-4.6.0-xilinx-g77a5f591",
            4_057_248,
            0xA5DCE139,
            0x677C24F4,
        ):
            raise error_type("kernel legacy uImage header or CRC mismatch")

        encrypted_ramdisk = fat_map["uramdisk.image.gz"]
        secondary_key = bytes_type.fromhex(
            "22c7ebaea2ad8d53bab65c537d48b275a7a634f9a646ac82e607d5d041928802"
        )
        decoded_ramdisk = (
            rc4(encrypted_ramdisk[:0x8000], secondary_key) + encrypted_ramdisk[0x8000:]
        )
        if (
            digest(decoded_ramdisk)
            != "68d726b874fe6de23a7160285d2091d828135bdba861005264494be6f547828c"
        ):
            raise error_type("decoded ramdisk identity mismatch")
        if unpack_from(">I", decoded_ramdisk, 0)[0] != 0x27051956:
            raise error_type("decoded ramdisk uImage magic mismatch")
        header_crc = unpack_from(">I", decoded_ramdisk, 4)[0]
        data_size = unpack_from(">I", decoded_ramdisk, 12)[0]
        data_crc = unpack_from(">I", decoded_ramdisk, 24)[0]
        header = decoded_ramdisk[:4] + bytes_type(4) + decoded_ramdisk[8:64]
        if crc32(header) & 0xFFFFFFFF != header_crc:
            raise error_type("decoded ramdisk uImage header CRC mismatch")
        uimage_payload = decoded_ramdisk[64 : 64 + data_size]
        if len(uimage_payload) != data_size or crc32(uimage_payload) & 0xFFFFFFFF != data_crc:
            raise error_type("decoded ramdisk uImage data CRC mismatch")
        cpio = gzip_decompress(uimage_payload)
        if (len(cpio), digest(cpio)) != (
            17_050_624,
            "6535c2c05a47b94d26aadf6e93227a9391435447083c8718b7d72486e2936a05",
        ):
            raise error_type("decoded ramdisk CPIO identity mismatch")
        cpio_entries = parse_cpio(cpio)
        if len(cpio_entries) != 564:
            raise error_type("decoded ramdisk CPIO topology mismatch")
        cpio_map = {name: payload for name, _, payload in cpio_entries}
        required_cpio = (
            (
                "etc/fw-info",
                201,
                "04cc75a9d729ab0f2b0d0904bb2bb3f1b7ecaaeb59af0a075fc2d98b9171c5c5",
            ),
            (
                "etc/keys/master-public.pem",
                800,
                "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071",
            ),
            (
                "etc/init.d/S10mount",
                1_684,
                "2e2c7aa3935d2a27e874d97b5f4a1b39fca8d16084ddf0b90a305644f2259160",
            ),
            (
                "etc/init.d/S11restore",
                1_828,
                "046b76b0e96550599a75dc12749ec3a1bfcddabd96d25a210309214119c801d2",
            ),
            (
                "etc/init.d/S40network",
                2_130,
                "7d806b4ed56024e567279bf80e768219b03962e987ee88ab2343c9d3e8bf2334",
            ),
            (
                "usr/sbin/update_firmware",
                1_424,
                "c4016f5406e75fc84c18207136cfd01f60ca3e57d83bede74bdf8ef03821e197",
            ),
        )
        for name, size, expected_hash in required_cpio:
            payload = cpio_map.get(name, b"")
            if (len(payload), digest(payload)) != (size, expected_hash):
                raise error_type("decoded ramdisk required member mismatch")

        expected_md5 = {
            "uramdisk.image.gz.sig": "4c81d6402748b23ef87ad173735025f1",
            "install.sh": "b4f17c77bd147e1f39d6cd73b88f3b56",
            "uramdisk.image.gz": "576544b8e35690b38ce56405b371a88c",
        }
        for name, expected in expected_md5.items():
            if md5(inner_map[name]).hexdigest() != expected:
                raise error_type("inner update MD5 ledger mismatch")

        master_key = cpio_map["etc/keys/master-public.pem"]
        delegated_key = update_map["sign-public.pem"]
        signature_checks = (
            (master_key, update_map["runme.sh"], update_map["runme.sh.sig"]),
            (master_key, delegated_key, update_map["sign-public.pem.sig"]),
            (delegated_key, update_map["fw.tar.gz"], update_map["fw.tar.gz.sig"]),
        )
        if not all(
            verify_signature(key, message, signature)
            for key, message, signature in signature_checks
        ):
            raise error_type("update RSA signature chain math mismatch")

        signature_rows = (
            (
                "runme.sh",
                "runme.sh.sig",
                required_cpio[1][2],
                512,
                "RSA-PKCS1v1.5-SHA256",
                True,
                True,
            ),
            (
                "sign-public.pem",
                "sign-public.pem.sig",
                required_cpio[1][2],
                512,
                "RSA-PKCS1v1.5-SHA256",
                True,
                True,
            ),
            (
                "fw.tar.gz",
                "fw.tar.gz.sig",
                update_member_rows[4][2],
                512,
                "RSA-PKCS1v1.5-SHA256",
                True,
                True,
            ),
            (
                "uramdisk.image.gz",
                "uramdisk.image.gz.sig",
                "unresolved-2048-bit-key",
                256,
                "unresolved",
                False,
                False,
            ),
        )
        script_rows = (
            (
                "uramdisk!/usr/sbin/update_firmware",
                1_424,
                required_cpio[5][2],
                (
                    "mounts /dev/mmcblk0p1 at /mnt/mmc as vfat",
                    "verifies runme.sh under resident master key before execution",
                    "does not explicitly test outer tar extraction status",
                    "cleanup removes upload and temporary directory, unmounts, then syncs",
                ),
            ),
            (
                "update.tar.gz!runme.sh",
                update_member_rows[2][1],
                update_member_rows[2][2],
                (
                    "verifies delegated key under resident master key",
                    "verifies fw.tar.gz under delegated key",
                    "missing delegated-key signature prints 1 but later verify fails for exact runtime",
                    "executes inner install.sh only after signature checks",
                ),
            ),
            (
                "update.tar.gz!fw.tar.gz!install.sh",
                inner_member_rows[1][1],
                inner_member_rows[1][2],
                (
                    "set -e and MD5 check fail before copy",
                    "checks platform xil and install_type sd but not model s19plus",
                    "exact package copies ramdisk first and signature second with cp -f",
                    "syncs after both copies; no staging, readback, backup, or rollback",
                ),
            ),
            (
                "uramdisk!/etc/init.d/S11restore",
                required_cpio[3][1],
                required_cpio[3][2],
                (
                    "on first SD config boot imports eight named missing files from NAND UBI mtd2",
                    "touches .ignore-nand only after successful NAND mount/import/unmount",
                    "preserves MAC/config but names no hardware-serial artifact",
                ),
            ),
        )

        return mint_receipt(
            install_archive_size_bytes=install_pin[0],
            install_archive_sha256=install_pin[1],
            install_image_size_bytes=image_pin[0],
            install_image_sha256=image_pin[1],
            update_archive_size_bytes=update_pin[0],
            update_archive_sha256=update_pin[1],
            resident_boot_size_bytes=resident_pin[0],
            resident_boot_sha256=resident_pin[1],
            resident_boot_source_context="held-s19j-pro-am2-139-cross-model-reference",
            resident_uboot_offset=uboot_offset,
            resident_uboot_size_bytes=uboot_size,
            resident_uboot_sha256=uboot_hash,
            partitions=partitions,
            nand_partitions=nand_partitions,
            boot_files=tuple(member_type("install.img:FAT", *row[:3], row[3]) for row in fat_rows),
            update_members=tuple(member_type("update.tar.gz", *row) for row in update_member_rows),
            inner_update_members=tuple(member_type("fw.tar.gz", *row) for row in inner_member_rows),
            loader_windows=tuple(function_type(*row) for row in function_rows),
            loader_patches=tuple(patch_type(*row) for row in patch_rows),
            boot_commands=boot_commands,
            loader_failure_semantics=(
                "fatload command return values are not checked before ramdisk decrypt",
                "ramdisk decrypt or uImage-magic failure enters the resident noreturn failure path",
                "patch rows compare sequentially before each volatile NOP write",
                "patch mismatch enters the same noreturn path; earlier volatile NOPs are not restored",
                "bootm return status is not checked if the command unexpectedly returns",
            ),
            update_stage_order=update_stages,
            signatures=tuple(signature_type(*row) for row in signature_rows),
            scripts=tuple(script_type(*row) for row in script_rows),
            config_import_files=import_names,
            model="s19plus",
            platform="xil",
            install_type="sd",
            decoded_ramdisk_sha256="68d726b874fe6de23a7160285d2091d828135bdba861005264494be6f547828c",
            decoded_cpio_size_bytes=len(cpio),
            decoded_cpio_sha256=digest(cpio),
            decoded_cpio_entries=len(cpio_entries),
            uimage_header_crc32=header_crc,
            uimage_data_crc32=data_crc,
            kernel_format="legacy-uImage",
            kernel_name=kernel_name,
            kernel_data_size_bytes=kernel_size,
            kernel_header_crc32=kernel_header_crc,
            kernel_data_crc32=kernel_data_crc,
            rootfs_format="legacy-uImage-ramdisk",
            rootfs_compression="gzip-newc-cpio",
        )

    outcome_rows = (
        (
            "before_payload_copy",
            "old-exact",
            "old-exact",
            "failure-before-FAT-mutation",
            "original-payload-attempted",
            "unchanged-by-updater",
        ),
        (
            "during_payload_copy",
            "absent-partial-or-new",
            "old-exact",
            "failure-after-destructive-truncate-or-write-began",
            "indeterminate-or-loader-failure",
            "not-proven",
        ),
        (
            "after_payload_before_signature",
            "new-exact",
            "old-exact",
            "failure-with-mixed-generation-files",
            "new-payload-attempted-signature-ignored",
            "not-proven-without-sync",
        ),
        (
            "during_signature_copy",
            "new-exact",
            "absent-partial-or-new",
            "failure-after-payload-replacement",
            "new-payload-attempted-signature-ignored",
            "not-proven-without-sync",
        ),
        (
            "after_both_copies_before_sync_power_loss",
            "old-partial-or-new",
            "old-partial-or-new",
            "process-had-not-reported-success",
            "indeterminate-or-loader-failure",
            "not-proven",
        ),
        (
            "after_sync_success",
            "new-exact",
            "new-exact",
            "success-without-readback",
            "new-payload-attempted-signature-ignored",
            "sync-requested-not-read-back",
        ),
    )

    def emulate_update_interruption(failure_point):
        """Return a pure observation for one closed, exact update stage."""

        matches = tuple(row for row in outcome_rows if row[0] == failure_point)
        if len(matches) != 1:
            raise error_type("unknown update interruption point")
        point, payload_state, signature_state, result, boot_result, durability = matches[0]
        outcome = outcome_type(
            point,
            payload_state,
            signature_state,
            result,
            boot_result,
            durability,
            "none-observed",
            update_pin[1],
        )
        set_frozen(outcome, "emulation_method", "closed-script-order-state-observation")
        set_frozen(outcome, "emulation_verified", True)
        return outcome

    inspect_recovery_evidence.__name__ = "inspect_s19plus_xilinx_recovery_evidence"
    emulate_update_interruption.__name__ = "emulate_s19plus_xilinx_update_interruption"
    return inspect_recovery_evidence, emulate_update_interruption


(
    inspect_s19plus_xilinx_recovery_evidence,
    emulate_s19plus_xilinx_update_interruption,
) = _make_api(
    _CANONICAL,
    S19PlusXilinxRecoveryEvidenceError,
    PartitionObservation,
    NandPartitionObservation,
    MemberObservation,
    FunctionWindowObservation,
    PatchObservation,
    SignatureEdgeObservation,
    ScriptObservation,
    S19PlusXilinxRecoveryEvidenceReceipt,
    UpdateInterruptionObservation,
    bytes_type=bytes,
    sha256=hashlib.sha256,
    md5=hashlib.md5,
    crc32=binascii.crc32,
    gzip_decompress=gzip.decompress,
    unpack_from=struct.unpack_from,
    load_pem_public_key=serialization.load_pem_public_key,
    pkcs1v15=padding.PKCS1v15,
    sha256_algorithm=hashes.SHA256,
    set_frozen=object.__setattr__,
)
_CANONICAL = None
_make_api = None
