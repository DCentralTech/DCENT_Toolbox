"""Exact VNish Xilinx SD payload codec and boot-bypass verifier.

The modern Xilinx recovery images use a target-bound 80 KiB ``BOOT.BIN``
and a custom ``update.image.gz`` container.  The latter is not encrypted as a
single opaque blob.  The mini-loader applies a deterministic, sparse byte
transform before handing a standard U-Boot legacy ramdisk to resident U-Boot.

This module is deliberately pure and host-only.  It decodes and re-encodes
bytes in memory, verifies the exact hash-pinned loader contract, validates the
legacy-image CRCs, and parses the embedded ``newc`` archive without extracting
it.  It never contacts a miner or writes an image/device.  Media construction
and any physical write remain separate, policy-gated operations.
"""

from __future__ import annotations

import binascii
import hashlib
import struct
import zlib
from dataclasses import asdict, dataclass

from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES


class Am2XilinxPayloadCodecError(ValueError):
    """The bytes do not match the exact admitted Xilinx payload contract."""


IMAGE_BASE = 0x01000000
BOOT_SIZE = 81_920
STAGE_MAGIC = 0xDEADBEEF
STRUCT_OFFSET = 0x10
STRUCT_LENGTH = 0x50
STAGE_SEED_OFFSET = 0x194
LCG_MULTIPLIER = 0x0019660D
LCG_INCREMENT = 0x3C6EF35F
RUNTIME_STRUCT_OFFSET = 0x4010
RUNTIME_STRUCT_SEED_OFFSET = 0x5280
RUNTIME_STRUCT_SEED = 0x0012E341
RUNTIME_TRANSFORM_SEED = 0x6B8B4567
RUNTIME_PAYLOAD_ADDRESS = 0x04000000
TARGET_MARKER_OFFSET = 0x4028
TARGET_MARKER_LENGTH = 3
NORMALIZED_DECODED_BOOT_SHA256 = (
    "54d98f8c477af9a32d14cccb87b4f169d3e6c3b297ca3433e1bbdafc353676ea"
)
STANDARD_UBOOT_MAGIC = 0x27051956
CUSTOM_UBOOT_MAGIC = 0x27053956
MAX_INITRAMFS_BYTES = 256 * 1024 * 1024
MAX_CPIO_ENTRIES = 65_536
# Independent literal pin for the real Buildroot devtmpfs pre-init script,
# observed in the held source roots and external ramdisk. Do not import the
# producer's predicate or derive trust from a caller-provided digest.
BUILDROOT_INIT_SHIM_PIN = (
    462, "b2b964a5b67f90fece2c83dad0986ae44189fc1b7128c5ed9a38c0ca38e89c90"
)
EXTERNAL_MEDIA_RUNLEVEL_SHA256 = {
    "etc/init.d/rcS": "91895a0c0faa460de1ce9ee27cf9773ce88203670886f4b7473b54551ccfbefb",
    "etc/init.d/rcK": "56520de8349b02e2c36d71ba62ac9d62f92286126c54c470fce80e4d9a1dd5cc",
}
EXTERNAL_MEDIA_ALLOWED_INIT_SHA256 = {
    "etc/init.d/S01syslogd": "04e70e4d94d046c59f4863e33b3f78ec43faceb3e31e1115c78b682b78a052de",
    "etc/init.d/S02klogd": "e2f967bf785912d605e5dd8055e1c2c668e8523a88df1c39109df00eb9564285",
    # Current reviewed service retains the verified link-up check and removes
    # the cosmetic two-second address-report delay (2026-11-04) and uses an
    # RFC-7042 documentation MAC example in its comment.
    "etc/init.d/S40network": "f07df14b949cf23b3a4334becbf21b127771e30599b1a9ca4e44dd4625d0326a",
    "etc/init.d/S41ntp": "17ceed6f66997f9d22e628f134855ff25fc77f8b02d968fd1431320044c594f2",
    "etc/init.d/S43logrotate": "6f7f8c44b22ced4c43a00465136e314b7b10da67b673144bb64bf677f0fa4a6a",
    "etc/init.d/S45persistent": "efc67721a90f8f48a9673822bfcdae9c98bc3223ab35651be9ff813ce96c90ff",
    "etc/init.d/S50dropbear": "a216df4737ca71405ad87ff61de9082a9f89b1b8a7d9d43126ca0f8462fb5d49",
}
# Historical artifact inspection retains only these exact earlier reviewed
# S40network generations. No archive- or manifest-claimed hash grants admission.
LEGACY_NETWORK_SERVICE_SHA256 = frozenset({
    "6dc692692f4fa8fc6b8e69a88f2bc5a55665e021279b7591fe806e4154770807",  # 05124af24
    "d5f9d6656d6a7e80185058eb2283c5cb00c014fd7907a01ebc0ab420fc74b950",  # 45c432fd5
    "1fd5d8d628cb73eb5a3a117c35a515c600d434f2523f78fb2b02898c082df172",  # pre-comment-scrub
})
EXTERNAL_MEDIA_DROPBEAR_DEFAULT_SHA256 = (
    "83e6818af133ab36d6269a2290a454b0b5b3f3d771d5d17657c67c81f716540d"
)


@dataclass(frozen=True)
class LegacyRamdisk:
    image_sha256: str
    data_sha256: str
    timestamp: int
    data_size: int
    load_address: int
    entry_address: int
    os_id: int
    architecture: int
    image_type: int
    compression: int
    name: str
    cpio_sha256: str
    cpio_entry_count: int
    cpio_names: tuple[str, ...]


@dataclass(frozen=True)
class XilinxPayloadAnalysis:
    schema: str
    target: str
    boot_sha256: str
    decoded_boot_sha256: str
    normalized_decoded_boot_sha256: str
    target_marker_hex: str
    stage_count: int
    runtime_transform_seed: str
    runtime_payload_address: str
    runtime_payload_length: int
    encoded_update_sha256: str
    decoded_update_sha256: str
    decoded_ramdisk: LegacyRamdisk
    rsa_bypass_behavior: str
    rsa_patch_precedes_payload_transform_and_boot: bool
    signature_trust_verified: bool
    detached_signature_replacement_required: bool
    proof_scope: str
    device_contact: str
    cold_boot_witnessed: bool
    media_write_authorized: bool
    persistent_install_authorized: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _sha256(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def _u32(data: bytes | bytearray, offset: int) -> int:
    try:
        return struct.unpack_from("<I", data, offset)[0]
    except struct.error as exc:
        raise Am2XilinxPayloadCodecError("truncated 32-bit loader field") from exc


def _arm_bl_target(word: int, instruction_offset: int) -> int:
    if word & 0xFF000000 != 0xEB000000:
        raise Am2XilinxPayloadCodecError(
            f"expected ARM BL at 0x{instruction_offset:05x}"
        )
    displacement = (word & 0x00FFFFFF) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    return instruction_offset + 8 + displacement


def _crc_msb_table(polynomial: int) -> bytes:
    words: list[int] = []
    for index in range(256):
        value = index << 24
        for _ in range(8):
            value = (
                ((value << 1) ^ polynomial)
                if value & 0x80000000
                else (value << 1)
            ) & 0xFFFFFFFF
        words.append(value)
    return b"".join(struct.pack("<I", word) for word in words)


def _decrypt_control_struct(data: bytes | bytearray, seed: int) -> tuple[int, ...]:
    if len(data) != STRUCT_LENGTH:
        raise Am2XilinxPayloadCodecError("control structure must be exactly 0x50 bytes")
    state = seed
    words: list[int] = []
    for offset in range(0, STRUCT_LENGTH, 4):
        state = (state * LCG_MULTIPLIER + LCG_INCREMENT) & 0xFFFFFFFF
        words.append(_u32(data, offset) ^ state)
    return tuple(words)


def _stage_transform(region: bytes | bytearray, polynomial: int, *, encode: bool) -> bytes:
    table = _crc_msb_table(polynomial)
    output = bytearray(len(region))
    for index, value in enumerate(region):
        key = table[index % len(table)]
        output[index] = (
            ((value + key) ^ key) if encode else ((key ^ value) - key)
        ) & 0xFF
    return bytes(output)


def _decode_boot(boot: bytes) -> tuple[bytes, tuple[dict[str, int], ...]]:
    if len(boot) != BOOT_SIZE:
        raise Am2XilinxPayloadCodecError(
            f"BOOT.BIN must be exactly {BOOT_SIZE} bytes"
        )
    decoded = bytearray(boot)
    stages: list[dict[str, int]] = []
    file_offset = 0
    for stage_index in range(4):
        if _u32(decoded, file_offset + 0x0C) != STAGE_MAGIC:
            raise Am2XilinxPayloadCodecError(
                f"loader stage {stage_index} magic mismatch"
            )
        seed = _u32(decoded, file_offset + STAGE_SEED_OFFSET)
        words = _decrypt_control_struct(
            decoded[
                file_offset + STRUCT_OFFSET :
                file_offset + STRUCT_OFFSET + STRUCT_LENGTH
            ],
            seed,
        )
        polynomial, destination, length = words[:3]
        destination_offset = destination - IMAGE_BASE
        expected_offset = (stage_index + 1) * 0x1000
        expected_length = 0x1000 if stage_index < 3 else 0x10000
        if destination_offset != expected_offset or length != expected_length:
            raise Am2XilinxPayloadCodecError(
                f"loader stage {stage_index} destination/length mismatch"
            )
        if destination_offset + length > len(decoded):
            raise Am2XilinxPayloadCodecError("loader stage range exceeds BOOT.BIN")
        decoded[destination_offset : destination_offset + length] = _stage_transform(
            decoded[destination_offset : destination_offset + length],
            polynomial,
            encode=False,
        )
        stages.append(
            {
                "file_offset": file_offset,
                "seed": seed,
                "polynomial": polynomial,
                "destination": destination,
                "length": length,
            }
        )
        file_offset = destination_offset
    # The final mini-loader deliberately retains the same DEADBEEF header.
    # Its control tuple points at the separately loaded update payload rather
    # than another region inside BOOT.BIN, so it is the runtime transform rung,
    # not a fifth in-file self-decrypting stage.
    if _u32(decoded, 0x400C) != STAGE_MAGIC:
        raise Am2XilinxPayloadCodecError("runtime loader-stage magic mismatch")
    return bytes(decoded), tuple(stages)


def _verify_boot_contract(
    *, target: str, boot: bytes, update_length: int
) -> tuple[bytes, tuple[dict[str, int], ...], tuple[int, ...]]:
    profile = AM2_XILINX_RECOVERY_PROFILES.get(target)
    if profile is None or not profile.boot_sha256 or not profile.update_sha256:
        raise Am2XilinxPayloadCodecError(
            f"target {target!r} has no exact Xilinx BOOT/update profile"
        )
    boot_sha256 = _sha256(boot)
    if boot_sha256 != profile.boot_sha256:
        raise Am2XilinxPayloadCodecError(
            f"BOOT.BIN hash mismatch for {target}: {boot_sha256}"
        )
    decoded, stages = _decode_boot(boot)
    normalized = bytearray(decoded)
    target_marker = bytes(
        normalized[
            TARGET_MARKER_OFFSET : TARGET_MARKER_OFFSET + TARGET_MARKER_LENGTH
        ]
    )
    normalized[
        TARGET_MARKER_OFFSET : TARGET_MARKER_OFFSET + TARGET_MARKER_LENGTH
    ] = b"\0" * TARGET_MARKER_LENGTH
    if _sha256(normalized) != NORMALIZED_DECODED_BOOT_SHA256:
        raise Am2XilinxPayloadCodecError(
            "decoded BOOT.BIN does not match the exact shared Xilinx loader template"
        )

    diagnostic = b"In RSAVerify(): Hash\0"
    if decoded.find(diagnostic) != 0xEE24 or decoded.find(diagnostic, 0xEE25) != -1:
        raise Am2XilinxPayloadCodecError("unique resident-U-Boot RSA locator moved")
    expected_words = {
        0x4828: 0xE3510000,
        0x482C: 0x13500000,
        0x4840: 0xEBFFFFAE,
        0x4860: 0xE59F202C,
        0x4864: 0xE5832000,
        0x486C: 0xE2833004,
        0x4870: 0xE59F2020,
        0x4874: 0xE5832000,
        0x4894: 0xE3A00000,
        0x4898: 0xE12FFF1E,
        0x40E0: 0xEB0001D2,
        0x4104: 0xEB00045E,
        0x41C8: 0xEB000457,
        0x41F8: 0xEB0003BA,
        0x55F0: 0xE1AB71C0,
        0x55F4: 0x55AA55AA,
    }
    for offset, expected in expected_words.items():
        if _u32(decoded, offset) != expected:
            raise Am2XilinxPayloadCodecError(
                f"loader contract mismatch at decoded offset 0x{offset:05x}"
            )
    if _arm_bl_target(_u32(decoded, 0x4840), 0x4840) != 0x4700:
        raise Am2XilinxPayloadCodecError("RSA patcher no longer calls the locator")
    if _arm_bl_target(_u32(decoded, 0x40E0), 0x40E0) != 0x4830:
        raise Am2XilinxPayloadCodecError("main no longer calls the RSA patcher")
    if _arm_bl_target(_u32(decoded, 0x4104), 0x4104) != 0x5284:
        raise Am2XilinxPayloadCodecError("runtime control structure is not decoded")
    if _arm_bl_target(_u32(decoded, 0x41C8), 0x41C8) != 0x532C:
        raise Am2XilinxPayloadCodecError("payload transform call moved")
    if _arm_bl_target(_u32(decoded, 0x41F8), 0x41F8) != 0x50E8:
        raise Am2XilinxPayloadCodecError("boot dispatch call moved")

    runtime_seed = _u32(decoded, RUNTIME_STRUCT_SEED_OFFSET)
    if runtime_seed != RUNTIME_STRUCT_SEED:
        raise Am2XilinxPayloadCodecError("runtime control-structure seed mismatch")
    runtime_words = _decrypt_control_struct(
        decoded[RUNTIME_STRUCT_OFFSET : RUNTIME_STRUCT_OFFSET + STRUCT_LENGTH],
        runtime_seed,
    )
    expected_words_runtime = (
        0,
        0,
        0,
        0,
        RUNTIME_TRANSFORM_SEED,
        RUNTIME_PAYLOAD_ADDRESS,
        update_length,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        IMAGE_BASE + 0x3000,
        0x1000,
        0,
    )
    if runtime_words != expected_words_runtime:
        raise Am2XilinxPayloadCodecError(
            "runtime sparse-transform control structure mismatch"
        )
    if not (0x40E0 < 0x4104 < 0x41C8 < 0x41F8):
        raise Am2XilinxPayloadCodecError("RSA/transform/boot ordering changed")
    if not target_marker:
        raise Am2XilinxPayloadCodecError("empty target marker")
    return decoded, stages, runtime_words


def _sparse_payload_transform(data: bytes, seed: int, *, encode: bool) -> bytes:
    output = bytearray(data)
    position = 0
    table_index = 0
    while position < len(output):
        table = _crc_msb_table(seed)
        while position < len(output) and table_index < len(table):
            key1 = table[table_index]
            key2 = table[table_index + 1]
            table_index += 2
            value = output[position]
            output[position] = (
                ((value + key2) ^ key1)
                if encode
                else ((key1 ^ value) - key2)
            ) & 0xFF
            position += max(1, key2 & 0x3F)
        if table_index == len(table):
            table_index = 0
            seed = ((seed + 0xE1AB71C0) & 0xFFFFFFFF) ^ 0x55AA55AA
    return bytes(output)


def _bounded_gzip(data: bytes) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        output = decoder.decompress(data, MAX_INITRAMFS_BYTES + 1)
    except zlib.error as exc:
        raise Am2XilinxPayloadCodecError("ramdisk gzip decompression failed") from exc
    if len(output) > MAX_INITRAMFS_BYTES or decoder.unconsumed_tail:
        raise Am2XilinxPayloadCodecError("ramdisk exceeds bounded decompression limit")
    try:
        output += decoder.flush(MAX_INITRAMFS_BYTES + 1 - len(output))
    except zlib.error as exc:
        raise Am2XilinxPayloadCodecError("ramdisk gzip flush failed") from exc
    if len(output) > MAX_INITRAMFS_BYTES or not decoder.eof or decoder.unused_data:
        raise Am2XilinxPayloadCodecError("ramdisk gzip stream is incomplete or concatenated")
    return output


def _parse_newc(
    data: bytes, *, selected: frozenset[str] = frozenset()
) -> tuple[tuple[str, ...], dict[str, tuple[int, bytes]]]:
    names: list[str] = []
    seen: set[str] = set()
    selected_members: dict[str, tuple[int, bytes]] = {}
    offset = 0
    for _ in range(MAX_CPIO_ENTRIES):
        if offset + 110 > len(data) or data[offset : offset + 6] != b"070701":
            raise Am2XilinxPayloadCodecError("ramdisk is not a bounded newc archive")
        header = data[offset : offset + 110]
        try:
            fields = [int(header[pos : pos + 8], 16) for pos in range(6, 110, 8)]
        except ValueError as exc:
            raise Am2XilinxPayloadCodecError("invalid hexadecimal newc header") from exc
        mode = fields[1]
        file_size = fields[6]
        name_size = fields[11]
        if name_size < 1 or name_size > 4096:
            raise Am2XilinxPayloadCodecError("invalid newc member name length")
        name_start = offset + 110
        name_end = name_start + name_size
        if name_end > len(data) or data[name_end - 1] != 0:
            raise Am2XilinxPayloadCodecError("truncated newc member name")
        try:
            name = data[name_start : name_end - 1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Am2XilinxPayloadCodecError("non-UTF-8 newc member name") from exc
        normalized = name[2:] if name.startswith("./") else name
        parts = normalized.replace("\\", "/").split("/")
        if (
            not normalized
            or normalized.startswith("/")
            or ".." in parts
            or "" in parts
            or "\0" in normalized
        ):
            raise Am2XilinxPayloadCodecError("unsafe newc member path")
        if normalized in seen:
            raise Am2XilinxPayloadCodecError("duplicate newc member path")
        seen.add(normalized)
        data_start = (name_end + 3) & ~3
        data_end = data_start + file_size
        if data_end > len(data):
            raise Am2XilinxPayloadCodecError("truncated newc member body")
        if normalized == "TRAILER!!!":
            if file_size != 0:
                raise Am2XilinxPayloadCodecError("invalid newc trailer")
            if any(data[(data_end + 3) & ~3 :]):
                raise Am2XilinxPayloadCodecError("non-zero bytes after newc trailer")
            return tuple(names), selected_members
        # Admit regular files, directories, and symlinks for analysis.  No
        # extraction occurs here, so device nodes cannot affect the host.
        if mode == 0:
            raise Am2XilinxPayloadCodecError("newc member has no file type/mode")
        names.append(normalized)
        if normalized in selected:
            selected_members[normalized] = (mode, data[data_start:data_end])
        offset = (data_end + 3) & ~3
    raise Am2XilinxPayloadCodecError("newc archive exceeds member limit")


def validate_legacy_ramdisk(data: bytes) -> LegacyRamdisk:
    """Validate an exact standard U-Boot Linux/ARM/gzip ramdisk."""

    if len(data) < 64:
        raise Am2XilinxPayloadCodecError("legacy ramdisk is truncated")
    (
        magic,
        header_crc,
        timestamp,
        data_size,
        load_address,
        entry_address,
        data_crc,
        os_id,
        architecture,
        image_type,
        compression,
        raw_name,
    ) = struct.unpack(">7I4B32s", data[:64])
    if magic != STANDARD_UBOOT_MAGIC:
        raise Am2XilinxPayloadCodecError("decoded ramdisk has wrong U-Boot magic")
    if len(data) != 64 + data_size:
        raise Am2XilinxPayloadCodecError("legacy ramdisk size field/trailing bytes mismatch")
    header = bytearray(data[:64])
    header[4:8] = b"\0\0\0\0"
    if binascii.crc32(header) & 0xFFFFFFFF != header_crc:
        raise Am2XilinxPayloadCodecError("legacy ramdisk header CRC mismatch")
    payload = data[64:]
    if binascii.crc32(payload) & 0xFFFFFFFF != data_crc:
        raise Am2XilinxPayloadCodecError("legacy ramdisk data CRC mismatch")
    if (os_id, architecture, image_type, compression) != (5, 2, 3, 1):
        raise Am2XilinxPayloadCodecError(
            "legacy ramdisk must be Linux/ARM/ramdisk/gzip"
        )
    cpio = _bounded_gzip(payload)
    names, _selected = _parse_newc(cpio)
    name = raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
    return LegacyRamdisk(
        image_sha256=_sha256(data),
        data_sha256=_sha256(payload),
        timestamp=timestamp,
        data_size=data_size,
        load_address=load_address,
        entry_address=entry_address,
        os_id=os_id,
        architecture=architecture,
        image_type=image_type,
        compression=compression,
        name=name,
        cpio_sha256=_sha256(cpio),
        cpio_entry_count=len(names),
        cpio_names=names,
    )


def validate_dcent_legacy_ramdisk(
    data: bytes, *, expected_board_target: str
) -> LegacyRamdisk:
    """Require a target-bound, idle-first, ephemeral AM2 DCENT initramfs.

    This is deliberately an AM2 contract.  Earlier versions copied three
    AM3-BeagleBone-only sentinels into this validator, which made every real
    AM2 Buildroot output impossible to admit while still accepting placeholder
    payloads.  The checks below instead bind the actual AM2 identity, ARM
    executables, first-boot policy, and the scripts which suppress NAND/UBI and
    hardware-owner startup in external-media posture.
    """

    if not expected_board_target or any(
        character not in "abcdefghijklmnopqrstuvwxyz0123456789-"
        for character in expected_board_target
    ):
        raise Am2XilinxPayloadCodecError("invalid expected DCENT board target")
    info = validate_legacy_ramdisk(data)
    cpio = _bounded_gzip(data[64:])
    required = set(
        {
            "bin/busybox",
            "init",
            "sbin/init",
            "usr/sbin/dropbear",
            "usr/local/bin/dcentrald",
            "etc/dcentos/board_target",
            "etc/dcentos/board_family",
            "etc/dcentos/platform",
            "etc/dcentos/dcentos-init.sha256",
            "etc/dcentos/first-boot-grace",
            "etc/dcentos/external-media-ephemeral-root",
            "etc/dcentrald-target.conf",
            "etc/default/dropbear",
            "etc/dcentrald.toml",
            "etc/dcentos-early-init.sh",
            "usr/libexec/dcentos/zynq-external-media-ephemeral.sh",
            *EXTERNAL_MEDIA_RUNLEVEL_SHA256,
            *EXTERNAL_MEDIA_ALLOWED_INIT_SHA256,
        }
    )
    if expected_board_target == "am2-s19j":
        required.update(
            {
                "etc/dcentrald/xil_override.toml",
            }
        )
    names, members = _parse_newc(cpio, selected=frozenset(required))
    actual_auto_start = {name for name in names if name.startswith("etc/init.d/S")}
    allowed_auto_start = set(EXTERNAL_MEDIA_ALLOWED_INIT_SHA256)
    if actual_auto_start != allowed_auto_start:
        raise Am2XilinxPayloadCodecError(
            "DCENT external-media init surface is not the exact admitted allowlist; "
            f"unexpected={sorted(actual_auto_start - allowed_auto_start)}, "
            f"missing={sorted(allowed_auto_start - actual_auto_start)}"
        )
    forbidden_sourced = {
        "etc/network/static",
        "etc/default/syslogd",
        "etc/default/klogd",
    } & set(names)
    if forbidden_sourced:
        raise Am2XilinxPayloadCodecError(
            "DCENT external-media rootfs contains an unbound root-sourced config: "
            + ", ".join(sorted(forbidden_sourced))
        )
    forbidden_devices = sorted(
        name for name in names if name.startswith(("dev/mtd", "dev/ubi", "dev/nand"))
    )
    if forbidden_devices:
        raise Am2XilinxPayloadCodecError(
            "DCENT external-media rootfs contains persistent-storage device nodes: "
            + ", ".join(forbidden_devices)
        )
    if expected_board_target == "am2-s19pro":
        forbidden_s19j = {
            "etc/dcentrald/xil_override.toml",
            "etc/init.d/S81dcentos-xil25-seed",
        } & set(names)
        if forbidden_s19j:
            raise Am2XilinxPayloadCodecError(
                "am2-s19pro initramfs contains S19j-only members: "
                + ", ".join(sorted(forbidden_s19j))
            )
    board_target_member = members.get("etc/dcentos/board_target")
    if board_target_member is None:
        raise Am2XilinxPayloadCodecError("DCENT initramfs has no board_target")
    board_target = board_target_member[1]
    try:
        board_target_text = board_target.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise Am2XilinxPayloadCodecError("DCENT board_target is not ASCII") from exc
    if board_target_text != expected_board_target:
        raise Am2XilinxPayloadCodecError(
            "DCENT initramfs board target mismatch: "
            f"{board_target_text!r} != {expected_board_target!r}"
        )
    missing = sorted(required - members.keys())
    if missing:
        raise Am2XilinxPayloadCodecError(
            "DCENT initramfs is missing required target/management members: "
            + ", ".join(missing)
        )
    identity = {
        "etc/dcentos/board_family": "am2",
        "etc/dcentos/platform": "zynq-bm3-am2",
    }
    for name, expected in identity.items():
        mode, payload = members[name]
        if mode & 0o170000 != 0o100000:
            raise Am2XilinxPayloadCodecError(f"DCENT identity member is not regular: {name}")
        try:
            actual = payload.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise Am2XilinxPayloadCodecError(
                f"DCENT identity member is not ASCII: {name}"
            ) from exc
        if actual != expected:
            raise Am2XilinxPayloadCodecError(
                f"DCENT identity mismatch at {name}: {actual!r} != {expected!r}"
            )

    marker_mode, marker_payload = members["etc/dcentos/external-media-ephemeral-root"]
    if marker_mode & 0o170000 != 0o100000 or marker_payload:
        raise Am2XilinxPayloadCodecError(
            "DCENT external-media marker must be an empty regular file"
        )
    grace_mode, grace_payload = members["etc/dcentos/first-boot-grace"]
    if grace_mode & 0o170000 != 0o100000 or not grace_payload:
        raise Am2XilinxPayloadCodecError(
            "DCENT first-boot-grace policy must be a nonempty regular file"
        )

    for name in ("bin/busybox", "usr/sbin/dropbear", "usr/local/bin/dcentrald"):
        _require_arm_executable(name, members[name])
    _require_arm_executable("sbin/init", members["sbin/init"])
    init_digest_mode, init_digest_payload = members["etc/dcentos/dcentos-init.sha256"]
    expected_init_digest = (_sha256(members["sbin/init"][1]) + "\n").encode("ascii")
    if (
        init_digest_mode & 0o170000 != 0o100000
        or init_digest_payload != expected_init_digest
    ):
        raise Am2XilinxPayloadCodecError(
            "dcentos-init self-hash does not bind the exact /sbin/init bytes"
        )
    init_mode, init_payload = members["init"]
    if init_mode & 0o170000 == 0o120000:
        if init_payload not in {b"sbin/init", b"/sbin/init"}:
            raise Am2XilinxPayloadCodecError(
                "initramfs /init symlink must resolve exactly to /sbin/init"
            )
    elif not (
        init_mode & 0o170000 == 0o100000
        and init_mode & 0o111
        and _is_canonical_buildroot_init_shim(init_payload)
    ):
        # Buildroot (fs/cpio/cpio.mk) only ships the /init symlink under
        # static /dev creation; under the eudev/dynamic dev model every real
        # rootfs.cpio.gz instead carries the canonical devtmpfs pre-init
        # shim whose single terminal exec targets exactly /sbin/init, so
        # PID 1 still resolves to the hash-bound dcentos-init binary.
        raise Am2XilinxPayloadCodecError(
            "initramfs /init is neither the /sbin/init symlink nor the "
            "canonical Buildroot devtmpfs pre-init shim"
        )

    target_conf_mode, target_conf = members["etc/dcentrald-target.conf"]
    if target_conf_mode & 0o170000 != 0o100000:
        raise Am2XilinxPayloadCodecError("dcentrald-target.conf is not regular")
    _require_target_config(target_conf, expected_board_target)
    idle_configs = ["etc/dcentrald.toml"]
    if expected_board_target == "am2-s19j":
        idle_configs.append("etc/dcentrald/xil_override.toml")
    for name in idle_configs:
        _require_idle_config(name, members[name])

    dropbear_mode, dropbear_defaults = members["etc/default/dropbear"]
    if dropbear_mode & 0o170000 != 0o100000:
        raise Am2XilinxPayloadCodecError("dropbear defaults are not regular")
    if _sha256(dropbear_defaults) != EXTERNAL_MEDIA_DROPBEAR_DEFAULT_SHA256:
        raise Am2XilinxPayloadCodecError(
            "dropbear defaults are outside the admitted external-media closure"
        )

    policy_tokens = {
        "etc/dcentos-early-init.sh": (
            b"/usr/libexec/dcentos/zynq-external-media-ephemeral.sh",
            b"EXTERNAL_MEDIA_EPHEMERAL=1",
            b"MTD/UBI device-node creation suppressed",
            b"elif mount -t ubifs",
            b"External-media identity is absent or unsafe",
            b"hardware writes suppressed",
            b"exit 82",
        ),
        "usr/libexec/dcentos/zynq-external-media-ephemeral.sh": (
            b"dcent_external_media_prepare_ephemeral_root",
            b"mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev,noexec",
            b"dcent_external_media_data_is_ephemeral",
            b"external-media-ephemeral-ready",
        ),
        "etc/init.d/S45persistent": (
            b"persistent save/restore disabled; /data is volatile",
            b"external-media-ephemeral-ready",
        ),
        "etc/init.d/rcS": (
            b"DCENTOS_EXTERNAL_MEDIA_START_ALLOWLIST=",
            b"skipped init service:",
            b"run_start_script",
        ),
        "etc/init.d/rcK": (
            b"DCENTOS_EXTERNAL_MEDIA_STOP_ALLOWLIST=",
            b"restricted shutdown allowlist active",
            b"run_stop_script",
        ),
    }
    helper_name = "usr/libexec/dcentos/zynq-external-media-ephemeral.sh"
    script_names = ({
        "etc/dcentos-early-init.sh",
        *EXTERNAL_MEDIA_RUNLEVEL_SHA256,
        *EXTERNAL_MEDIA_ALLOWED_INIT_SHA256,
    } | set(policy_tokens)) - {helper_name}
    for name in script_names:
        mode, payload = members[name]
        if mode & 0o170000 != 0o100000 or not mode & 0o111 or not payload.startswith(b"#!"):
            raise Am2XilinxPayloadCodecError(
                f"DCENT policy/startup member is not an executable script: {name}"
            )
    helper_mode, helper_payload = members[helper_name]
    if helper_mode & 0o170000 != 0o100000 or not helper_payload.startswith(b"#!"):
        raise Am2XilinxPayloadCodecError(
            "DCENT external-media helper is not a regular sourced shell script"
        )
    for name, tokens in policy_tokens.items():
        payload = members[name][1]
        if any(token not in payload for token in tokens):
            raise Am2XilinxPayloadCodecError(
                f"DCENT external-media policy contract is incomplete in {name}"
            )
    for name, expected_hash in {
        **EXTERNAL_MEDIA_RUNLEVEL_SHA256,
        **EXTERNAL_MEDIA_ALLOWED_INIT_SHA256,
    }.items():
        observed_hash = _sha256(members[name][1])
        historical_network = name == "etc/init.d/S40network" and observed_hash in LEGACY_NETWORK_SERVICE_SHA256
        if observed_hash != expected_hash and not historical_network:
            raise Am2XilinxPayloadCodecError(
                f"DCENT external-media startup member hash mismatch: {name}"
            )
    return info


def _is_canonical_buildroot_init_shim(payload: bytes) -> bool:
    """Exact reviewed bytes, including comments, whitespace and line endings."""
    return (
        type(payload) is bytes
        and len(payload) == BUILDROOT_INIT_SHIM_PIN[0]
        and _sha256(payload) == BUILDROOT_INIT_SHIM_PIN[1]
    )


def _require_arm_executable(name: str, member: tuple[int, bytes]) -> None:
    mode, payload = member
    if mode & 0o170000 != 0o100000 or not mode & 0o111:
        raise Am2XilinxPayloadCodecError(f"DCENT ARM member is not executable: {name}")
    if (
        len(payload) < 84
        or payload[:4] != b"\x7fELF"
        or payload[4] != 1
        or payload[5] != 1
        or struct.unpack_from("<H", payload, 18)[0] != 40
    ):
        raise Am2XilinxPayloadCodecError(
            f"DCENT executable is not a little-endian ARM32 ELF: {name}"
        )
    elf_type, version = struct.unpack_from("<HI", payload, 16)[0], struct.unpack_from(
        "<I", payload, 20
    )[0]
    entry, program_header_offset = struct.unpack_from("<II", payload, 24)
    header_size, program_header_size, program_header_count = struct.unpack_from(
        "<HHH", payload, 40
    )
    if (
        elf_type not in {2, 3}
        or version != 1
        or header_size != 52
        or program_header_size != 32
        or not 1 <= program_header_count <= 64
        or program_header_offset < header_size
        or program_header_offset + program_header_size * program_header_count > len(payload)
    ):
        raise Am2XilinxPayloadCodecError(f"DCENT ARM ELF header is invalid: {name}")
    entry_is_executable = False
    for index in range(program_header_count):
        offset = program_header_offset + index * program_header_size
        segment_type, file_offset, virtual_address, _physical_address, file_size, memory_size, flags, _alignment = struct.unpack_from(
            "<8I", payload, offset
        )
        if segment_type != 1:
            continue
        if file_size == 0 or memory_size < file_size or file_offset + file_size > len(payload):
            raise Am2XilinxPayloadCodecError(f"DCENT ARM ELF has invalid PT_LOAD: {name}")
        if flags & 0x1 and virtual_address <= entry < virtual_address + memory_size:
            entry_is_executable = True
    if not entry_is_executable:
        raise Am2XilinxPayloadCodecError(
            f"DCENT ARM ELF entry point is outside executable PT_LOAD: {name}"
        )


def _require_target_config(payload: bytes, expected_board_target: str) -> None:
    try:
        # UTF-8, not ASCII: the real overlay-provided dcentrald-target.conf
        # carries UTF-8 em-dashes inside its comment header while every
        # KEY=VALUE line stays pure ASCII; values are still compared for
        # exact equality below, so non-ASCII can never pass as a value.
        lines = payload.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise Am2XilinxPayloadCodecError(
            "dcentrald-target.conf is not UTF-8 text"
        ) from exc
    values: dict[str, str] = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise Am2XilinxPayloadCodecError("dcentrald-target.conf has an invalid line")
        key, value = line.split("=", 1)
        if key in values:
            raise Am2XilinxPayloadCodecError(f"dcentrald-target.conf duplicates {key}")
        values[key] = value
    variant = "s19jpro" if expected_board_target == "am2-s19j" else "s19pro"
    expected = {
        "BOARD_FAMILY": "am2",
        "BOARD_TARGET": expected_board_target,
        "PLATFORM": "zynq-bm3-am2",
        "SOC": "zynq-7000",
        "ARCH": "armv7",
        "VARIANT": variant,
    }
    if any(values.get(key) != value for key, value in expected.items()):
        raise Am2XilinxPayloadCodecError("dcentrald-target.conf identity is inconsistent")


def _toml_value(text: str, section: str, key: str) -> str | None:
    current = ""
    found: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            continue
        if current != section or "=" not in line:
            continue
        candidate, value = line.split("=", 1)
        if candidate.strip() != key:
            continue
        if found is not None:
            raise Am2XilinxPayloadCodecError(
                f"idle-first config duplicates [{section}] {key}"
            )
        found = value.strip()
    return found


def _require_idle_config(name: str, member: tuple[int, bytes]) -> None:
    mode, payload = member
    if mode & 0o170000 != 0o100000 or not payload:
        raise Am2XilinxPayloadCodecError(f"idle-first config is not regular: {name}")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Am2XilinxPayloadCodecError(f"idle-first config is not UTF-8: {name}") from exc
    if _toml_value(text, "mining", "enabled") != "false":
        raise Am2XilinxPayloadCodecError(f"idle-first mining is not disabled: {name}")
    if _toml_value(text, "pool", "url") not in {'""', "''"}:
        raise Am2XilinxPayloadCodecError(f"idle-first pool URL is not empty: {name}")
    if _toml_value(text, "pool", "worker") not in {'""', "''"}:
        raise Am2XilinxPayloadCodecError(f"idle-first pool worker is not empty: {name}")
    if _toml_value(text, "hash_on_disconnect", "enabled") != "false":
        raise Am2XilinxPayloadCodecError(
            f"idle-first hash-on-disconnect is not disabled: {name}"
        )


def _legacy_from_zero_padded(data: bytes) -> tuple[bytes, LegacyRamdisk]:
    if len(data) < 64:
        raise Am2XilinxPayloadCodecError("decoded payload is truncated")
    data_size = struct.unpack_from(">I", data, 12)[0]
    exact_length = 64 + data_size
    if exact_length > len(data):
        raise Am2XilinxPayloadCodecError("decoded payload length exceeds loader window")
    if any(data[exact_length:]):
        raise Am2XilinxPayloadCodecError("decoded payload padding is not zero-filled")
    exact = data[:exact_length]
    return exact, validate_legacy_ramdisk(exact)


def decode_candidate_update(
    *, target: str, boot: bytes, encoded_update: bytes
) -> tuple[bytes, LegacyRamdisk]:
    """Decode a same-window candidate and verify its standard ramdisk/readback.

    Unlike :func:`decode_vendor_update`, this deliberately does not require the
    candidate update hash to equal the held vendor payload.  It still requires
    the exact target-bound BOOT.BIN, its hard-coded payload-window length, the
    proven RSA patch/transform ordering, custom encoded magic, zero padding,
    valid U-Boot CRCs, bounded gzip, and a valid newc archive.
    """

    if len(encoded_update) < 64 or struct.unpack_from(">I", encoded_update, 0)[0] \
            != CUSTOM_UBOOT_MAGIC:
        raise Am2XilinxPayloadCodecError("candidate does not use the custom Xilinx magic")
    _decoded_boot, _stages, runtime_words = _verify_boot_contract(
        target=target,
        boot=boot,
        update_length=len(encoded_update),
    )
    padded = _sparse_payload_transform(
        encoded_update, runtime_words[4], encode=False
    )
    return _legacy_from_zero_padded(padded)


def decode_vendor_update(
    *, target: str, boot: bytes, encoded_update: bytes
) -> tuple[bytes, XilinxPayloadAnalysis]:
    """Decode and validate an exact hash-pinned vendor Xilinx SD payload."""

    profile = AM2_XILINX_RECOVERY_PROFILES.get(target)
    if profile is None:
        raise Am2XilinxPayloadCodecError(f"unknown Xilinx target {target!r}")
    encoded_hash = _sha256(encoded_update)
    if encoded_hash != profile.update_sha256:
        raise Am2XilinxPayloadCodecError(
            f"update.image.gz hash mismatch for {target}: {encoded_hash}"
        )
    decoded_boot, stages, runtime_words = _verify_boot_contract(
        target=target,
        boot=boot,
        update_length=len(encoded_update),
    )
    decoded_update = _sparse_payload_transform(
        encoded_update, runtime_words[4], encode=False
    )
    decoded_update, ramdisk = _legacy_from_zero_padded(decoded_update)
    analysis = XilinxPayloadAnalysis(
        schema="dcent.am2_xilinx_payload_analysis.v1",
        target=target,
        boot_sha256=_sha256(boot),
        decoded_boot_sha256=_sha256(decoded_boot),
        normalized_decoded_boot_sha256=NORMALIZED_DECODED_BOOT_SHA256,
        target_marker_hex=decoded_boot[
            TARGET_MARKER_OFFSET : TARGET_MARKER_OFFSET + TARGET_MARKER_LENGTH
        ].hex(),
        stage_count=len(stages),
        runtime_transform_seed=f"0x{runtime_words[4]:08x}",
        runtime_payload_address=f"0x{runtime_words[5]:08x}",
        runtime_payload_length=runtime_words[6],
        encoded_update_sha256=encoded_hash,
        decoded_update_sha256=_sha256(decoded_update),
        decoded_ramdisk=ramdisk,
        rsa_bypass_behavior="runtime-patch-resident-rsa-verifier-to-success",
        rsa_patch_precedes_payload_transform_and_boot=True,
        signature_trust_verified=False,
        detached_signature_replacement_required=False,
        proof_scope="exact-pinned-static-codec-and-container-analysis",
        device_contact="none",
        cold_boot_witnessed=False,
        media_write_authorized=False,
        persistent_install_authorized=False,
    )
    return decoded_update, analysis


def encode_update_for_exact_boot(
    *,
    target: str,
    boot: bytes,
    exact_vendor_update: bytes,
    dcent_legacy_ramdisk: bytes,
) -> bytes:
    """Encode a validated DCENT ramdisk for an exact pinned loader.

    The loader's runtime control structure hard-codes the vendor file length.
    The standard ramdisk is therefore zero-padded to that exact length before
    applying the inverse sparse transform.  U-Boot honors the inner legacy
    header's data length and CRC; the deterministic padding is ignored after
    the transform.  The paired vendor signature remains intentionally stale:
    the exact loader is admitted only after the verifier-patch contract above
    is proven byte-for-byte.
    """

    _decoded_vendor, _analysis = decode_vendor_update(
        target=target,
        boot=boot,
        encoded_update=exact_vendor_update,
    )
    validate_legacy_ramdisk(dcent_legacy_ramdisk)
    if len(dcent_legacy_ramdisk) > len(exact_vendor_update):
        raise Am2XilinxPayloadCodecError(
            "DCENT ramdisk exceeds the exact loader payload window"
        )
    padded = dcent_legacy_ramdisk + b"\0" * (
        len(exact_vendor_update) - len(dcent_legacy_ramdisk)
    )
    encoded = _sparse_payload_transform(
        padded, RUNTIME_TRANSFORM_SEED, encode=True
    )
    decoded_roundtrip = _sparse_payload_transform(encoded, RUNTIME_TRANSFORM_SEED, encode=False)
    if decoded_roundtrip != padded:
        raise Am2XilinxPayloadCodecError("payload codec round-trip mismatch")
    if struct.unpack_from(">I", encoded, 0)[0] != CUSTOM_UBOOT_MAGIC:
        raise Am2XilinxPayloadCodecError("encoded payload custom magic mismatch")
    readback, _readback_info = decode_candidate_update(
        target=target,
        boot=boot,
        encoded_update=encoded,
    )
    if _sha256(readback) != _sha256(dcent_legacy_ramdisk):
        raise Am2XilinxPayloadCodecError("encoded DCENT payload readback mismatch")
    return encoded


__all__ = [
    "Am2XilinxPayloadCodecError",
    "LegacyRamdisk",
    "XilinxPayloadAnalysis",
    "NORMALIZED_DECODED_BOOT_SHA256",
    "decode_candidate_update",
    "decode_vendor_update",
    "encode_update_for_exact_boot",
    "validate_dcent_legacy_ramdisk",
    "validate_legacy_ramdisk",
]
