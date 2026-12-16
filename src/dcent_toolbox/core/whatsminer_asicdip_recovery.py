# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact host-only analysis of one held ASICDip ``IMAGEWTY`` image.

The admitted file was retained from an ASICDip recovery distribution labelled
for WhatsMiner M2x/M3x/M5x/M6x systems and H616 controllers made after
2023-12-13.  Those names are distribution labels, not authenticated hardware
identity.  The outer RAR is held, but this analyzer does not contain a RAR
reader and therefore does not independently reproduce or verify the recorded
RAR-to-image extraction lineage.

The IMAGEWTY header, complete 36-entry table, component geometry, component
SHA-256 values, format markers, and six 32-bit additive verifier words are
exactly pinned.  The verifier words are integrity fields, not signatures.  The
image contains Windows executables, boot components, FITs, a LUKS1 rootfs, and
data regions; this module executes or extracts none of them and does not infer
which duplicate FIT/data slot a device would select.

No MicroBT stock identity, physical model, recovery result, materialization,
route, execution, external-media writer, device write, live upgrade, or
installation authority follows from admission.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import struct
from typing import Optional

__all__ = [
    "ASICDIP_WHATSMINER_IMAGEWTY_PROFILE",
    "WhatsminerAsicdipAnalysis",
    "WhatsminerAsicdipComponent",
    "WhatsminerAsicdipError",
    "analyze_whatsminer_asicdip_recovery",
]


MAX_SOURCE_BYTES = 96 * 1024 * 1024
_IMAGE_MAGIC = b"IMAGEWTY"
_HEADER_SIZE = 0x400
_ENTRY_SIZE = 0x400


class WhatsminerAsicdipError(ValueError):
    """The exact host-evidence boundary failed closed."""


@dataclass(frozen=True)
class WhatsminerAsicdipComponent:
    """Exact identity and geometry of one IMAGEWTY component."""

    index: int
    maintype: str
    subtype: str
    unpacked_size_bytes: int
    packed_size_bytes: int
    data_offset: int
    sha256: str


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    source_relative: str
    source_name: str
    source_size_bytes: int
    source_sha256: str
    header_sha256: str
    table_sha256: str
    raw_format_version: int
    components: tuple[WhatsminerAsicdipComponent, ...]
    outer_rar_name: str
    outer_rar_size_bytes: int
    outer_rar_sha256: str


def _component(
    index: int,
    maintype: str,
    subtype: str,
    unpacked: int,
    packed: int,
    offset: int,
    sha256: str,
) -> WhatsminerAsicdipComponent:
    return WhatsminerAsicdipComponent(index, maintype, subtype, unpacked, packed, offset, sha256)


ASICDIP_WHATSMINER_IMAGEWTY_PROFILE = _Profile(
    evidence_target="held-asicdip-whatsminer-h616-after-20231213-imagewty",
    source_relative=(
        "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
        "Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img"
    ),
    source_name="Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img",
    source_size_bytes=82_381_840,
    source_sha256="f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170",
    header_sha256="ae16f34fee102b14dffe7fb60670ecdc3679ce804effe647e2bb35f65a6ad276",
    table_sha256="98981c2852e58f671d2ca8b36f6170801794cefe74e29b1b8e40846374940367",
    raw_format_version=0x00000300,
    components=(
        _component(
            0,
            "COMMON",
            "SYS_CONFIG100000",
            34944,
            34937,
            0x9400,
            "3147105f0a5bf15a9acd4769922911c4e2c49e8552a009f1364ee1d1d800ace0",
        ),
        _component(
            1,
            "COMMON",
            "SYS_CONFIG_BIN00",
            53248,
            53248,
            0x12000,
            "f1809bcc56f3118bc2fbdf2cd71d6820eb16ccd3d86f11a502d056845600044c",
        ),
        _component(
            2,
            "COMMON",
            "BOARD_CONFIG_BIN",
            1024,
            1024,
            0x1F000,
            "ab1d5b1e29bc04511d1fc6942ae365f3202d5795fa06e3699acfae987fafb245",
        ),
        _component(
            3,
            "COMMON",
            "SPLIT_0000000000",
            512,
            512,
            0x1F400,
            "14d309c67afd6c7a6ce3c580c401162266998385dcf4b06d48dd2d5169ad0eb1",
        ),
        _component(
            4,
            "COMMON",
            "SYS_CONFIG000000",
            3152,
            3137,
            0x1F800,
            "ebc504dbddaab040302f145257583834173c2367b53b68e7939bdb10203a54f1",
        ),
        _component(
            5,
            "COMMON",
            "DTB_CONFIG000000",
            140288,
            140288,
            0x20800,
            "97b90f45e5b8091e86d73660eb0933e59638fd4771b0ff02f546843602bf1c00",
        ),
        _component(
            6,
            "BOOT",
            "BOOT0_0000000000",
            65536,
            65536,
            0x42C00,
            "adf87f4717d8e589f89e6633e148eb7cb703074aecc56c7c121cf165a698f104",
        ),
        _component(
            7,
            "12345678",
            "1234567890BOOT_0",
            65536,
            65536,
            0x52C00,
            "50ad7e9b28d4c2e7165454d4faad114569f12909cb3c253aea5602993b5b5d0c",
        ),
        _component(
            8,
            "12345678",
            "UBOOT_0000000000",
            622592,
            622592,
            0x62C00,
            "a9dbd8e55335c82d0644573c99f27474d7ce3964f7f9a7873fd909ed6091a5eb",
        ),
        _component(
            9,
            "12345678",
            "UBOOT_CRASH_0000",
            48,
            37,
            0xFAC00,
            "781ba7f590f6c49e44535feab97c69f54e1181595a690f0deb1d556987f60839",
        ),
        _component(
            10,
            "12345678",
            "TOC1_00000000000",
            1081344,
            1081344,
            0xFB000,
            "14918015f61fb7dda6f05969f280045eada8edc250e7365e996c7c28c12b9f5f",
        ),
        _component(
            11,
            "12345678",
            "TOC0_00000000000",
            98304,
            98304,
            0x203000,
            "c53b32f396f57bb8a9c50ddebf5bc35aa80d96eb6f187151be134f8769ed8eef",
        ),
        _component(
            12,
            "FES",
            "FES_1-0000000000",
            42112,
            42112,
            0x21B000,
            "7396867069d30ca0702a13a35b5409871eff453c209bc63a71222525fb1209c5",
        ),
        _component(
            13,
            "12345678",
            "BOOTPKG-00000000",
            884736,
            884736,
            0x225800,
            "3d66e9dd2bafb2381ea6039e8f1fc114d844864b179c550756915c3fdae4cbdc",
        ),
        _component(
            14,
            "PXTOOLSB",
            "XXXXXXXXXXXXXXXX",
            148480,
            148480,
            0x2FD800,
            "b70977fc9d12a27014f543d6a51c908de953b006b2653756c9b35d91387c547d",
        ),
        _component(
            15,
            "PXTOOLCH",
            "XXXXXXXXXXXXXXXX",
            390656,
            390656,
            0x321C00,
            "d3dee1c9b49b316273f47cfcba73fb3fa5de9c7cbe781792285193a77f3bd786",
        ),
        _component(
            16,
            "UPFLYTLS",
            "XXXXXXXXXXXXXXXX",
            166080,
            166071,
            0x381400,
            "6ca37418aae76a30d63900c422db131d1bc9b8bbc4260d93121cf64682d3d7b9",
        ),
        _component(
            17,
            "UPFLTL32",
            "XXXXXXXXXXXXXXXX",
            151840,
            151839,
            0x3AA000,
            "87e585246d714c9bdc1ef00842b94db61d803219af6c992b47564fb0140e8a23",
        ),
        _component(
            18,
            "12345678",
            "1234567890CARDTL",
            73728,
            73728,
            0x3CF400,
            "052d12faed96d99871186289298a481527b3012ddbd0275671bd5b5c751eb27e",
        ),
        _component(
            19,
            "12345678",
            "1234567890SCRIPT",
            1760,
            1758,
            0x3E1400,
            "bc87abe3ecd9d4adcea205a555c62c51c3cb2acefad9508c023c10055e8845a1",
        ),
        _component(
            20,
            "12345678",
            "1234567890___GPT",
            8192,
            8192,
            0x3E1C00,
            "ad4b2a6ef7ce479d01e9ecec0cd949ca8a6fd471445455431802647ffe0f30e3",
        ),
        _component(
            21,
            "12345678",
            "1234567890___MBR",
            65536,
            65536,
            0x3E3C00,
            "651669c5de168250b2ce944d47e7e852cf782e7fb3142e9b910b134aee0e4051",
        ),
        _component(
            22,
            "12345678",
            "1234567890DLINFO",
            16384,
            16384,
            0x3F3C00,
            "3b1a25e517673be5ff079eae6736a6bcf5268674b3e49188b2d022bde9417666",
        ),
        _component(
            23,
            "12345678",
            "1234567890ARISC",
            16,
            6,
            0x3F7C00,
            "5584e6642923d519d61b0d6637014b28e0870c55ad7d7e563711fb894e880b7d",
        ),
        _component(
            24,
            "RFSFAT16",
            "ENV_FEX000000000",
            135168,
            135112,
            0x3F8000,
            "249c8494d44442ccf08dbe853c37e564d06a547a186ae3702a7fa22807812e84",
        ),
        _component(
            25,
            "RFSFAT16",
            "VENV_FEX00000000",
            1024,
            4,
            0x419000,
            "6ba558bb9d8048cce4d926a811e48213fab151e43316b53497cb679022021498",
        ),
        _component(
            26,
            "RFSFAT16",
            "FIT-IMAGE_FEX000",
            4435968,
            4435713,
            0x419400,
            "cf0813194d83349e6bc9d9302898338b2783ba8cf1233edbf16142753c2e3b18",
        ),
        _component(
            27,
            "RFSFAT16",
            "VFIT-IMAGE_FEX00",
            1024,
            4,
            0x854400,
            "1fb131a0ee9c2eb1adb3164a9a9d50ed9323f17edd6e150d60c39be41080f9ae",
        ),
        _component(
            28,
            "RFSFAT16",
            "ROOTFS_FEX000000",
            52428800,
            52428800,
            0x854800,
            "ae9c97ec9b7e30d409e0ad2cb53a528a30bb15e836e6796d9e30896d50b53e0d",
        ),
        _component(
            29,
            "RFSFAT16",
            "VROOTFS_FEX00000",
            1024,
            4,
            0x3A54800,
            "dd1a8d42ae49351fa508417c680644c370f739525aa8e136a406aa4543a385b5",
        ),
        _component(
            30,
            "RFSFAT16",
            "FIT-IMAGE_FEX000",
            4438016,
            4438016,
            0x3A54C00,
            "bbd4fa891fc28c1484789561b97e559b40fe95966869b820aab250da70c803ef",
        ),
        _component(
            31,
            "RFSFAT16",
            "VFIT-IMAGE_FEX00",
            16,
            4,
            0x3E90400,
            "baf6db04b8fa21ab0218fcdb832faeaaaa5a5d5ef2e457398489fd1b6baf3c13",
        ),
        _component(
            32,
            "RFSFAT16",
            "DATA_FEX00000000",
            8388608,
            8388608,
            0x3E90800,
            "829a2b192e9a57d43029f77d67dad602b8df2eb60483ad1830d35e5c02e538f4",
        ),
        _component(
            33,
            "RFSFAT16",
            "VDATA_FEX0000000",
            1024,
            4,
            0x4690800,
            "da039ffc65420d9a23074574b0eec51d5ec17e110781904b61bc26a1a1e716db",
        ),
        _component(
            34,
            "RFSFAT16",
            "DATA_FEX00000000",
            8388608,
            8388608,
            0x4690C00,
            "19d427f6d8867350c40550d6267d12665ea323cb79d91440147b2ce8cc2b64bf",
        ),
        _component(
            35,
            "RFSFAT16",
            "VDATA_FEX0000000",
            16,
            4,
            0x4E90C00,
            "eec7400a7788398b9942129988f8e87094ed36db6f52741c635bd5a295e7a388",
        ),
    ),
    outer_rar_name=("Whatsminer_m2x-m3x-m5x-m6x__normal_asicdip_AMS_112.4102_1.6.0.1_1psu.rar"),
    outer_rar_size_bytes=161_490_236,
    outer_rar_sha256="f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22",
)


@dataclass(frozen=True)
class WhatsminerAsicdipAnalysis:
    """Machine-readable proof ceiling for the exact held raw image."""

    evidence_target: str
    state: str
    source_path: str
    source_size_bytes: int
    source_sha256: str
    image_magic: str
    raw_format_version: str
    item_count: int
    header_sha256: str
    table_sha256: str
    components: tuple[WhatsminerAsicdipComponent, ...]
    additive_verifier_pairs_validated: int
    exact_trailing_zero_bytes: int
    distribution_vendor_label: str
    distribution_labels: tuple[str, ...]
    distribution_label_state: str
    outer_rar_name: str
    outer_rar_size_bytes: int
    outer_rar_sha256: str
    outer_rar_lineage_state: str
    integrity_state: str
    authentication_state: str
    component_semantics_state: str
    recovery_semantics_state: str
    exact_held_image_admitted: bool
    image_structure_verified: bool
    image_authenticity_verified: bool
    outer_rar_lineage_verified: bool
    microbt_stock_identity_proven: bool
    physical_product_identity_proven: bool
    controller_identity_proven: bool
    active_slot_proven: bool
    recovery_outcome_verified: bool
    package_materialization_authorized: bool
    new_toolbox_route_authorized: bool
    operator_execution_authorized: bool
    external_media_write_authorized: bool
    device_write_authorized: bool
    live_upgrade_authorized: bool
    recovery_execution_authorized: bool
    persistent_install_authorized: bool
    dcent_payload_substitution_authorized: bool
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]


def _workspace_root() -> Path:
    candidates = (Path.cwd(), Path(__file__).resolve(), *Path(__file__).resolve().parents)
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise WhatsminerAsicdipError("workspace root containing held evidence was not found")


def _is_reparse_point(path_stat: os.stat_result) -> bool:
    attributes = getattr(path_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _same_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
        left.st_size,
        left.st_nlink,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
        right.st_size,
        right.st_nlink,
    )


def _read_exact_source(source: Path, profile: _Profile) -> bytes:
    if source.name != profile.source_name:
        raise WhatsminerAsicdipError("source basename does not match the exact profile")
    try:
        before = source.lstat()
    except OSError as exc:
        raise WhatsminerAsicdipError(f"source is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise WhatsminerAsicdipError("source symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise WhatsminerAsicdipError("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise WhatsminerAsicdipError("source size does not match the exact profile")
    if before.st_size > MAX_SOURCE_BYTES:
        raise WhatsminerAsicdipError("source exceeds the parser admission ceiling")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise WhatsminerAsicdipError(f"source open failed closed: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(before, opened):
            raise WhatsminerAsicdipError("source identity changed while opening")
        remaining = opened.st_size
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise WhatsminerAsicdipError("source was truncated while reading")
            digest.update(chunk)
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise WhatsminerAsicdipError("source grew while reading")
        after = os.fstat(descriptor)
        if not _same_identity(opened, after):
            raise WhatsminerAsicdipError("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise WhatsminerAsicdipError("source SHA256 does not match the exact profile")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _fixed_ascii(raw: bytes, label: str) -> str:
    value, separator, padding_bytes = raw.partition(b"\0")
    padding = separator + padding_bytes
    if not value or (padding and set(padding) != {0}):
        raise WhatsminerAsicdipError(f"IMAGEWTY {label} is not canonical ASCII")
    try:
        # IMAGEWTY maintype fields use right-space padding while subtypes are
        # full-width or NUL-padded.  The exact table hash admits the raw bytes;
        # the returned value is the normalized semantic label.
        return value.decode("ascii").rstrip(" ")
    except UnicodeDecodeError as exc:
        raise WhatsminerAsicdipError(f"IMAGEWTY {label} is not ASCII") from exc


def _word_sum(data: bytes) -> int:
    padded = data + b"\0" * (-len(data) % 4)
    return sum(struct.unpack(f"<{len(padded) // 4}I", padded)) & 0xFFFFFFFF


def _parse_exact_imagewty(data: bytes, profile: _Profile) -> int:
    if len(data) != profile.source_size_bytes or len(data) > MAX_SOURCE_BYTES:
        raise WhatsminerAsicdipError("IMAGEWTY size is not exact")
    if data[:8] != _IMAGE_MAGIC:
        raise WhatsminerAsicdipError("IMAGEWTY magic is not exact")
    raw_version = struct.unpack_from("<I", data, 8)[0]
    item_count = struct.unpack_from("<I", data, 0x3C)[0]
    if raw_version != profile.raw_format_version or item_count != len(profile.components):
        raise WhatsminerAsicdipError("IMAGEWTY version/item count is not exact")
    table_end = _HEADER_SIZE + item_count * _ENTRY_SIZE
    if hashlib.sha256(data[:_HEADER_SIZE]).hexdigest() != profile.header_sha256:
        raise WhatsminerAsicdipError("IMAGEWTY header SHA256 mismatch")
    if hashlib.sha256(data[_HEADER_SIZE:table_end]).hexdigest() != profile.table_sha256:
        raise WhatsminerAsicdipError("IMAGEWTY entry-table SHA256 mismatch")

    parsed: list[WhatsminerAsicdipComponent] = []
    for index in range(item_count):
        entry = _HEADER_SIZE + index * _ENTRY_SIZE
        maintype = _fixed_ascii(data[entry + 8 : entry + 16], "maintype")
        subtype = _fixed_ascii(data[entry + 16 : entry + 32], "subtype")
        unpacked = struct.unpack_from("<I", data, entry + 0x124)[0]
        packed = struct.unpack_from("<I", data, entry + 0x12C)[0]
        offset = struct.unpack_from("<I", data, entry + 0x134)[0]
        if packed == 0 or packed > unpacked or offset < table_end or offset + packed > len(data):
            raise WhatsminerAsicdipError("IMAGEWTY component geometry is unsafe")
        parsed.append(
            _component(
                index,
                maintype,
                subtype,
                unpacked,
                packed,
                offset,
                hashlib.sha256(data[offset : offset + packed]).hexdigest(),
            )
        )
    if tuple(parsed) != profile.components:
        raise WhatsminerAsicdipError("IMAGEWTY component identity/geometry/hash mismatch")

    previous_end = table_end
    for component in parsed:
        if component.data_offset < previous_end:
            raise WhatsminerAsicdipError("IMAGEWTY component regions overlap or regress")
        previous_end = component.data_offset + component.packed_size_bytes
    trailer = data[previous_end:]
    if trailer != b"\0" * 12:
        raise WhatsminerAsicdipError("IMAGEWTY trailing bytes are not the exact zero pad")

    markers = {
        0: b";sunxi platform",
        5: b"\xd0\x0d\xfe\xed",
        6: b"\xbe\x04\x00\xeaeGON.BT0",
        7: b"\xbe\x04\x00\xeaeGON.BT0",
        8: b"\x9e\x01\x00\xeauboot",
        10: b"sunxi-secure",
        11: b"TOC0.GLH",
        13: b"sunxi-package",
        14: b"MZ",
        15: b"MZ",
        26: b"\xd0\x0d\xfe\xed",
        28: b"LUKS\xba\xbe\x00\x01",
        30: b"\xd0\x0d\xfe\xed",
    }
    for index, marker in markers.items():
        component = parsed[index]
        if not data[component.data_offset :].startswith(marker):
            raise WhatsminerAsicdipError("IMAGEWTY component format marker mismatch")

    verifier_pairs = ((24, 25), (26, 27), (28, 29), (30, 31), (32, 33), (34, 35))
    for payload_index, verifier_index in verifier_pairs:
        payload = parsed[payload_index]
        verifier = parsed[verifier_index]
        payload_bytes = data[payload.data_offset : payload.data_offset + payload.packed_size_bytes]
        verifier_bytes = data[
            verifier.data_offset : verifier.data_offset + verifier.packed_size_bytes
        ]
        if len(verifier_bytes) != 4 or struct.unpack("<I", verifier_bytes)[0] != _word_sum(
            payload_bytes
        ):
            raise WhatsminerAsicdipError("IMAGEWTY additive verifier mismatch")
    return len(verifier_pairs)


def analyze_whatsminer_asicdip_recovery(
    evidence_target: str = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> WhatsminerAsicdipAnalysis:
    """Admit and inspect the exact raw image without extraction or external action."""

    profile = ASICDIP_WHATSMINER_IMAGEWTY_PROFILE
    if evidence_target != profile.evidence_target:
        raise WhatsminerAsicdipError("unsupported exact ASICDip evidence target")
    if source is None:
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    source_bytes = _read_exact_source(source, profile)
    verifier_count = _parse_exact_imagewty(source_bytes, profile)
    return WhatsminerAsicdipAnalysis(
        evidence_target=profile.evidence_target,
        state="exact-held-imagewty-integrity-verified-all-recovery-authority-denied",
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        image_magic=_IMAGE_MAGIC.decode("ascii"),
        raw_format_version=f"0x{profile.raw_format_version:08x}",
        item_count=len(profile.components),
        header_sha256=profile.header_sha256,
        table_sha256=profile.table_sha256,
        components=profile.components,
        additive_verifier_pairs_validated=verifier_count,
        exact_trailing_zero_bytes=12,
        distribution_vendor_label="ASICDip (third party)",
        distribution_labels=("WhatsMiner M2x/M3x/M5x/M6x", "H616 after 2023-12-13", "1 PSU"),
        distribution_label_state=(
            "filenames-and-held-extraction-record-only; not-authenticated-model-or-controller-identity"
        ),
        outer_rar_name=profile.outer_rar_name,
        outer_rar_size_bytes=profile.outer_rar_size_bytes,
        outer_rar_sha256=profile.outer_rar_sha256,
        outer_rar_lineage_state=(
            "unverified-by-this-analyzer; held-extraction-record-only; outer-rar-not-parsed"
        ),
        integrity_state=(
            "exact-image-header-table-component-sha256-geometry-markers-and-six-additive-verifiers"
        ),
        authentication_state=(
            "not-proven; additive-verifier-words-are-not-cryptographic-signatures"
        ),
        component_semantics_state=(
            "one-luks1-rootfs-two-fit-and-two-data-components-observed; duplicate-slot-selection-unproven"
        ),
        recovery_semantics_state=(
            "recovery-recipe-input-only; partition-write-order-boot-result-rollback-and-device-compatibility-unproven"
        ),
        exact_held_image_admitted=True,
        image_structure_verified=True,
        image_authenticity_verified=False,
        outer_rar_lineage_verified=False,
        microbt_stock_identity_proven=False,
        physical_product_identity_proven=False,
        controller_identity_proven=False,
        active_slot_proven=False,
        recovery_outcome_verified=False,
        package_materialization_authorized=False,
        new_toolbox_route_authorized=False,
        operator_execution_authorized=False,
        external_media_write_authorized=False,
        device_write_authorized=False,
        live_upgrade_authorized=False,
        recovery_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
        device_contact="none",
        network_contact="none",
        dcent_build_target="",
        blockers=(
            "the outer RAR-to-image extraction lineage is recorded but not independently reproduced by this analyzer",
            "ASICDip, model-family, H616-date, and one-PSU names are unauthenticated distribution labels",
            "IMAGEWTY additive verifier words prove non-cryptographic integrity only; no independent trust anchor is held",
            "the held raw image does not prove duplicate FIT/data slot selection or writer ordering",
            "no retained physical identity, device capacity, boot, recovery, rollback, or failure transcript is held",
            "the exact third-party image does not authorize execution, media/device writes, installation, or DCENT payload substitution",
        ),
    )
