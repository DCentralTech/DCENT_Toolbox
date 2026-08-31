# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BMU container parser — read-only.

The BMU container is the firmware update format used by stock Bitmain
S19j Pro firmware. Per the dev-kit at
``DCENT_OS_DEVELOPMENT_KIT_FROMRE1/bms19j_pro_porting_plan.md`` §4 the
container is a custom binary format with:

1. **Global header** at offset 0x00. Its ``header_len`` field is 0x24.
2. **Partition descriptors** begin at ``header_len`` (0x24), with one
   0xAC-byte record per partition. The first descriptor therefore overlaps
   the 64-byte window historically called the global header.

   .. note::

      The dev-kit documents the partition record stride as **128 bytes**,
      but held merge BMUs have a **172-byte (0xAC) stride**. The complete
      descriptor begins at 0x24; the older parser's 0x80 tail view happened
      to align variant/tuple fields but shifted every filename by one record.

3. **Per-partition payload** at the offset declared in the partition
   table. Most partitions (``zynq7007_*``, ``AMLCtrl_*``, ``BBCtrl_*``)
   start with a 0x2601 "signed-partition" header containing an AES IV,
   algorithm flags, an embedded RSA-2048 PEM public key, and an
   AES-encrypted payload.

   Two partitions in the sample BMU (``CVCtrl_BHB42XXX`` and the
   trailing A/B copies) are AES-encrypted **without** the 0x2601 header
   — these are bootloader regions encrypted with OTP-derived keys and
   cannot be parsed further by this module.

Read-only scope
===============
This module is parser/inspector only. It does NOT decrypt encrypted
payloads, does NOT implement BMU upload as an install path, and does
NOT touch the network. See module docstring in :mod:`dcent_toolbox.bmu`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

# === BMU global header constants ====================================
BMU_MAGIC = 0xABABABAB
"""Little-endian 32-bit magic at file offset 0x00."""

GLOBAL_HEADER_LEN_FIELD = 0x24
"""Documented base header size at offset 0x08 (per dev-kit §4.1)."""

PARTITION_TABLE_OFFSET = GLOBAL_HEADER_LEN_FIELD
"""Canonical partition-descriptor start for held merge BMUs.

The descriptor table begins at the header's 0x24 ``header_len``. Data starts
at the separately declared offset (0x4000 in held samples).
"""

PARTITION_TABLE_STRIDE = 0xAC
"""Per-record stride in the partition table. Derived from byte-accurate
inspection of the live sample BMU; the dev-kit doc claims 128B but the
real layout is 172B."""

# === Signed-partition header constants ==============================
SIGNED_PARTITION_MAGIC = 0x2601
"""Big-endian 16-bit magic prefixed to most signed partitions.

.. note::

   The 0x2601 "signed-partition header" that prefixes each partition of
   the outer 0xABABABAB merge container is, byte-for-byte, the first
   bytes of an **inner single-BMU header** (magic byte ``0x26`` at
   offset 0, ``0x01`` at offset 1). The legacy field names on
   :class:`BmuSignedHeader` (``aes_iv`` / ``algorithm_flags`` /
   ``trailer_marker``) mis-sliced this structure; the correctly-named
   single-BMU fields (``miner_type_hash`` / ``content_bitmap`` /
   ``pem_length``) decode the *same underlying bytes* and are now
   exposed alongside the legacy fields for back-compat. The full inner
   codec is :class:`BmuSingleHeader` (:func:`parse_single_bmu`).
"""

SIGNED_HEADER_LEN = 476
"""Total bytes consumed by the 0x2601 header before the encrypted
payload begins. Per dev-kit §4.4 (476 bytes total = 24-byte fixed
preamble + 452 bytes for embedded PEM)."""

# === Inner single-BMU (magic 0x26) constants ========================
# Byte-accurate layout from the FileParser RE (S21x_FIRMWARE_UPDATE_FLOW.md
# §"BMU File Format Specification" + the behavioral oracle
# research/repos/HashSource/.../BitmainFirmwareUnpacker/bmu.py::unpack_single).
SINGLE_BMU_MAGIC = 0x26
"""1-byte magic at file offset 0 (== decimal 38) for an inner single BMU."""

SINGLE_BMU_HEADER_LEN = 2048
"""The single-BMU header is a fixed 2048-byte block."""

_SB_MINER_TYPE_HASH_OFF = 2  # 8B, CityHash64 of the miner-type string
_SB_CONTENT_BITMAP_OFF = 11  # 2B big-endian bitmap of included components
_SB_FW_VERSION_OFF = 13  # 8B firmware-version string
_SB_FW_VERSION_LEN = 8
_SB_PEM_LENGTH_OFF = 22  # 2B big-endian embedded-PEM length
_SB_MINER_PEM_OFF = 24  # up to 1024B embedded RSA-2048 public key (PEM)
_SB_MINER_PEM_MAX = 1024
_SB_PEM_SIG_OFF = 1048  # 256B RSA sig over miner_pem (by the root key)
_SB_PEM_SIG_LEN = 256
_SB_FILE_COUNT_OFF = 1304  # 1B component count
_SB_EXACT_SIZE_OFF = 1305  # 4B big-endian (zero in observed samples)
_SB_FILE_DESC_OFF = 1309  # descriptors: 1B type_id + 4B big-endian size
_SB_FILE_DESC_STRIDE = 5
_SB_COMMENT_OFF = 1360  # 256B package comment
_SB_COMMENT_LEN = 256
_SB_MAX_FILES = 16

SINGLE_BMU_COMPONENT_NAMES = {
    0: "BOOT.bin",
    1: "devicetree.dtb",
    2: "uImage",
    3: "minerfs.image.gz",
    4: "update.image.gz",
    5: "crl.tar.gz",
    6: "miner.btm.tar.gz",
    7: "reserve",
    9: "datafile",
}
"""Component ``type_id`` → canonical filename (FileParser sub_10DE8)."""


# === CityHash64 (miner-type hash) ===================================
# Clean-room reimplementation of Google CityHash64 v1.1 — the algorithm
# FileParser's sub_12180 uses for the miner-type hash, and the same
# value farmhash Fingerprint64 / cityhash.CityHash64 produce for short
# strings. VERIFIED against both reference libraries across all length
# ranges (see tests). Reimplemented (not copied) — CityHash upstream is
# MIT but this is an independent implementation to avoid a runtime dep.
_CH_MASK = (1 << 64) - 1
_CH_K0 = 0xC3A5C85C97CB3127
_CH_K1 = 0xB492B66FBE98F273
_CH_K2 = 0x9AE16A3B2F90404F
_CH_KMUL = 0x9DDFEA08EB382D69


def _ch_u64(x: int) -> int:
    return x & _CH_MASK


def _ch_fetch64(s: bytes, i: int) -> int:
    return int.from_bytes(s[i : i + 8], "little")


def _ch_fetch32(s: bytes, i: int) -> int:
    return int.from_bytes(s[i : i + 4], "little")


def _ch_rotate(v: int, shift: int) -> int:
    v &= _CH_MASK
    if shift == 0:
        return v
    return _ch_u64((v >> shift) | (v << (64 - shift)))


def _ch_shiftmix(v: int) -> int:
    return _ch_u64(v ^ (v >> 47))


def _ch_bswap64(v: int) -> int:
    return int.from_bytes((v & _CH_MASK).to_bytes(8, "little"), "big")


def _ch_hash128to64(lo: int, hi: int) -> int:
    a = _ch_u64((lo ^ hi) * _CH_KMUL)
    a ^= a >> 47
    b = _ch_u64((hi ^ a) * _CH_KMUL)
    b ^= b >> 47
    return _ch_u64(b * _CH_KMUL)


def _ch_hashlen16(u: int, v: int) -> int:
    return _ch_hash128to64(u, v)


def _ch_hashlen16_mul(u: int, v: int, mul: int) -> int:
    a = _ch_u64((u ^ v) * mul)
    a ^= a >> 47
    b = _ch_u64((v ^ a) * mul)
    b ^= b >> 47
    return _ch_u64(b * mul)


def _ch_hashlen0to16(s: bytes, length: int) -> int:
    if length >= 8:
        mul = _ch_u64(_CH_K2 + length * 2)
        a = _ch_u64(_ch_fetch64(s, 0) + _CH_K2)
        b = _ch_fetch64(s, length - 8)
        c = _ch_u64(_ch_rotate(b, 37) * mul + a)
        d = _ch_u64((_ch_rotate(a, 25) + b) * mul)
        return _ch_hashlen16_mul(c, d, mul)
    if length >= 4:
        mul = _ch_u64(_CH_K2 + length * 2)
        a = _ch_fetch32(s, 0)
        return _ch_hashlen16_mul(_ch_u64(length + (a << 3)), _ch_fetch32(s, length - 4), mul)
    if length > 0:
        a = s[0]
        b = s[length >> 1]
        c = s[length - 1]
        y = _ch_u64(a + (b << 8))
        z = _ch_u64(length + (c << 2))
        return _ch_u64(_ch_shiftmix(_ch_u64(y * _CH_K2 ^ z * _CH_K0)) * _CH_K2)
    return _CH_K2


def _ch_hashlen17to32(s: bytes, length: int) -> int:
    mul = _ch_u64(_CH_K2 + length * 2)
    a = _ch_u64(_ch_fetch64(s, 0) * _CH_K1)
    b = _ch_fetch64(s, 8)
    c = _ch_u64(_ch_fetch64(s, length - 8) * mul)
    d = _ch_u64(_ch_fetch64(s, length - 16) * _CH_K2)
    return _ch_hashlen16_mul(
        _ch_u64(_ch_rotate(_ch_u64(a + b), 43) + _ch_rotate(c, 30) + d),
        _ch_u64(a + _ch_rotate(_ch_u64(b + _CH_K2), 18) + c),
        mul,
    )


def _ch_weak32(w: int, x: int, y: int, z: int, a: int, b: int) -> tuple:
    a = _ch_u64(a + w)
    b = _ch_rotate(_ch_u64(b + a + z), 21)
    c = a
    a = _ch_u64(a + x)
    a = _ch_u64(a + y)
    b = _ch_u64(b + _ch_rotate(a, 44))
    return _ch_u64(a + z), _ch_u64(b + c)


def _ch_weak32_s(s: bytes, off: int, a: int, b: int) -> tuple:
    return _ch_weak32(
        _ch_fetch64(s, off),
        _ch_fetch64(s, off + 8),
        _ch_fetch64(s, off + 16),
        _ch_fetch64(s, off + 24),
        a,
        b,
    )


def _ch_hashlen33to64(s: bytes, length: int) -> int:
    mul = _ch_u64(_CH_K2 + length * 2)
    a = _ch_u64(_ch_fetch64(s, 0) * _CH_K2)
    b = _ch_fetch64(s, 8)
    c = _ch_fetch64(s, length - 24)
    d = _ch_fetch64(s, length - 32)
    e = _ch_u64(_ch_fetch64(s, 16) * _CH_K2)
    f = _ch_u64(_ch_fetch64(s, 24) * 9)
    g = _ch_fetch64(s, length - 8)
    h = _ch_u64(_ch_fetch64(s, length - 16) * mul)
    u = _ch_u64(_ch_rotate(_ch_u64(a + g), 43) + _ch_u64((_ch_rotate(b, 30) + c) * 9))
    v = _ch_u64(((_ch_u64(a + g)) ^ d) + f + 1)
    w = _ch_u64(_ch_bswap64(_ch_u64((u + v) * mul)) + h)
    x = _ch_u64(_ch_rotate(_ch_u64(e + f), 42) + c)
    y = _ch_u64(_ch_u64(_ch_bswap64(_ch_u64((v + w) * mul)) + g) * mul)
    z = _ch_u64(e + f + c)
    a = _ch_u64(_ch_bswap64(_ch_u64((x + z) * mul + y)) + b)
    b = _ch_u64(_ch_shiftmix(_ch_u64((z + a) * mul + d + h)) * mul)
    return _ch_u64(b + x)


def city_hash64(data: bytes) -> int:
    """Return the 64-bit CityHash64 (v1.1) of ``data``.

    Matches Google CityHash64 / farmhash Fingerprint64 for the miner-type
    strings Bitmain stores in a single-BMU header (FileParser sub_12180).

    Example::

        >>> hex(city_hash64(b"Antminer S19 Pro"))
        '0xc14f7df2028d992b'
    """
    if isinstance(data, str):  # tolerate str for convenience
        data = data.encode("utf-8")
    length = len(data)
    if length <= 32:
        if length <= 16:
            return _ch_hashlen0to16(data, length)
        return _ch_hashlen17to32(data, length)
    if length <= 64:
        return _ch_hashlen33to64(data, length)

    # length > 64
    x = _ch_fetch64(data, length - 40)
    y = _ch_u64(_ch_fetch64(data, length - 16) + _ch_fetch64(data, length - 56))
    z = _ch_hashlen16(
        _ch_u64(_ch_fetch64(data, length - 48) + length),
        _ch_fetch64(data, length - 24),
    )
    v = _ch_weak32_s(data, length - 64, length, z)
    w = _ch_weak32_s(data, length - 32, _ch_u64(y + _CH_K1), x)
    x = _ch_u64(x * _CH_K1 + _ch_fetch64(data, 0))

    remaining = (length - 1) & ~63
    off = 0
    while True:
        x = _ch_u64(_ch_rotate(_ch_u64(x + y + v[0] + _ch_fetch64(data, off + 8)), 37) * _CH_K1)
        y = _ch_u64(_ch_rotate(_ch_u64(y + v[1] + _ch_fetch64(data, off + 48)), 42) * _CH_K1)
        x ^= w[1]
        y = _ch_u64(y + v[0] + _ch_fetch64(data, off + 40))
        z = _ch_u64(_ch_rotate(_ch_u64(z + w[0]), 33) * _CH_K1)
        v = _ch_weak32_s(data, off, _ch_u64(v[1] * _CH_K1), _ch_u64(x + w[0]))
        w = _ch_weak32_s(
            data, off + 32, _ch_u64(z + w[1]), _ch_u64(y + _ch_fetch64(data, off + 16))
        )
        z, x = x, z
        off += 64
        remaining -= 64
        if remaining == 0:
            break
    return _ch_hashlen16(
        _ch_u64(_ch_hashlen16(v[0], w[0]) + _ch_u64(_ch_shiftmix(y) * _CH_K1) + z),
        _ch_u64(_ch_hashlen16(v[1], w[1]) + x),
    )


# Per-partition descriptor field offsets (within a 0xAC-stride record):
_REC_FILENAME_OFFSET = 0x04
_REC_FILENAME_LEN = 64
_REC_VARIANT_OFFSET = 0x64
_REC_VARIANT_LEN = 32
_REC_HW_VERSION_OFFSET = 0x84
_REC_HW_VERSION_LEN = 32
_REC_BMU_OFFSET_OFFSET = 0xA4
_REC_PART_SIZE_OFFSET = 0xA8

# === Algorithm flag table (informational) ===========================
ALGORITHM_FLAGS = {
    "zynq7007": 0x0000FE01,
    "AMLCtrl": 0x00000201,
    "BBCtrl": 0x0000F601,
}


@dataclass(frozen=True)
class BmuGlobalHeader:
    """Decoded BMU global header (the first 64 bytes of the file)."""

    magic: int
    version: int
    header_len: int
    part_count: int
    reserved10: int
    data_start: int
    timestamp: int
    body_flags: int
    filename: str

    @classmethod
    def from_bytes(cls, buf: bytes) -> "BmuGlobalHeader":
        if len(buf) < 64:
            raise ValueError(f"BMU global header truncated: {len(buf)} < 64")
        magic, version, header_len, part_count, reserved10, data_start, timestamp = struct.unpack(
            "<IIIIIII", buf[0:28]
        )
        if magic != BMU_MAGIC:
            raise ValueError(f"BMU magic mismatch: got 0x{magic:08X}, expected 0x{BMU_MAGIC:08X}")
        body_flags = struct.unpack("<I", buf[36:40])[0]
        filename_raw = buf[40:54]
        filename = filename_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        return cls(
            magic=magic,
            version=version,
            header_len=header_len,
            part_count=part_count,
            reserved10=reserved10,
            data_start=data_start,
            timestamp=timestamp,
            body_flags=body_flags,
            filename=filename,
        )


@dataclass(frozen=True)
class BmuPartition:
    """One partition record from the BMU partition table."""

    index: int
    variant_name: str
    hw_version: str
    bmu_offset: int
    part_size: int
    filename: str
    is_signed: bool = False
    """True if the payload starts with the 0x2601 signed-partition magic."""
    signed_header: Optional["BmuSignedHeader"] = None


@dataclass(frozen=True)
class BmuSignedHeader:
    """Decoded 0x2601 signed-partition header (per dev-kit §4.4).

    The PEM RSA-2048 public key embedded here is the **per-payload
    verification key**. The Bitmain root pub key
    (:data:`dcent_toolbox.bmu.BITMAIN_ROOT_PUBKEY_PEM`) signs *this*
    PEM, and *this* PEM signs the encrypted payload that follows.
    """

    magic: int
    """Always 0x2601 if present."""
    aes_iv: bytes
    """8-byte AES IV/Nonce."""
    algorithm_flags: int
    """Variant-specific flags (see :data:`ALGORITHM_FLAGS`)."""
    reserved: bytes
    """8 bytes of reserved space (zeros in observed samples)."""
    trailer_marker: int
    """2-byte trailer marker, 0xC301 LE / 0x01C3 BE in observed samples."""
    embedded_pubkey_pem: bytes
    """PEM-encoded RSA-2048 public key (~450 bytes)."""

    # --- Corrected single-BMU field model (same bytes, right names) ---
    # The 0x2601 preamble IS the first bytes of an inner single-BMU
    # header. These fields decode the correct semantics; the legacy
    # ``aes_iv`` / ``algorithm_flags`` / ``trailer_marker`` fields above
    # are kept only for backward compatibility.
    miner_type_hash: int = 0
    """CityHash64 of the miner-type string (8B @2, decoded little-endian).
    These are the *same 8 bytes* as :attr:`aes_iv` — the legacy field
    mislabelled them as an AES IV."""
    content_bitmap: int = 0
    """Big-endian 16-bit bitmap of included components (@11). This region
    overlaps the legacy :attr:`algorithm_flags` slice."""
    firmware_version: str = ""
    """Firmware-version string (8B @13)."""
    pem_length: int = 0
    """Big-endian embedded-PEM length (@22). Same 2 bytes as the legacy
    :attr:`trailer_marker` (which read them little-endian)."""

    @classmethod
    def from_bytes(cls, buf: bytes) -> Optional["BmuSignedHeader"]:
        """Parse a signed-partition header from the start of a payload.

        Returns None if the payload does not start with the 0x2601 magic.
        """
        if len(buf) < 24:
            return None
        # Magic is documented as 0x2601 in big-endian byte order
        magic_be = struct.unpack(">H", buf[0:2])[0]
        if magic_be != SIGNED_PARTITION_MAGIC:
            return None
        aes_iv = bytes(buf[2:10])
        algorithm_flags = struct.unpack("<I", buf[10:14])[0]
        reserved = bytes(buf[14:22])
        trailer_marker = struct.unpack("<H", buf[22:24])[0]
        # Correctly-named single-BMU decode of the same header bytes.
        miner_type_hash = int.from_bytes(buf[2:10], "little")
        content_bitmap = struct.unpack(">H", buf[11:13])[0]
        firmware_version = bytes(buf[13:21]).split(b"\x00", 1)[0].decode("ascii", errors="replace")
        pem_length = struct.unpack(">H", buf[22:24])[0]
        # Embedded PEM begins at offset 24. Read up to SIGNED_HEADER_LEN.
        pem_window = bytes(buf[24:SIGNED_HEADER_LEN])
        end_marker = b"-----END PUBLIC KEY-----"
        if end_marker in pem_window:
            end_idx = pem_window.index(end_marker) + len(end_marker)
            # Some samples include a trailing newline.
            if end_idx < len(pem_window) and pem_window[end_idx : end_idx + 1] == b"\n":
                end_idx += 1
            embedded_pubkey_pem = pem_window[:end_idx]
        else:
            embedded_pubkey_pem = pem_window
        return cls(
            magic=magic_be,
            aes_iv=aes_iv,
            algorithm_flags=algorithm_flags,
            reserved=reserved,
            trailer_marker=trailer_marker,
            embedded_pubkey_pem=embedded_pubkey_pem,
            miner_type_hash=miner_type_hash,
            content_bitmap=content_bitmap,
            firmware_version=firmware_version,
            pem_length=pem_length,
        )


@dataclass
class BmuContainer:
    """Top-level decoded BMU container.

    Use :func:`parse_bmu` to construct this from a path; do not
    instantiate directly.
    """

    path: Path
    file_size: int
    header: BmuGlobalHeader
    partitions: List[BmuPartition] = field(default_factory=list)

    def signed_partitions(self) -> List[BmuPartition]:
        """Convenience: return only the partitions that carry a 0x2601
        signed-partition header."""
        return [p for p in self.partitions if p.is_signed]


def _decode_record(buf: bytes, index: int) -> BmuPartition:
    """Decode one partition record (172 bytes) into a :class:`BmuPartition`."""
    filename_len = buf[0]
    if filename_len > _REC_FILENAME_LEN:
        raise ValueError(
            f"BMU partition {index} filename length {filename_len} exceeds {_REC_FILENAME_LEN}"
        )
    filename_raw = buf[_REC_FILENAME_OFFSET : _REC_FILENAME_OFFSET + _REC_FILENAME_LEN]
    filename_raw = (
        filename_raw[:filename_len] if filename_len else filename_raw.split(b"\x00", 1)[0]
    )
    try:
        filename = filename_raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"BMU partition {index} filename is not UTF-8") from error
    variant_name = (
        buf[_REC_VARIANT_OFFSET : _REC_VARIANT_OFFSET + _REC_VARIANT_LEN]
        .split(b"\x00", 1)[0]
        .decode("ascii", errors="replace")
    )
    hw_version = (
        buf[_REC_HW_VERSION_OFFSET : _REC_HW_VERSION_OFFSET + _REC_HW_VERSION_LEN]
        .split(b"\x00", 1)[0]
        .decode("ascii", errors="replace")
    )
    bmu_offset = struct.unpack("<I", buf[_REC_BMU_OFFSET_OFFSET : _REC_BMU_OFFSET_OFFSET + 4])[0]
    part_size = struct.unpack("<I", buf[_REC_PART_SIZE_OFFSET : _REC_PART_SIZE_OFFSET + 4])[0]
    return BmuPartition(
        index=index,
        variant_name=variant_name,
        hw_version=hw_version,
        bmu_offset=bmu_offset,
        part_size=part_size,
        filename=filename,
    )


def parse_bmu(path: Path) -> BmuContainer:
    """Parse a BMU container at ``path`` and return a :class:`BmuContainer`.

    Raises:
        FileNotFoundError: if ``path`` doesn't exist.
        ValueError: if the BMU magic is wrong or the file is truncated.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"BMU file not found: {path}")

    file_size = path.stat().st_size
    # Only the 64-byte global header is read unconditionally; an empty
    # partition table (part_count=0) is valid at exactly 64 bytes.
    if file_size < 64:
        raise ValueError(f"BMU truncated: {file_size} bytes, need at least 64 for global header")

    with path.open("rb") as f:
        header_buf = f.read(64)
        header = BmuGlobalHeader.from_bytes(header_buf)

        # Partition table — validate that the declared entries fit before reading.
        if header.header_len < GLOBAL_HEADER_LEN_FIELD:
            raise ValueError(
                f"BMU header_len {header.header_len} is smaller than {GLOBAL_HEADER_LEN_FIELD}"
            )
        if header.header_len > file_size:
            raise ValueError(f"BMU header_len {header.header_len} exceeds file size {file_size}")
        table_offset = header.header_len
        f.seek(table_offset)
        pt_size = header.part_count * PARTITION_TABLE_STRIDE
        if header.part_count > 0:
            if header.reserved10 != PARTITION_TABLE_STRIDE:
                raise ValueError(
                    f"BMU partition stride {header.reserved10} does not equal "
                    f"{PARTITION_TABLE_STRIDE}"
                )
            pt_end = table_offset + pt_size
            if pt_end > file_size:
                raise ValueError(
                    f"BMU truncated: partition table end {pt_end} exceeds file size {file_size} "
                    f"(part_count={header.part_count})"
                )
            if header.data_start < pt_end or header.data_start > file_size:
                raise ValueError(
                    f"BMU data_start {header.data_start} does not follow table end "
                    f"{pt_end} within file size {file_size}"
                )
        pt_buf = f.read(pt_size)
        if len(pt_buf) < pt_size:
            raise ValueError(f"Partition table truncated: got {len(pt_buf)}, expected {pt_size}")

        partitions: List[BmuPartition] = []
        occupied_ranges: List[tuple[int, int, int]] = []
        for i in range(header.part_count):
            rec = pt_buf[i * PARTITION_TABLE_STRIDE : (i + 1) * PARTITION_TABLE_STRIDE]
            part = _decode_record(rec, i)
            if (part.bmu_offset == 0) != (part.part_size == 0):
                raise ValueError(
                    f"BMU partition {i} has inconsistent zero offset/size: "
                    f"offset={part.bmu_offset}, size={part.part_size}"
                )
            if part.part_size > 0:
                part_end = part.bmu_offset + part.part_size
                if part.bmu_offset < header.data_start or part_end > file_size:
                    raise ValueError(
                        f"BMU partition {i} range [{part.bmu_offset}, {part_end}) "
                        f"is outside data region [{header.data_start}, {file_size})"
                    )
                occupied_ranges.append((part.bmu_offset, part_end, i))
            # Probe the payload for 0x2601 magic.
            signed_header: Optional[BmuSignedHeader] = None
            is_signed = False
            if part.bmu_offset > 0 and part.part_size >= 24 and part.bmu_offset + 24 <= file_size:
                f.seek(part.bmu_offset)
                head = f.read(min(SIGNED_HEADER_LEN, part.part_size))
                if len(head) >= 2:
                    magic_be = struct.unpack(">H", head[0:2])[0]
                    if magic_be == SIGNED_PARTITION_MAGIC:
                        is_signed = True
                        signed_header = BmuSignedHeader.from_bytes(head)
            partitions.append(
                BmuPartition(
                    index=part.index,
                    variant_name=part.variant_name,
                    hw_version=part.hw_version,
                    bmu_offset=part.bmu_offset,
                    part_size=part.part_size,
                    filename=part.filename,
                    is_signed=is_signed,
                    signed_header=signed_header,
                )
            )

        ordered_ranges = sorted(occupied_ranges)
        for left, right in zip(ordered_ranges, ordered_ranges[1:]):
            if left[1] > right[0]:
                raise ValueError(
                    f"BMU partitions {left[2]} and {right[2]} overlap: "
                    f"[{left[0]}, {left[1]}) vs [{right[0]}, {right[1]})"
                )

    return BmuContainer(
        path=path,
        file_size=file_size,
        header=header,
        partitions=partitions,
    )


@dataclass(frozen=True)
class BmuFileDescriptor:
    """One component descriptor from a single-BMU header (5 bytes)."""

    index: int
    type_id: int
    name: str
    """Canonical filename from :data:`SINGLE_BMU_COMPONENT_NAMES` (or
    ``component_<type>`` for an unknown id)."""
    size: int
    """Component data size in bytes (big-endian in the header)."""
    data_offset: int
    """Absolute file offset where this component's data begins."""
    sig_offset: int
    """Absolute file offset where this component's 256-byte signature begins."""


@dataclass(frozen=True)
class BmuSingleHeader:
    """Decoded 2048-byte inner single-BMU header (magic ``0x26``).

    This is the container where the real firmware components and the
    RSA-2048 signature chain live (FileParser ``sub_12C40``). Layout per
    ``S21x_FIRMWARE_UPDATE_FLOW.md`` + the ``bmu.py`` behavioral oracle.
    """

    magic: int
    """Always ``0x26`` (decimal 38)."""
    miner_type_hash: int
    """CityHash64 of the miner-type string (8B @2, little-endian int)."""
    content_bitmap: int
    """Big-endian 16-bit bitmap of included components (@11)."""
    content_popcount: int
    """Number of set bits in :attr:`content_bitmap` — must equal
    :attr:`file_count`."""
    firmware_version: str
    """Firmware-version string (8B @13)."""
    pem_length: int
    """Big-endian embedded-PEM length (@22)."""
    miner_pem: bytes
    """Embedded RSA-2048 public key, PEM (``pem_length`` bytes @24)."""
    pem_signature: bytes
    """256-byte RSA signature over :attr:`miner_pem` by the generation
    root key (@1048)."""
    file_count: int
    """Component count (1B @1304)."""
    files: List[BmuFileDescriptor]
    """One descriptor per component, in order."""
    comment: str
    """Package comment (@1360)."""
    raw_header: bytes
    """The full 2048-byte header (needed for the master-signature hash)."""

    def expected_file_size(self) -> int:
        """Total file size implied by the header.

        ``(file_count + 9) * 256`` (2048-byte header + 256-byte master
        signature + one 256-byte signature per component) plus the sum of
        all component data sizes — the exact formula FileParser checks.
        """
        return (self.file_count + 9) * 256 + sum(f.size for f in self.files)

    @classmethod
    def from_bytes(cls, buf: bytes) -> "BmuSingleHeader":
        """Decode a 2048-byte single-BMU header.

        Raises:
            ValueError: if ``buf`` is shorter than 2048 bytes, the magic
                byte is not ``0x26``, or the component descriptors are
                internally inconsistent.
        """
        if len(buf) < SINGLE_BMU_HEADER_LEN:
            raise ValueError(f"single-BMU header truncated: {len(buf)} < {SINGLE_BMU_HEADER_LEN}")
        magic = buf[0]
        if magic != SINGLE_BMU_MAGIC:
            raise ValueError(
                f"single-BMU magic mismatch: got 0x{magic:02X}, expected 0x{SINGLE_BMU_MAGIC:02X}"
            )
        miner_type_hash = int.from_bytes(buf[2:10], "little")
        content_bitmap = struct.unpack(
            ">H", buf[_SB_CONTENT_BITMAP_OFF : _SB_CONTENT_BITMAP_OFF + 2]
        )[0]
        content_popcount = bin(content_bitmap).count("1")
        firmware_version = (
            bytes(buf[_SB_FW_VERSION_OFF : _SB_FW_VERSION_OFF + _SB_FW_VERSION_LEN])
            .split(b"\x00", 1)[0]
            .decode("ascii", errors="replace")
        )
        pem_length = struct.unpack(">H", buf[_SB_PEM_LENGTH_OFF : _SB_PEM_LENGTH_OFF + 2])[0]
        if pem_length > _SB_MINER_PEM_MAX:
            raise ValueError(f"single-BMU pem_length {pem_length} exceeds {_SB_MINER_PEM_MAX}")
        miner_pem = bytes(buf[_SB_MINER_PEM_OFF : _SB_MINER_PEM_OFF + pem_length])
        pem_signature = bytes(buf[_SB_PEM_SIG_OFF : _SB_PEM_SIG_OFF + _SB_PEM_SIG_LEN])
        file_count = buf[_SB_FILE_COUNT_OFF]
        if file_count > _SB_MAX_FILES:
            raise ValueError(f"single-BMU file_count {file_count} exceeds max {_SB_MAX_FILES}")

        # First pass: type + size. Data starts right after the 2048 header;
        # each component's data is laid out contiguously, then all the
        # 256-byte per-component signatures, then the trailing master sig.
        sizes: List[int] = []
        type_ids: List[int] = []
        for i in range(file_count):
            base = _SB_FILE_DESC_OFF + i * _SB_FILE_DESC_STRIDE
            type_ids.append(buf[base])
            sizes.append(struct.unpack(">I", buf[base + 1 : base + 5])[0])

        files: List[BmuFileDescriptor] = []
        data_cursor = SINGLE_BMU_HEADER_LEN
        sig_base = SINGLE_BMU_HEADER_LEN + sum(sizes)
        for i in range(file_count):
            files.append(
                BmuFileDescriptor(
                    index=i,
                    type_id=type_ids[i],
                    name=SINGLE_BMU_COMPONENT_NAMES.get(type_ids[i], f"component_{type_ids[i]}"),
                    size=sizes[i],
                    data_offset=data_cursor,
                    sig_offset=sig_base + i * _SB_PEM_SIG_LEN,
                )
            )
            data_cursor += sizes[i]

        comment = (
            bytes(buf[_SB_COMMENT_OFF : _SB_COMMENT_OFF + _SB_COMMENT_LEN])
            .split(b"\x00", 1)[0]
            .decode("ascii", errors="replace")
        )
        return cls(
            magic=magic,
            miner_type_hash=miner_type_hash,
            content_bitmap=content_bitmap,
            content_popcount=content_popcount,
            firmware_version=firmware_version,
            pem_length=pem_length,
            miner_pem=miner_pem,
            pem_signature=pem_signature,
            file_count=file_count,
            files=files,
            comment=comment,
            raw_header=bytes(buf[:SINGLE_BMU_HEADER_LEN]),
        )


@dataclass
class BmuSingleContainer:
    """Top-level decoded inner single-BMU (magic ``0x26``).

    Use :func:`parse_single_bmu` to construct this from a path.
    """

    path: Path
    file_size: int
    header: BmuSingleHeader

    def size_matches(self) -> bool:
        """True if the on-disk size equals the header's implied size."""
        return self.file_size == self.header.expected_file_size()

    def file_count_matches(self) -> bool:
        """True if the content-bitmap popcount equals the file count."""
        return self.header.content_popcount == self.header.file_count


def is_single_bmu(path: Path) -> bool:
    """Return True if ``path`` looks like an inner single BMU (magic 0x26)."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size < SINGLE_BMU_HEADER_LEN:
        return False
    with path.open("rb") as f:
        return f.read(1) == bytes([SINGLE_BMU_MAGIC])


def parse_single_bmu(path: Path) -> BmuSingleContainer:
    """Parse an inner single-BMU file (magic ``0x26``) and return a
    :class:`BmuSingleContainer`.

    Raises:
        FileNotFoundError: if ``path`` doesn't exist.
        ValueError: if the file is smaller than the 2048-byte header, the
            magic byte is wrong, or the header is internally inconsistent.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"single-BMU file not found: {path}")
    file_size = path.stat().st_size
    if file_size < SINGLE_BMU_HEADER_LEN:
        raise ValueError(
            f"single-BMU truncated: {file_size} bytes, need at least "
            f"{SINGLE_BMU_HEADER_LEN} for the header"
        )
    with path.open("rb") as f:
        header_buf = f.read(SINGLE_BMU_HEADER_LEN)
    header = BmuSingleHeader.from_bytes(header_buf)
    return BmuSingleContainer(path=path, file_size=file_size, header=header)


def extract_bmu(path: Path, output_dir: Path) -> List[Path]:
    """Extract each partition to ``output_dir/<variant_name>.bin``.

    Returns the list of files written, in partition order.

    The full payload (signed-partition header + encrypted body) is
    written verbatim — this module does NOT decrypt encrypted payloads.
    """
    container = parse_bmu(path)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    used_names: dict[str, int] = {}
    with Path(path).open("rb") as f:
        for part in container.partitions:
            if part.bmu_offset == 0 or part.part_size == 0:
                # Skip empty / zero-length records (some BMU samples have
                # placeholder rows trailing the real partitions).
                continue
            base_name = part.variant_name or f"partition_{part.index:02d}"
            # Sanitize for filesystem: keep only ASCII alnum, dash, underscore.
            base_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in base_name)
            # De-dupe (multiple partitions can share variant_name on
            # observed samples — e.g. AMLCtrl_BHB42XXX A/B copies).
            seq = used_names.get(base_name, 0)
            used_names[base_name] = seq + 1
            if seq > 0:
                base_name = f"{base_name}.{seq:02d}"
            out_path = output_dir / f"{base_name}.bin"

            f.seek(part.bmu_offset)
            remaining = part.part_size
            with out_path.open("wb") as o:
                while remaining > 0:
                    chunk = f.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    o.write(chunk)
                    remaining -= len(chunk)
            written.append(out_path)
    return written
