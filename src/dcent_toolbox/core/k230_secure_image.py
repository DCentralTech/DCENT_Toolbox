# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K230 boot-image containers — the public hash wrapper and the AUP v2 blob.

Two container layers appear on the K230 Avalon home line (Nano 3 / Nano 3S),
both decoded from D-Central's 2026-08 firmware RE (internal record
research/avalon/K230_SECURE_IMAGE_RE.md):

``K230`` boot images (uboot / rtt / linux in the Udisk AUP, and the four
slots of the Nano 3 recovery master image) follow the grammar of Canaan's
public k230 SDK image generator:

* 0x000 ``K230`` magic;
* 0x004 data length (little-endian i32);
* 0x008 encryption type: 0 = SHA-256 hash, 1 = SM4-CBC + SM2,
  2 = AES-GCM + RSA-2048;
* 0x00C 516-byte stage header — hash (type 0): SHA-256 + zero padding;
  RSA (type 2): modulus[256] + exponent[4] + signature[256];
* 0x210 payload.

The type-0 U-Boot and Linux payloads used by the miner line are not wrapped
in a second encryption layer. They begin with the SDK's four-byte version
prefix followed by a standard 64-byte legacy U-Boot ``uImage`` header. The
bytes ``27 05 19 56`` at payload offset four are the big-endian uImage magic
``0x27051956``; interpreting those bytes as a little-endian integer produces
``0x56190527`` and was the source of an earlier false encryption finding.

``AUP format`` v2 (the ``asic_miner_e`` RT blob decrypted at boot by the
stock ``rtt_decrypt`` loader):

* 0x000 ``AUP format\\0`` magic;
* 0x010 version (LE u32, observed 2);
* 0x014 payload length (LE u32);
* 0x018 item name (16-byte string, ``miner``);
* 0x058 CRC32 of the encrypted payload;
* 0x05C ``swtype`` (32-byte string, e.g. ``N_MM1v1_X1``);
* 0x07C ``hwtype`` (32-byte string, e.g. ``MM319``);
* 0x09C AES-GCM tag (16 bytes);
* 0x0AC AES-GCM nonce (12 bytes);
* 0x0B8 CRC32 of the 0xB8-byte header;
* 0x0BC AES-GCM ciphertext of the RT-core executable.

Both CRC32s are plain ``zlib.crc32`` (reflected, init/xor 0xFFFFFFFF).
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional

K230_MAGIC = b"K230"
K230_STAGE_HEADER_SIZE = 516
K230_DATA_OFFSET = 0x210

K230_ENC_HASH = 0
K230_ENC_SM4_SM2 = 1
K230_ENC_AES_RSA = 2
K230_ENC_NAMES = {
    K230_ENC_HASH: "sha256",
    K230_ENC_SM4_SM2: "sm4-cbc+sm2",
    K230_ENC_AES_RSA: "aes-gcm+rsa2048",
}

K230_VERSION_PREFIX_SIZE = 4
UIMAGE_HEADER_OFFSET = K230_VERSION_PREFIX_SIZE
UIMAGE_HEADER_SIZE = 64
UIMAGE_DATA_OFFSET = UIMAGE_HEADER_OFFSET + UIMAGE_HEADER_SIZE
UIMAGE_MAGIC = 0x27051956

AUP2_MAGIC = b"AUP format\x00"
AUP2_HEADER_SIZE = 0xB8
AUP2_DATA_OFFSET = 0xBC
AUP2_NAME_OFFSET = 0x18
AUP2_NAME_SIZE = 16
AUP2_PAYLOAD_CRC_OFFSET = 0x58
AUP2_SWTYPE_OFFSET = 0x5C
AUP2_HWTYPE_OFFSET = 0x7C
AUP2_TYPE_STRING_SIZE = 0x20
AUP2_TAG_OFFSET = 0x9C
AUP2_NONCE_OFFSET = 0xAC
AUP2_NONCE_SIZE = 12
AUP2_TAG_SIZE = 16
AUP2_HEADER_CRC_OFFSET = 0xB8


class K230SecureImageError(ValueError):
    """A K230 boot image or AUP v2 container failed validation."""


def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


@dataclass
class K230UImageHeader:
    """SDK version prefix plus a legacy U-Boot uImage header."""

    version: int
    magic: int
    header_crc32: int
    timestamp: int
    data_size: int
    load_address: int
    entry_point: int
    data_crc32: int
    os: int
    architecture: int
    image_type: int
    compression: int
    name: str
    header_offset: int = UIMAGE_HEADER_OFFSET
    data_offset: int = UIMAGE_DATA_OFFSET

    def verify(self, payload: bytes) -> None:
        """Verify the legacy uImage header and data CRCs."""
        if self.magic != UIMAGE_MAGIC:
            raise K230SecureImageError(f"bad uImage magic {self.magic:#010x}")
        if self.data_offset + self.data_size > len(payload):
            raise K230SecureImageError(
                f"uImage data length {self.data_size} overruns payload"
            )

        header = bytearray(
            payload[self.header_offset : self.header_offset + UIMAGE_HEADER_SIZE]
        )
        struct.pack_into(">I", header, 4, 0)
        calc_header = zlib.crc32(header) & 0xFFFFFFFF
        if calc_header != self.header_crc32:
            raise K230SecureImageError(
                f"uImage header CRC32 mismatch: {self.header_crc32:#010x} "
                f"!= {calc_header:#010x}"
            )

        data = payload[self.data_offset : self.data_offset + self.data_size]
        calc_data = zlib.crc32(data) & 0xFFFFFFFF
        if calc_data != self.data_crc32:
            raise K230SecureImageError(
                f"uImage data CRC32 mismatch: {self.data_crc32:#010x} "
                f"!= {calc_data:#010x}"
            )


@dataclass
class K230SecureImage:
    """Parsed ``K230`` boot image (public SDK grammar)."""

    data: bytes
    data_len: int
    enc_type: int
    header_sha256: Optional[bytes]
    rsa_modulus: Optional[bytes] = None
    rsa_exponent: Optional[int] = None
    rsa_signature: Optional[bytes] = None
    uimage: Optional[K230UImageHeader] = None

    @property
    def enc_name(self) -> str:
        return K230_ENC_NAMES.get(self.enc_type, f"unknown({self.enc_type})")

    @property
    def payload(self) -> bytes:
        """Payload exactly as shipped (ciphertext for encrypted types)."""
        return self.data[K230_DATA_OFFSET : K230_DATA_OFFSET + self.data_len]

    def verify(self) -> None:
        """Validate structure; for hash images verify the SHA-256 too."""
        if len(self.data) < K230_DATA_OFFSET:
            raise K230SecureImageError("image shorter than the fixed header")
        if K230_DATA_OFFSET + self.data_len > len(self.data):
            raise K230SecureImageError(
                f"data length {self.data_len} overruns image "
                f"({len(self.data) - K230_DATA_OFFSET} available)"
            )
        if self.enc_type == K230_ENC_HASH:
            import hashlib

            if self.header_sha256 is None:
                raise K230SecureImageError("hash image without SHA-256 header")
            pad = self.data[0x2C:K230_DATA_OFFSET]
            if pad.strip(b"\x00"):
                raise K230SecureImageError("hash image padding is not zero")
            calc = hashlib.sha256(self.payload).digest()
            if calc != self.header_sha256:
                raise K230SecureImageError(
                    f"SHA-256 mismatch: header {self.header_sha256.hex()} != {calc.hex()}"
                )
        if self.uimage is not None:
            self.uimage.verify(self.payload)


def parse_k230_secure_image(data: bytes) -> K230SecureImage:
    """Parse and structurally validate a ``K230`` boot image."""
    if len(data) < 0x10:
        raise K230SecureImageError("truncated K230 image")
    if data[:4] != K230_MAGIC:
        raise K230SecureImageError(f"bad magic {data[:4]!r}")
    data_len, enc_type = struct.unpack_from("<ii", data, 4)
    if data_len < 0:
        raise K230SecureImageError(f"negative data length {data_len}")
    img = K230SecureImage(data=data, data_len=data_len, enc_type=enc_type, header_sha256=None)
    if enc_type == K230_ENC_HASH:
        img.header_sha256 = data[0x0C:0x2C]
    elif enc_type == K230_ENC_AES_RSA:
        img.rsa_modulus = data[0x0C:0x10C]
        img.rsa_exponent = struct.unpack_from("<i", data, 0x10C)[0]
        img.rsa_signature = data[0x110:K230_DATA_OFFSET]
    else:
        raise K230SecureImageError(f"unsupported encryption type {enc_type}")
    payload = data[K230_DATA_OFFSET : K230_DATA_OFFSET + data_len]
    if (
        len(payload) >= UIMAGE_DATA_OFFSET
        and struct.unpack_from("<I", payload, 0)[0] == 0
        and struct.unpack_from(">I", payload, UIMAGE_HEADER_OFFSET)[0]
        == UIMAGE_MAGIC
    ):
        (
            magic,
            header_crc32,
            timestamp,
            uimage_data_size,
            load_address,
            entry_point,
            data_crc32,
            os_id,
            architecture,
            image_type,
            compression,
            raw_name,
        ) = struct.unpack_from(">7I4B32s", payload, UIMAGE_HEADER_OFFSET)
        img.uimage = K230UImageHeader(
            version=0,
            magic=magic,
            header_crc32=header_crc32,
            timestamp=timestamp,
            data_size=uimage_data_size,
            load_address=load_address,
            entry_point=entry_point,
            data_crc32=data_crc32,
            os=os_id,
            architecture=architecture,
            image_type=image_type,
            compression=compression,
            name=_cstr(raw_name),
        )
    return img


def parse_legacy_multi_components(data: bytes) -> tuple[bytes, ...]:
    """Extract components from the bounded legacy uImage multi-image data."""
    lengths: list[int] = []
    cursor = 0
    for _ in range(16):
        if cursor + 4 > len(data):
            raise K230SecureImageError("legacy multi-image length table is truncated")
        length = struct.unpack_from(">I", data, cursor)[0]
        cursor += 4
        if length == 0:
            break
        lengths.append(length)
    else:
        raise K230SecureImageError("legacy multi-image has more than 16 components")
    if not lengths:
        raise K230SecureImageError("legacy multi-image has no components")

    components: list[bytes] = []
    for length in lengths:
        end = cursor + length
        if end > len(data):
            raise K230SecureImageError("legacy multi-image component overruns data")
        components.append(data[cursor:end])
        cursor = (end + 3) & ~3
    if any(data[cursor:]):
        raise K230SecureImageError("legacy multi-image has nonzero trailing bytes")
    return tuple(components)


@dataclass
class Aup2Container:
    """Parsed ``AUP format`` v2 blob (encrypted RT executable)."""

    data: bytes
    version: int
    payload_len: int
    name: str
    payload_crc32: int
    swtype: str
    hwtype: str
    tag: bytes
    nonce: bytes
    header_crc32: int

    @property
    def payload(self) -> bytes:
        return self.data[AUP2_DATA_OFFSET : AUP2_DATA_OFFSET + self.payload_len]

    def verify(self) -> None:
        """Verify both CRC32s (header and payload)."""
        header = self.data[:AUP2_HEADER_SIZE]
        calc_header = zlib.crc32(header) & 0xFFFFFFFF
        if calc_header != self.header_crc32:
            raise K230SecureImageError(
                f"header CRC32 mismatch: {self.header_crc32:#010x} != {calc_header:#010x}"
            )
        payload = self.payload
        calc_payload = zlib.crc32(payload) & 0xFFFFFFFF
        if calc_payload != self.payload_crc32:
            raise K230SecureImageError(
                f"payload CRC32 mismatch: {self.payload_crc32:#010x} != {calc_payload:#010x}"
            )
        if AUP2_DATA_OFFSET + self.payload_len > len(self.data):
            raise K230SecureImageError("payload length overruns file")


def parse_aup2(data: bytes) -> Aup2Container:
    """Parse an ``AUP format`` v2 container without decrypting it."""
    if len(data) < AUP2_DATA_OFFSET + 4:
        raise K230SecureImageError("truncated AUP v2 container")
    if data[: len(AUP2_MAGIC)] != AUP2_MAGIC:
        raise K230SecureImageError(f"bad magic {data[:10]!r}")
    version, payload_len = struct.unpack_from("<II", data, 0x10)
    if version != 2:
        raise K230SecureImageError(f"unsupported AUP version {version}")
    (payload_crc,) = struct.unpack_from("<I", data, AUP2_PAYLOAD_CRC_OFFSET)
    (header_crc,) = struct.unpack_from("<I", data, AUP2_HEADER_CRC_OFFSET)
    return Aup2Container(
        data=data,
        version=version,
        payload_len=payload_len,
        name=_cstr(data[AUP2_NAME_OFFSET : AUP2_NAME_OFFSET + AUP2_NAME_SIZE]),
        payload_crc32=payload_crc,
        swtype=_cstr(data[AUP2_SWTYPE_OFFSET : AUP2_SWTYPE_OFFSET + AUP2_TYPE_STRING_SIZE]),
        hwtype=_cstr(data[AUP2_HWTYPE_OFFSET : AUP2_HWTYPE_OFFSET + AUP2_TYPE_STRING_SIZE]),
        tag=data[AUP2_TAG_OFFSET : AUP2_TAG_OFFSET + AUP2_TAG_SIZE],
        nonce=data[AUP2_NONCE_OFFSET : AUP2_NONCE_OFFSET + AUP2_NONCE_SIZE],
        header_crc32=header_crc,
    )
