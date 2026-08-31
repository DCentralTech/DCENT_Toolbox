# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the K230 boot-image and AUP v2 container parsers."""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from dcent_toolbox.core.k230_secure_image import (
    AUP2_DATA_OFFSET,
    AUP2_HEADER_SIZE,
    K230_ENC_AES_RSA,
    K230_ENC_HASH,
    K230SecureImageError,
    UIMAGE_MAGIC,
    parse_aup2,
    parse_k230_secure_image,
)


def build_k230_hash_image(body: bytes) -> bytes:
    header = bytearray(0x210)
    header[0:4] = b"K230"
    struct.pack_into("<ii", header, 4, len(body), K230_ENC_HASH)
    header[0x0C:0x2C] = hashlib.sha256(body).digest()
    return bytes(header) + body


def build_uimage_body(data: bytes, timestamp: int = 0x69CDE23E) -> bytes:
    header = bytearray(64)
    struct.pack_into(
        ">7I4B32s",
        header,
        0,
        UIMAGE_MAGIC,
        0,
        timestamp,
        len(data),
        0x08000000,
        0x08000000,
        zlib.crc32(data) & 0xFFFFFFFF,
        5,
        26,
        5,
        1,
        b"linux".ljust(32, b"\x00"),
    )
    struct.pack_into(">I", header, 4, zlib.crc32(header) & 0xFFFFFFFF)
    return struct.pack("<I", 0) + bytes(header) + data


class TestK230SecureImage:
    def test_hash_image_roundtrip(self):
        body = b"plain boot payload" * 64
        img = parse_k230_secure_image(build_k230_hash_image(body))
        assert img.enc_type == K230_ENC_HASH
        assert img.enc_name == "sha256"
        assert img.data_len == len(body)
        assert img.payload == body
        assert img.uimage is None
        img.verify()

    def test_hash_image_sha_mismatch(self):
        blob = bytearray(build_k230_hash_image(b"x" * 1024))
        blob[0x0C] ^= 0xFF
        img = parse_k230_secure_image(bytes(blob))
        with pytest.raises(K230SecureImageError, match="SHA-256 mismatch"):
            img.verify()

    def test_hash_image_dirty_padding(self):
        blob = bytearray(build_k230_hash_image(b"y" * 512))
        blob[0x100] = 0x42
        img = parse_k230_secure_image(bytes(blob))
        with pytest.raises(K230SecureImageError, match="padding"):
            img.verify()

    def test_bad_magic(self):
        with pytest.raises(K230SecureImageError, match="bad magic"):
            parse_k230_secure_image(b"K231" + b"\x00" * 0x100)

    def test_length_overrun(self):
        blob = bytearray(build_k230_hash_image(b"z" * 32))
        struct.pack_into("<i", blob, 4, 10_000_000)
        img = parse_k230_secure_image(bytes(blob))
        with pytest.raises(K230SecureImageError, match="overruns"):
            img.verify()

    def test_rsa_header_fields(self):
        header = bytearray(0x210)
        header[0:4] = b"K230"
        struct.pack_into("<ii", header, 4, 0x100, K230_ENC_AES_RSA)
        header[0x0C:0x10C] = bytes(range(256))
        struct.pack_into("<i", header, 0x10C, 0x260445)
        header[0x110:0x210] = bytes(range(255, -1, -1))
        img = parse_k230_secure_image(bytes(header) + b"\xAA" * 0x100)
        assert img.enc_name == "aes-gcm+rsa2048"
        assert img.rsa_modulus == bytes(range(256))
        assert img.rsa_exponent == 0x260445
        assert img.rsa_signature == bytes(range(255, -1, -1))

    def test_unsupported_enc_type(self):
        header = bytearray(0x20)
        header[0:4] = b"K230"
        struct.pack_into("<ii", header, 4, 4, 7)
        with pytest.raises(K230SecureImageError, match="unsupported encryption type"):
            parse_k230_secure_image(bytes(header))

    def test_legacy_uimage_detected_and_verified(self):
        body = bytes((i * 7 + 3) % 256 for i in range(0x200))
        img = parse_k230_secure_image(build_k230_hash_image(build_uimage_body(body)))
        assert img.uimage is not None
        assert img.uimage.magic == UIMAGE_MAGIC
        assert img.uimage.timestamp == 0x69CDE23E
        assert img.uimage.data_size == len(body)
        assert img.uimage.name == "linux"
        assert img.payload[img.uimage.data_offset :] == body
        img.verify()

    def test_uimage_data_crc_mismatch(self):
        blob = bytearray(build_k230_hash_image(build_uimage_body(b"x" * 128)))
        blob[-1] ^= 1
        # Keep the outer K230 hash valid so the failure is specifically the
        # standard uImage data CRC, not the outer SHA-256.
        blob[0x0C:0x2C] = hashlib.sha256(blob[0x210:]).digest()
        img = parse_k230_secure_image(bytes(blob))
        with pytest.raises(K230SecureImageError, match="uImage data CRC32"):
            img.verify()

    def test_no_uimage_for_plain_body(self):
        img = parse_k230_secure_image(build_k230_hash_image(b"\x00" * 0x40))
        assert img.uimage is None


def build_aup2(payload: bytes, name: bytes = b"miner") -> bytes:
    header = bytearray(AUP2_HEADER_SIZE + 4)
    header[0:11] = b"AUP format\x00"
    struct.pack_into("<II", header, 0x10, 2, len(payload))
    header[0x18 : 0x18 + len(name)] = name
    struct.pack_into("<I", header, 0x58, zlib.crc32(payload) & 0xFFFFFFFF)
    header[0x5C:0x5C + 10] = b"N_MM1v1_X1"
    header[0x7C:0x7C + 5] = b"MM319"
    header[0x9C:0xAC] = bytes(range(16))
    header[0xAC:0xB8] = bytes(range(12))
    struct.pack_into("<I", header, 0xB8, zlib.crc32(bytes(header[:AUP2_HEADER_SIZE])) & 0xFFFFFFFF)
    return bytes(header) + payload


class TestAup2Container:
    def test_roundtrip_and_verify(self):
        payload = bytes((i * 13 + 5) % 256 for i in range(0x400))
        c = parse_aup2(build_aup2(payload))
        assert c.version == 2
        assert c.payload_len == len(payload)
        assert c.name == "miner"
        assert c.swtype == "N_MM1v1_X1"
        assert c.hwtype == "MM319"
        assert c.tag == bytes(range(16))
        assert c.nonce == bytes(range(12))
        assert c.payload == payload
        c.verify()

    def test_header_crc_mismatch(self):
        blob = bytearray(build_aup2(b"q" * 256))
        blob[0x40] ^= 1  # untouched-by-builder field, breaks the stored CRC
        c = parse_aup2(bytes(blob))
        with pytest.raises(K230SecureImageError, match="header CRC32"):
            c.verify()

    def test_payload_crc_mismatch(self):
        payload = bytearray(b"r" * 300)
        blob = bytearray(build_aup2(bytes(payload)))
        payload[0] ^= 1
        blob[AUP2_DATA_OFFSET] = payload[0]
        c = parse_aup2(bytes(blob))
        with pytest.raises(K230SecureImageError, match="payload CRC32"):
            c.verify()

    def test_wrong_version(self):
        blob = bytearray(build_aup2(b"s" * 64))
        struct.pack_into("<I", blob, 0x10, 3)
        with pytest.raises(K230SecureImageError, match="unsupported AUP version"):
            parse_aup2(bytes(blob))

    def test_bad_magic(self):
        blob = b"AUP formbt\x00" + b"\x00" * (AUP2_DATA_OFFSET - 10 + 16)
        with pytest.raises(K230SecureImageError, match="bad magic"):
            parse_aup2(blob)

    def test_truncated(self):
        with pytest.raises(K230SecureImageError, match="truncated"):
            parse_aup2(b"AUP format\x00" + b"\x00" * 16)
