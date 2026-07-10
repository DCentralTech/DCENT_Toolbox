"""Tests for S21 BMU AMLSECU! container parser (W15.E4).

Synthetic-fixture tests — we build a fake AMLSECU! container in-memory
and verify the parser handles it correctly + rejects malformed inputs.
No live device contact, no on-disk fixtures required.

Decryption tests use the cryptography library's RSA-OAEP + AES-CBC
roundtrip with a freshly-generated RSA-2048 keypair (synthetic).
"""

from __future__ import annotations

import os
import struct

import pytest

from dcent_toolbox.bmu.decrypt_s21 import (
    AMLSECU_HEADER_SIZE,
    AMLSECU_MAGIC,
    AMLSECU_VALID_RSA_WRAP_SIZES,
    AmlsecuContainer,
    AmlsecuParseError,
    decrypt_amlsecu_with_key,
    extract_payload_section,
    extract_rsa_wrap_section,
    parse_amlsecu,
)


# ============================================================================
# Synthetic fixture builder
# ============================================================================

def _build_amlsecu_blob(
    *,
    magic: bytes = AMLSECU_MAGIC,
    version: int = 0x00000001,
    header_size: int = AMLSECU_HEADER_SIZE,
    rsa_wrap_size: int = 256,
    payload_size: int = 4096,
    aes_iv: bytes | None = None,
    flags: int = 0,
    trailer: bytes = b"\x00" * 8,
    rsa_wrap_payload: bytes | None = None,
    aes_payload_ct: bytes | None = None,
    extra_tail: bytes = b"",
    rsa_wrap_offset: int | None = None,
    payload_offset: int | None = None,
) -> bytes:
    """Build a synthetic AMLSECU! container.

    Default layout: header(0x40) | rsa_wrap(rsa_wrap_size) |
    payload(payload_size) | extra_tail.
    """
    if aes_iv is None:
        aes_iv = b"\x10" * 16
    if rsa_wrap_offset is None:
        rsa_wrap_offset = header_size
    if payload_offset is None:
        payload_offset = rsa_wrap_offset + rsa_wrap_size
    if rsa_wrap_payload is None:
        rsa_wrap_payload = b"\xAB" * rsa_wrap_size
    if aes_payload_ct is None:
        aes_payload_ct = b"\xCD" * payload_size

    header = bytearray(AMLSECU_HEADER_SIZE)
    header[0x00:0x08] = magic
    struct.pack_into("<I", header, 0x08, version)
    struct.pack_into("<I", header, 0x0C, header_size)
    struct.pack_into("<I", header, 0x10, rsa_wrap_offset)
    struct.pack_into("<I", header, 0x14, rsa_wrap_size)
    struct.pack_into("<I", header, 0x18, payload_offset)
    struct.pack_into("<I", header, 0x1C, payload_size)
    header[0x20:0x30] = aes_iv[:16]
    struct.pack_into("<Q", header, 0x30, flags)
    header[0x38:0x40] = trailer[:8].ljust(8, b"\x00")

    end_size = max(
        rsa_wrap_offset + rsa_wrap_size,
        payload_offset + payload_size,
    )
    blob = bytearray(end_size)
    blob[0:AMLSECU_HEADER_SIZE] = header
    # If header_size > AMLSECU_HEADER_SIZE caller is responsible for any extra
    # bytes between AMLSECU_HEADER_SIZE and header_size; we leave them zero.
    blob[rsa_wrap_offset:rsa_wrap_offset + rsa_wrap_size] = rsa_wrap_payload
    blob[payload_offset:payload_offset + payload_size] = aes_payload_ct
    return bytes(blob) + extra_tail


# ============================================================================
# Happy-path parser tests
# ============================================================================

def test_parse_minimal_valid_container():
    blob = _build_amlsecu_blob()
    c = parse_amlsecu(blob)
    assert isinstance(c, AmlsecuContainer)
    assert c.magic == AMLSECU_MAGIC
    assert c.version == 1
    assert c.header_size == AMLSECU_HEADER_SIZE
    assert c.rsa_wrap_size == 256
    assert c.rsa_key_bits() == 2048
    assert c.payload_size == 4096
    assert len(c.aes_iv) == 16
    assert c.flags == 0


def test_parse_accepts_rsa_3072_wrap():
    blob = _build_amlsecu_blob(rsa_wrap_size=384)
    c = parse_amlsecu(blob)
    assert c.rsa_wrap_size == 384
    assert c.rsa_key_bits() == 3072


def test_parse_accepts_rsa_4096_wrap():
    blob = _build_amlsecu_blob(rsa_wrap_size=512)
    c = parse_amlsecu(blob)
    assert c.rsa_wrap_size == 512
    assert c.rsa_key_bits() == 4096


def test_parse_records_aes_iv_bytes():
    iv = bytes(range(16))
    blob = _build_amlsecu_blob(aes_iv=iv)
    c = parse_amlsecu(blob)
    assert c.aes_iv == iv


def test_parse_records_offset_and_size_fields():
    blob = _build_amlsecu_blob(rsa_wrap_size=256, payload_size=2048)
    c = parse_amlsecu(blob)
    assert c.rsa_wrap_offset == AMLSECU_HEADER_SIZE
    assert c.payload_offset == AMLSECU_HEADER_SIZE + 256
    assert c.payload_size == 2048


# ============================================================================
# Negative / error-path parser tests
# ============================================================================

def test_parse_rejects_non_bytes_input():
    with pytest.raises(AmlsecuParseError, match="bytes-like"):
        parse_amlsecu("not bytes")  # type: ignore[arg-type]


def test_parse_rejects_truncated_blob():
    with pytest.raises(AmlsecuParseError, match="truncated"):
        parse_amlsecu(b"\x00" * (AMLSECU_HEADER_SIZE - 1))


def test_parse_rejects_wrong_magic():
    blob = _build_amlsecu_blob(magic=b"NOTSECU!")
    with pytest.raises(AmlsecuParseError, match="magic mismatch"):
        parse_amlsecu(blob)


def test_parse_rejects_invalid_rsa_wrap_size():
    # 128 bytes = RSA-1024, not in valid set.
    blob = _build_amlsecu_blob(rsa_wrap_size=128)
    with pytest.raises(AmlsecuParseError, match="rsa_wrap_size"):
        parse_amlsecu(blob)


def test_parse_rejects_zero_payload_size():
    blob = _build_amlsecu_blob(payload_size=0)
    # payload_size=0 -> payload window is at offset 0x40+256, length 0;
    # Caught by the positive-size guard.
    with pytest.raises(AmlsecuParseError, match="payload_size"):
        parse_amlsecu(blob)


def test_parse_rejects_header_size_below_minimum():
    blob = _build_amlsecu_blob(header_size=AMLSECU_HEADER_SIZE - 1)
    with pytest.raises(AmlsecuParseError, match="header_size"):
        parse_amlsecu(blob)


def test_parse_rejects_rsa_wrap_overrun():
    # rsa_wrap declared at end-of-blob+1 -> overrun.
    payload_size = 256
    rsa_wrap_size = 256
    blob = bytearray(_build_amlsecu_blob(
        rsa_wrap_size=rsa_wrap_size, payload_size=payload_size
    ))
    # Truncate so that rsa wrap overruns.
    truncated = bytes(blob[:AMLSECU_HEADER_SIZE + rsa_wrap_size - 1])
    with pytest.raises(AmlsecuParseError, match="rsa wrap overruns"):
        parse_amlsecu(truncated)


def test_parse_rejects_payload_overlapping_rsa_wrap():
    blob = _build_amlsecu_blob(
        rsa_wrap_size=256,
        payload_size=128,
        # Force payload_offset back into RSA wrap range.
        payload_offset=AMLSECU_HEADER_SIZE + 100,
    )
    with pytest.raises(AmlsecuParseError, match="payload_offset"):
        parse_amlsecu(blob)


def test_parse_rejects_payload_overrun():
    # payload declared larger than blob size.
    rsa_wrap_size = 256
    payload_offset = AMLSECU_HEADER_SIZE + rsa_wrap_size
    payload_size = 1024
    # Build a blob that is 64 bytes short of declared payload_size.
    aes_payload_ct = b"\xCD" * (payload_size - 64)
    header = bytearray(AMLSECU_HEADER_SIZE)
    header[0x00:0x08] = AMLSECU_MAGIC
    struct.pack_into("<I", header, 0x08, 1)
    struct.pack_into("<I", header, 0x0C, AMLSECU_HEADER_SIZE)
    struct.pack_into("<I", header, 0x10, AMLSECU_HEADER_SIZE)
    struct.pack_into("<I", header, 0x14, rsa_wrap_size)
    struct.pack_into("<I", header, 0x18, payload_offset)
    struct.pack_into("<I", header, 0x1C, payload_size)
    header[0x20:0x30] = b"\x00" * 16
    blob = bytes(header) + b"\xAB" * rsa_wrap_size + aes_payload_ct
    with pytest.raises(AmlsecuParseError, match="payload overruns"):
        parse_amlsecu(blob)


def test_parse_rejects_header_size_beyond_blob():
    blob = _build_amlsecu_blob()
    # Tamper with header_size to be > len(blob).
    tampered = bytearray(blob)
    struct.pack_into("<I", tampered, 0x0C, len(blob) + 1)
    with pytest.raises(AmlsecuParseError, match="header_size"):
        parse_amlsecu(bytes(tampered))


# ============================================================================
# Section-extraction tests
# ============================================================================

def test_extract_payload_returns_payload_bytes():
    payload_ct = bytes(range(256)) * 8  # 2048 bytes
    blob = _build_amlsecu_blob(payload_size=len(payload_ct), aes_payload_ct=payload_ct)
    c = parse_amlsecu(blob)
    assert extract_payload_section(blob, c) == payload_ct


def test_extract_rsa_wrap_returns_wrap_bytes():
    rsa_wrap_payload = bytes(reversed(range(256)))
    blob = _build_amlsecu_blob(
        rsa_wrap_size=256, rsa_wrap_payload=rsa_wrap_payload,
    )
    c = parse_amlsecu(blob)
    assert extract_rsa_wrap_section(blob, c) == rsa_wrap_payload


def test_extract_payload_raises_on_truncated_blob_after_parse():
    blob = _build_amlsecu_blob(payload_size=1024)
    c = parse_amlsecu(blob)
    truncated = blob[:c.payload_offset + 64]
    with pytest.raises(AmlsecuParseError, match="payload window"):
        extract_payload_section(truncated, c)


# ============================================================================
# Decryption roundtrip tests (use real cryptography library)
# ============================================================================

def _build_amlsecu_with_real_crypto(plaintext: bytes):
    """Build a real AMLSECU! container that decrypts to ``plaintext``.

    Returns ``(blob, private_key_pem)``.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    # PKCS#7 pad plaintext to AES block size (16).
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len

    # Generate fresh RSA-2048 key.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    # Generate AES-128 key + IV.
    aes_key = os.urandom(16)
    iv = os.urandom(16)

    # Encrypt the AES key via RSA-OAEP(SHA-256) using public key.
    rsa_wrap = pub.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    rsa_wrap_size = len(rsa_wrap)
    assert rsa_wrap_size in AMLSECU_VALID_RSA_WRAP_SIZES

    # Encrypt padded plaintext via AES-128-CBC.
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    enc = cipher.encryptor()
    payload_ct = enc.update(padded) + enc.finalize()

    # Build container.
    blob = _build_amlsecu_blob(
        rsa_wrap_size=rsa_wrap_size,
        payload_size=len(payload_ct),
        aes_iv=iv,
        rsa_wrap_payload=rsa_wrap,
        aes_payload_ct=payload_ct,
    )

    # Serialize private key to PEM.
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return blob, priv_pem


def test_decrypt_roundtrip_with_real_keypair():
    plaintext = b"hello AMLSECU! world - this is a test plaintext payload"
    blob, priv_pem = _build_amlsecu_with_real_crypto(plaintext)
    decrypted = decrypt_amlsecu_with_key(blob, priv_pem)
    assert decrypted == plaintext


def test_decrypt_with_wrong_key_raises():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    plaintext = b"another payload"
    blob, _correct_pem = _build_amlsecu_with_real_crypto(plaintext)

    # Generate a different keypair.
    other_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(AmlsecuParseError, match="RSA-OAEP unwrap failed"):
        decrypt_amlsecu_with_key(blob, other_pem)


def test_decrypt_with_garbage_pem_raises():
    plaintext = b"x"
    blob, _ = _build_amlsecu_with_real_crypto(plaintext)
    with pytest.raises(AmlsecuParseError, match="RSA private key load failed"):
        decrypt_amlsecu_with_key(blob, b"-----BEGIN GARBAGE-----\nnope\n-----END GARBAGE-----\n")


# ============================================================================
# Integration: roundtrip via dcent_toolbox.bmu re-exports
# ============================================================================

def test_module_re_exports_amlsecu_symbols():
    """The bmu package surface re-exports the AMLSECU! parser."""
    import dcent_toolbox.bmu as bmu_pkg

    assert bmu_pkg.AMLSECU_MAGIC == AMLSECU_MAGIC
    assert bmu_pkg.AMLSECU_HEADER_SIZE == AMLSECU_HEADER_SIZE
    assert bmu_pkg.parse_amlsecu is parse_amlsecu
    assert bmu_pkg.AmlsecuContainer is AmlsecuContainer
    assert bmu_pkg.AmlsecuParseError is AmlsecuParseError
    assert bmu_pkg.extract_payload_section is extract_payload_section
    assert bmu_pkg.extract_rsa_wrap_section is extract_rsa_wrap_section
    assert bmu_pkg.decrypt_amlsecu_with_key is decrypt_amlsecu_with_key
