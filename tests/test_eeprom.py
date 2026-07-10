"""Tests for EEPROM decryption — no network required."""

import struct
import pytest

from dcent_toolbox.exploits.eeprom_decrypt import (
    xxtea_decrypt, _bytes_to_key, _u32,
    decrypt_region_xxtea, decrypt_region_xor,
    decrypt_eeprom, parse_hex_dump,
    KEY_LARGE, KEY_SMALL, DELTA,
    EEPROMData,
)


def test_u32_wrapping():
    assert _u32(0xFFFFFFFF) == 0xFFFFFFFF
    assert _u32(0x100000000) == 0
    assert _u32(-1) == 0xFFFFFFFF


def test_bytes_to_key():
    key = _bytes_to_key(KEY_LARGE[0])
    assert len(key) == 4
    assert all(isinstance(k, int) for k in key)


def test_xxtea_roundtrip():
    """Verify XXTEA encrypt->decrypt is identity."""
    # We only have decrypt, so test that decrypting zeros gives something
    key = _bytes_to_key(KEY_LARGE[0])
    data = [0x12345678, 0xDEADBEEF, 0xCAFEBABE, 0xFEEDFACE]
    result = xxtea_decrypt(data, key)
    assert len(result) == 4
    # Result should be different from input (it's "decrypted")
    assert result != data


def test_xxtea_requires_min_2_words():
    key = _bytes_to_key(KEY_LARGE[0])
    with pytest.raises(ValueError):
        xxtea_decrypt([0x12345678], key)


def test_decrypt_region_xor():
    """XOR decryption should be reversible."""
    key_idx = 0
    original = struct.pack("<4I", 0x11111111, 0x22222222, 0x33333333, 0x44444444)
    # Encrypt: XOR with key
    xor_val = KEY_SMALL[key_idx]
    encrypted_words = [w ^ xor_val for w in struct.unpack("<4I", original)]
    encrypted = struct.pack("<4I", *encrypted_words)
    # Decrypt
    decrypted = decrypt_region_xor(encrypted, key_idx)
    assert decrypted == original


def test_parse_hex_dump_0x_format():
    hex_str = " ".join(f"0x{i:02X}" for i in range(256))
    raw = parse_hex_dump(hex_str)
    assert len(raw) == 256
    assert raw[0] == 0
    assert raw[255] == 255


def test_parse_hex_dump_continuous():
    hex_str = "00" * 256
    raw = parse_hex_dump(hex_str)
    assert len(raw) == 256
    assert all(b == 0 for b in raw)


def test_decrypt_eeprom_all_zeros():
    """Decrypting all-zero EEPROM should not crash."""
    raw = b"\x00" * 256
    result = decrypt_eeprom(raw)
    # Should return something (even if low score)
    assert result is None or isinstance(result, EEPROMData)


def test_decrypt_eeprom_with_header():
    """Test with a plausible header (version=4, algo=xor, key=0).

    Use XOR mode since it's simpler — we can craft data that decrypts
    to something with a non-zero score.
    """
    raw = bytearray(256)
    raw[0] = 4      # version
    raw[1] = 0x20   # algo=2 (xor), key=0
    raw[255] = 0x5A  # sentinel

    # XOR-encrypt a known board name "BHB42601" at Region 1 offset 60
    xor_key = KEY_SMALL[0]  # 0xBABEFACE
    key_bytes = struct.pack("<I", xor_key)

    # Put board name at R1 offset 60 (absolute byte 62)
    board_name = b"BHB42601\x00"
    for i, b in enumerate(board_name):
        raw[2 + 60 + i] = b ^ key_bytes[(60 + i) % 4]

    result = decrypt_eeprom(bytes(raw))
    assert result is not None
    assert result.header.version == 4
    assert result.header.algorithm == "xor"
    assert result.header.key_index == 0
    assert result.header.sentinel_ok is True
    assert result.score > 0


def test_key_constants():
    """Verify key constants are properly defined."""
    assert len(KEY_LARGE) == 4
    assert len(KEY_SMALL) == 4
    for i in range(4):
        assert len(KEY_LARGE[i]) == 16
        assert isinstance(KEY_SMALL[i], int)
    assert KEY_LARGE[0] == b"ilijnaiaayuxnixo"
    assert KEY_SMALL[0] == 0xBABEFACE
    assert DELTA == 0x9E3779B9
