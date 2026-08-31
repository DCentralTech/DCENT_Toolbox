"""Tests for clean-room EEPROM classification helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from dcent_toolbox.core.eeprom_decoder import (
    EepromUnsupportedError,
    bosminer_first_hashboard_info,
    classify_eeprom,
    decode_x19_plain,
    decode_x21_aes,
    xxtea_decrypt_bytes,
    xxtea_encrypt_bytes,
)


def test_classify_x19_xxtea_preamble():
    result = classify_eeprom(bytes.fromhex("04 11 aa bb cc dd"))

    assert result.parser == "x19_xxtea"
    assert result.offline_status == "supported_with_key"
    assert "BHB42" in result.family


def test_classify_format5_is_xxtea_decodable_offline():
    # Format 5 (0x05 0x11) is XXTEA, closed byte-exact — NOT AES, and it does
    # NOT require shelling out to bosminer. See
    # internal development notes
    result = classify_eeprom(bytes.fromhex("05 11 b2 1f ec 3a"))

    assert result.parser == "x21_aes"  # legacy dispatch token; cipher is XXTEA
    assert result.offline_status == "decodable_offline_xxtea"
    assert "BM1366" in result.family
    # The corrected model: XXTEA, decodable offline (not AES / not shellout-only).
    assert "XXTEA" in result.notes
    assert "retired" in result.notes
    assert result.offline_status != "requires_bosminer_eeprom_parse"
    # A3HB7xxxx is format 1, not this 0x05 format.
    assert "A3HB7" not in result.family


def test_classify_format1_identity_only():
    # Format 1 (0x01): A3HB S21 Pro/XP boards. Byte 1 (0x41 = 'A') is
    # board_name[0], NOT a key-version selector; classification is
    # identity-only because the body key is unrecovered.
    result = classify_eeprom(bytes.fromhex("01 41 33 48 42 37"))

    assert result.parser == "format1_plaintext_name"
    assert result.offline_status == "identity_only_plaintext_name"
    assert "A3HB" in result.family
    assert "BM1370" in result.family
    assert result.encrypted is True
    assert "plaintext" in result.notes


def test_xxtea_roundtrip_public_algorithm():
    key = b"0123456789abcdef"
    plaintext = bytes(range(64))

    ciphertext = xxtea_encrypt_bytes(plaintext, key)
    assert ciphertext != plaintext
    assert xxtea_decrypt_bytes(ciphertext, key) == plaintext


def test_x19_decode_requires_caller_supplied_key():
    raw = b"\x04\x11" + (b"\x00" * 248) + (b"\xff" * 5) + b"\x5a"

    with pytest.raises(EepromUnsupportedError):
        decode_x19_plain(raw)


def test_x19_decode_returns_plaintext_with_key():
    key = b"0123456789abcdef"
    plaintext = (b"DCENT-X19-PLAINTEXT" + b"\x00" * 229)[:248]
    raw = b"\x04\x11" + xxtea_encrypt_bytes(plaintext, key) + (b"\xff" * 5) + b"\x5a"

    result = decode_x19_plain(raw, key=key)

    assert result.method == "x19_xxtea"
    assert result.plaintext == plaintext


def test_x21_aes_decode_requires_external_key():
    raw = b"\x05\x11" + (b"\x00" * 112) + (b"\xff" * 142)

    with pytest.raises(EepromUnsupportedError, match="caller-supplied"):
        decode_x21_aes(raw)


def test_x21_aes_decode_with_caller_supplied_key():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = bytes(range(32))
    plaintext = (b"DCENT-X21-AES-PLAINTEXT|" * 5)[:112]
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    raw = b"\x05\x11" + ciphertext + (b"\xff" * 142)

    result = decode_x21_aes(raw, key=key.hex())

    assert result.method == "x21_aes_external_key"
    assert result.plaintext == plaintext
    assert result.parsed["cipher"] == "aes-ecb"
    assert result.parsed["key_source"] == "caller_supplied"


def test_x21_aes_decode_rejects_unaligned_payload_span():
    raw = b"\x05\x11" + (b"\x00" * 112) + (b"\xff" * 142)

    with pytest.raises(ValueError, match="block-aligned"):
        decode_x21_aes(raw, key=bytes(range(16)), payload_end=0x73)


def test_extract_bosminer_json_from_logged_x21_fixture():
    fixture = (
        Path(__file__).resolve().parents[3]
        / "knowledge-base"
        / "extractions"
        / "s19k"
        / "live-probe-78-2026-04-29"
        / "01-hardware"
        / "eeprom_dumps"
        / "eeprom_parse"
        / "hb0.parsed.json"
    )
    if not fixture.is_file():
        pytest.skip(
            "monorepo knowledge-base fixture not present "
            "(expected in a standalone checkout of the public repo)"
        )
    output = fixture.read_text(encoding="utf-8")

    info = bosminer_first_hashboard_info(output)

    assert info["serial_number"] == "JYZZYR6BCJHCA0JRG"
    assert info["additional_info"]["b_name"] == "BHB56902"
    assert info["chip_type"] == "BM1366"
