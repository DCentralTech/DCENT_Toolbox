"""Tests for the read-only hash-board EEPROM parser
(`dcent_toolbox.parsers.hashboard_eeprom`).

We don't have a real captured EEPROM image checked in (and the layout offsets
are inferred), so the round-trip test synthesises one: take a known plaintext,
XXTEA-*encrypt* it with the reference `btea` (the exact inverse of the parser's
decrypt), assemble a 256-byte image, and assert the parser recovers the regions
+ the candidate ASCII strings. Plus fail-soft coverage.
"""

import struct

from dcent_toolbox.parsers.hashboard_eeprom import (
    HashboardEeprom,
    KEY_LARGE,
    REGION1_RANGE,
    REGION2_RANGE,
    REGION3_RANGE,
    SENTINEL_OFFSET,
    parse_hashboard_eeprom,
    parse_hashboard_eeprom_hex,
)

_DELTA = 0x9E3779B9


def _mx(z, y, sm, key, p, e):
    return (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((sm ^ y) + (key[(p & 3) ^ e] ^ z)))


def _xxtea_encrypt_words(words, key):
    """Reference XXTEA `btea` encrypt (positive rounds) — the exact inverse of
    the parser's `_xxtea_decrypt_words`."""
    n = len(words)
    assert n > 1
    v = [w & 0xFFFFFFFF for w in words]
    rounds = 6 + 52 // n
    sm = 0
    z = v[n - 1]
    for _ in range(rounds):
        sm = (sm + _DELTA) & 0xFFFFFFFF
        e = (sm >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(z, y, sm, key, p, e)) & 0xFFFFFFFF
            z = v[p]
        p = n - 1
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(z, y, sm, key, p, e)) & 0xFFFFFFFF
        z = v[n - 1]
    return v


def _key_words(b):
    return list(struct.unpack("<4I", b))


def _encrypt_region(plaintext: bytes, key_index: int) -> bytes:
    assert len(plaintext) % 4 == 0
    n = len(plaintext) // 4
    words = list(struct.unpack(f"<{n}I", plaintext))
    enc = _xxtea_encrypt_words(words, _key_words(KEY_LARGE[key_index]))
    return struct.pack(f"<{n}I", *enc)


def _build_fixture(key_index: int = 0,
                   board_name: bytes = b"BHB42601-TEST",
                   serial: bytes = b"SN-DCENT-0001234") -> bytes:
    """Assemble a synthetic 256-byte EEPROM: header [version=5, algo=xxtea<<4 | key_index],
    region1 carrying `board_name` + a chip_bin grade byte, region3 carrying `serial`,
    region2 some non-0xFF data, sentinel 0x5A @255."""
    img = bytearray(b"\xff" * 256)
    img[0] = 0x05                              # format version 5
    img[1] = (0x1 << 4) | (key_index & 0x0F)   # algo=xxtea (nibble 1), key_index
    # region 1 (96 B): chip_bin=3 at offset 0, then the board name padded.
    r1 = bytearray(b"\x00" * 96)
    r1[0] = 3                                  # chip_bin grade
    r1[1:1 + len(board_name)] = board_name
    img[REGION1_RANGE[0]:REGION1_RANGE[1]] = _encrypt_region(bytes(r1), key_index)
    # region 2 (16 B): arbitrary non-0xFF.
    r2 = bytes([0x11, 0x22, 0x33, 0x44] * 4)
    img[REGION2_RANGE[0]:REGION2_RANGE[1]] = _encrypt_region(r2, key_index)
    # region 3 (136 B): serial near the start, rest zero.
    r3 = bytearray(b"\x00" * 136)
    r3[0:len(serial)] = serial
    img[REGION3_RANGE[0]:REGION3_RANGE[1]] = _encrypt_region(bytes(r3), key_index)
    img[SENTINEL_OFFSET] = 0x5A
    return bytes(img)


# ---------------------------------------------------------------------------
# Round-trip
# ---------------------------------------------------------------------------

def test_parses_synthetic_fixture_round_trip():
    img = _build_fixture(key_index=0, board_name=b"BHB42601-TEST", serial=b"SN-DCENT-0001234")
    parsed = parse_hashboard_eeprom(img)
    assert isinstance(parsed, HashboardEeprom)
    assert parsed.raw_len == 256
    assert parsed.format_version == 0x05
    assert parsed.algorithm == "xxtea"
    assert parsed.key_index == 0
    assert parsed.sentinel_ok is True
    assert parsed.region1 is not None and len(parsed.region1) == 96
    assert parsed.region2 is not None and len(parsed.region2) == 16
    assert parsed.region3 is not None and len(parsed.region3) == 136
    # The board name / serial come back in the decoded region bytes.
    assert b"BHB42601-TEST" in parsed.region1
    assert b"SN-DCENT-0001234" in parsed.region3
    # Best-effort ASCII extraction picks them up.
    assert parsed.candidate_board_name == "BHB42601-TEST"
    assert parsed.candidate_serial == "SN-DCENT-0001234"
    # The chip_bin candidate (# inferred offset) — our fixture put a 3 at region1[0].
    assert parsed.chip_bin == 3
    # region2 round-trips too.
    assert parsed.region2 == bytes([0x11, 0x22, 0x33, 0x44] * 4)


def test_uses_a_different_key_index_when_the_header_says_so():
    img = _build_fixture(key_index=2, board_name=b"BHB42801XYZ", serial=b"SN-K2-TEST")
    parsed = parse_hashboard_eeprom(img)
    assert parsed is not None
    assert parsed.key_index == 2
    assert parsed.algorithm == "xxtea"
    assert b"BHB42801XYZ" in (parsed.region1 or b"")
    assert b"SN-K2-TEST" in (parsed.region3 or b"")


def test_hex_helper_parses_a_dump():
    img = _build_fixture()
    # Render as the "0xHH 0xHH ..." form our recon scripts emit, with an address
    # label per line that the helper should skip.
    lines = []
    for off in range(0, 256, 16):
        row = " ".join(f"0x{b:02x}" for b in img[off:off + 16])
        lines.append(f"{off:04x}: {row}")
    parsed = parse_hashboard_eeprom_hex("\n".join(lines))
    assert parsed is not None
    assert parsed.format_version == 0x05
    assert b"BHB42601-TEST" in (parsed.region1 or b"")


# ---------------------------------------------------------------------------
# Fail-soft
# ---------------------------------------------------------------------------

def test_too_short_returns_none():
    assert parse_hashboard_eeprom(b"") is None
    assert parse_hashboard_eeprom(b"\x05") is None


def test_garbage_header_does_not_crash_and_skips_regions():
    # algo nibble = 0xF (unknown) → regions not decoded, but no exception.
    img = bytearray(b"\x00" * 256)
    img[0] = 0x05
    img[1] = 0xF0  # algo nibble 0xF
    parsed = parse_hashboard_eeprom(bytes(img))
    assert parsed is not None
    assert parsed.algorithm is None
    assert parsed.region1 is None and parsed.region2 is None and parsed.region3 is None
    assert parsed.sentinel_ok is False  # byte 255 is 0x00
    assert any("algorithm" in n for n in parsed.notes)


def test_random_xxtea_payload_with_wrong_key_fails_soft():
    # Header says xxtea/key 0, but the regions are random noise → no key produces
    # plausible plaintext for region1/region3 → those come back None, no crash.
    import os
    img = bytearray(os.urandom(256))
    img[0] = 0x05
    img[1] = 0x10  # xxtea, key 0
    img[SENTINEL_OFFSET] = 0x5A
    parsed = parse_hashboard_eeprom(bytes(img))
    assert parsed is not None  # never crashes
    # We don't assert region1 is None (random noise *could* coincidentally have a
    # printable run), but the parser must have returned without raising and the
    # candidate fields must be either None or strings — never garbage objects.
    assert parsed.candidate_board_name is None or isinstance(parsed.candidate_board_name, str)
    assert parsed.candidate_serial is None or isinstance(parsed.candidate_serial, str)


def test_module_is_read_only_no_write_helpers():
    # Defensive: the module exposes only decode helpers — no encrypt / write.
    import dcent_toolbox.parsers.hashboard_eeprom as m
    for name in dir(m):
        assert "encrypt" not in name.lower(), f"hashboard_eeprom must be read-only — found {name}"
        assert "write" not in name.lower(), f"hashboard_eeprom must be read-only — found {name}"
