# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only Antminer hash-board EEPROM (AT24C02D, I²C 0x50, 256 B) parser.

Decodes the factory tuning data on a Bitmain hash-board EEPROM (board serial,
chip-bin grade, factory frequency, sweep-test data, etc.). The payload is
XXTEA-encrypted (or, on some older boards, a repeating-32-bit-XOR mode), keyed
by the lower nibble of byte 1; the algorithm + key material are derived from
``skot/amlogic-cb-tools`` (GPL-3.0; see THIRD_PARTY_NOTICES.md). This module is
the in-package, fail-soft decoder.

**READ-ONLY.** The HAL refuses any write to I²C addresses 0x50-0x57 (the EEPROM
write-protect that exists because a stray I²C write previously corrupted a
hash-board EEPROM); this parser never writes — it only decodes a dump you
already have (from ``i2cdump -y <bus> 0x50`` or a saved hex file).

**Layout caveat:** the region *boundaries* are well-attested (header [0:2],
region-1 [2:98], region-2 [98:114], region-3 [114:250], sentinel @255 = 0x5A),
but the *field offsets within* each region are inferred from reverse-engineering
factory dumps and from upstream — so this parser returns the decoded *bytes* of
each region plus a best-effort ASCII extraction, and marks the speculative
per-field offsets ``# inferred``. It is intentionally fail-soft: a bad header /
a region that doesn't decode to plausible data returns ``None`` for that field
rather than raising.

The two candidate keys for the BHB42xxx S19j-class boards are ``KEY_LARGE[0]``
and ``KEY_LARGE[2]`` below.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

# ---------------------------------------------------------------------------
# Key material + region geometry (derived from skot/amlogic-cb-tools'
# eeprom_antminer decoder — kept byte-identical; GPL-3.0, see THIRD_PARTY_NOTICES.md)
# ---------------------------------------------------------------------------

_DELTA = 0x9E3779B9

# Four 16-byte XXTEA keys. The two "candidate" keys for the BHB42xxx S19j-class
# boards are index 0 and index 2 — the parser trial-decodes whichever the
# header's key-index nibble selects, and falls back to trying all four if that
# fails.
KEY_LARGE: dict[int, bytes] = {
    0: b"ilijnaiaayuxnixo",
    1: bytes([0x74, 0x51, 0xED, 0x7C, 0x7B, 0x5C, 0xD8, 0x72,
              0x17, 0x4F, 0xE0, 0x79, 0x0A, 0x15, 0xE4, 0xF5]),
    2: b"uohzoahzuhidkgna",
    3: b"uileynimdpfnangr",
}

# Four 32-bit XOR keys (used ONLY in the XOR-only mode, NOT after XXTEA).
KEY_SMALL: dict[int, int] = {0: 0xBABEFACE, 1: 0xFEEDCAFE, 2: 0xDEADBEEF, 3: 0xABCD55AA}

EEPROM_SIZE = 256
HEADER_RANGE = (0, 2)        # plaintext: byte 0 = format version, byte 1 = algo<<4 | key_index
REGION1_RANGE = (2, 98)      # 96 B = 24 words — board identity (factory_job, chip_bin, frequency, sweep_freq_*)
REGION2_RANGE = (98, 114)    # 16 B = 4 words — factory-test params. Decrypted field order (per the
#                              # real-dump-validated tools/decrypt_eeprom.parse_region2_fields):
#                              # voltage_cv @ +0 (LE u16), frequency_mhz @ +2, nonce_rate @ +4, ... —
#                              # voltage is first, NOT frequency.
REGION3_RANGE = (114, 250)   # 136 B = 34 words — sweep-test data + serial[16] / fab_date[8] / hw_revision / asic_count
SENTINEL_OFFSET = 255        # should contain 0x5A on a valid board

ALGO_XXTEA = 1
ALGO_XOR = 2


# ---------------------------------------------------------------------------
# XXTEA / XOR primitives (decrypt only)
# ---------------------------------------------------------------------------

def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _mx(z: int, y: int, total: int, key: list[int], p: int, e: int) -> int:
    return (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z)))


def _xxtea_decrypt_words(words: list[int], key: list[int]) -> list[int]:
    n = len(words)
    if n < 2:
        raise ValueError("XXTEA needs >= 2 words")
    v = [_u32(w) for w in words]
    rounds = 6 + 52 // n
    total = _u32(rounds * _DELTA)
    y = v[0]
    for _ in range(rounds):
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = _u32(v[p] - _mx(z, y, total, key, p, e))
            y = v[p]
        z = v[n - 1]
        v[0] = _u32(v[0] - _mx(z, y, total, key, 0, e))
        y = v[0]
        total = _u32(total - _DELTA)
    return v


def _key_words(key_bytes: bytes) -> list[int]:
    return list(struct.unpack("<4I", key_bytes))


def _decrypt_region(ciphertext: bytes, algorithm: int, key_index: int) -> bytes:
    """Decrypt one region. Raises on a malformed region (caught by callers)."""
    if len(ciphertext) % 4 != 0 or len(ciphertext) < 8:
        raise ValueError(f"region size {len(ciphertext)} not a multiple of 4 (>=8)")
    n = len(ciphertext) // 4
    words = list(struct.unpack(f"<{n}I", ciphertext))
    if algorithm == ALGO_XOR:
        k = KEY_SMALL[key_index & 3]
        out = [_u32(w ^ k) for w in words]
        return struct.pack(f"<{n}I", *out)
    # default / ALGO_XXTEA
    k = _key_words(KEY_LARGE[key_index & 3])
    return struct.pack(f"<{n}I", *_xxtea_decrypt_words(words, k))


def _printable_ascii(b: bytes) -> str:
    """Longest run of printable ASCII (>=3 chars) — best-effort board-name / serial extraction."""
    best = ""
    cur = []
    for ch in b:
        if 0x20 <= ch < 0x7F:
            cur.append(chr(ch))
        else:
            if len(cur) > len(best):
                best = "".join(cur)
            cur = []
    if len(cur) > len(best):
        best = "".join(cur)
    return best if len(best) >= 3 else ""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

@dataclass
class HashboardEeprom:
    """Best-effort decode of a 256-byte hash-board EEPROM. Fail-soft — `None`
    fields mean "couldn't decode / not plausible", not an error."""

    raw_len: int
    header: bytes                                 # bytes [0:2], plaintext
    format_version: int                           # byte 0
    algorithm: Optional[str]                      # "xxtea" / "xor" / "unknown(0xN)" / None
    key_index: int                                # byte 1 & 0x0F
    sentinel_ok: bool                             # byte 255 == 0x5A
    region1: Optional[bytes] = None               # 96 B decoded — board identity
    region2: Optional[bytes] = None               # 16 B decoded — factory-test params
    region3: Optional[bytes] = None               # 136 B decoded — sweep data + serial/fab/hw/asic_count
    candidate_serial: Optional[str] = None        # longest ASCII run in region3 (# inferred — likely the board serial)
    candidate_board_name: Optional[str] = None    # longest ASCII run in region1 (# inferred — e.g. "BHB42601...")
    # Speculative per-field decode (# inferred from eeprom_0x50_hashboard_layout.md — may be wrong):
    chip_bin: Optional[int] = None                # region1, a small grade 0-7
    notes: list[str] = field(default_factory=list)


def parse_hashboard_eeprom(data: bytes) -> Optional[HashboardEeprom]:
    """Parse a hash-board EEPROM dump. Returns ``None`` only if the input is the
    wrong size; otherwise returns a `HashboardEeprom` with whatever decoded
    (fields are `None` where decode failed / produced implausible data).

    `data` should be exactly 256 bytes (a full AT24C02D image). Shorter inputs
    that are at least the region-3 end are tolerated (right-padded conceptually
    by treating missing tail bytes as absent → those regions become `None`).
    """
    if not data or len(data) < 2:
        return None

    notes: list[str] = []
    h = bytes(data[HEADER_RANGE[0]:HEADER_RANGE[1]])
    version = h[0]
    algo_nibble = (h[1] >> 4) & 0x0F
    key_index = h[1] & 0x0F
    algorithm = {ALGO_XXTEA: "xxtea", ALGO_XOR: "xor"}.get(algo_nibble, f"unknown(0x{algo_nibble:X})")
    if algo_nibble not in (ALGO_XXTEA, ALGO_XOR):
        notes.append(f"unrecognised algorithm nibble 0x{algo_nibble:X} — regions not decoded")
        algorithm = None
    if key_index > 3:
        notes.append(f"key_index {key_index} > 3 (only 4 keys exist) — using key {key_index & 3}")
    sentinel_ok = len(data) > SENTINEL_OFFSET and data[SENTINEL_OFFSET] == 0x5A
    if not sentinel_ok:
        notes.append("sentinel @255 != 0x5A — may not be a valid Bitmain hash-board EEPROM")

    out = HashboardEeprom(
        raw_len=len(data),
        header=h,
        format_version=version,
        algorithm=algorithm,
        key_index=key_index,
        sentinel_ok=sentinel_ok,
        notes=notes,
    )

    if algorithm is None:
        return out

    def _try_region(rng: tuple[int, int], name: str) -> Optional[bytes]:
        lo, hi = rng
        if len(data) < hi:
            out.notes.append(f"{name} truncated (need {hi} bytes, have {len(data)}) — skipped")
            return None
        ct = bytes(data[lo:hi])
        # Trial the header-selected key first, then all four (fail-soft).
        for ki in [key_index & 3] + [k for k in range(4) if k != (key_index & 3)]:
            try:
                pt = _decrypt_region(ct, algo_nibble, ki)
            except Exception as e:  # noqa: BLE001 — fail-soft by design
                out.notes.append(f"{name} decode with key {ki} failed: {e}")
                continue
            # Plausibility: a real region either has a printable ASCII run or is
            # mostly non-0xFF (an undecrypted region tends to look like noise OR
            # all-0xFF on an uninitialised board).
            if _printable_ascii(pt) or sum(1 for b in pt if b != 0xFF) > len(pt) // 4:
                if ki != (key_index & 3):
                    out.notes.append(f"{name} decoded with FALLBACK key {ki} (header said {key_index & 3})")
                return pt
        out.notes.append(f"{name}: no key produced plausible plaintext")
        return None

    out.region1 = _try_region(REGION1_RANGE, "region1")
    out.region2 = _try_region(REGION2_RANGE, "region2")
    out.region3 = _try_region(REGION3_RANGE, "region3")

    if out.region1:
        out.candidate_board_name = _printable_ascii(out.region1) or None
        # # inferred: per eeprom_0x50_hashboard_layout.md, chip_bin is a small
        # grade 0-7 near the start of region 1. We surface the first byte that
        # is in 0..7 as a *candidate* — do not rely on it.
        for b in out.region1[:16]:
            if b <= 7:
                out.chip_bin = b
                out.notes.append(f"chip_bin candidate = {b} (# inferred offset — verify)")
                break
    if out.region3:
        out.candidate_serial = _printable_ascii(out.region3) or None

    return out


def parse_hashboard_eeprom_hex(hex_text: str) -> Optional[HashboardEeprom]:
    """Convenience: parse a hex dump (whitespace/`0x`-separated bytes, e.g. the
    output of our live recon ``i2cdump``/`i2cget` scripts). Tolerant of `0x`
    prefixes, commas, and line breaks."""
    toks = hex_text.replace(",", " ").split()
    raw = bytearray()
    for t in toks:
        t = t.lower().removeprefix("0x")
        if not t:
            continue
        try:
            raw.append(int(t, 16) & 0xFF)
        except ValueError:
            # skip non-hex tokens (addresses, labels)
            continue
    return parse_hashboard_eeprom(bytes(raw)) if raw else None


__all__ = [
    "HashboardEeprom",
    "parse_hashboard_eeprom",
    "parse_hashboard_eeprom_hex",
    "KEY_LARGE",
    "KEY_SMALL",
    "EEPROM_SIZE",
]
