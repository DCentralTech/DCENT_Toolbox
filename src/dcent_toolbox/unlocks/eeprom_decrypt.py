# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""EEPROM decryption — XXTEA/XOR decrypt for Antminer hash board EEPROM.

Reads and decrypts the 256-byte EEPROM data found on Bitmain hash boards
at I2C addresses 0x50-0x57. Contains board identity, factory test parameters,
and sweep test data encrypted with XXTEA or XOR.

Key material from: skot/amlogic-cb-tools eeprom_antminer.rs

D-Central Technologies, 2026
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants (from skot/amlogic-cb-tools eeprom_antminer.rs)
# ---------------------------------------------------------------------------

DELTA = 0x9E3779B9

# KEY_LARGE: 4 x 16-byte XXTEA keys
KEY_LARGE = {
    0: b"ilijnaiaayuxnixo",
    1: bytes([0x74, 0x51, 0xED, 0x7C, 0x7B, 0x5C, 0xD8, 0x72,
              0x17, 0x4F, 0xE0, 0x79, 0x0A, 0x15, 0xE4, 0xF5]),
    2: b"uohzoahzuhidkgna",
    3: b"uileynimdpfnangr",
}

# KEY_SMALL: 4 x 32-bit XOR keys (used ONLY in XOR-only mode)
KEY_SMALL = {
    0: 0xBABEFACE,
    1: 0xFEEDCAFE,
    2: 0xDEADBEEF,
    3: 0xABCD55AA,
}

# EEPROM region boundaries
REGION_HEADER = (0, 2)       # 2 bytes, plaintext
REGION_1 = (2, 98)           # 96 bytes = 24 words, board identity
REGION_2 = (98, 114)         # 16 bytes = 4 words, factory test params
REGION_3 = (114, 250)        # 136 bytes = 34 words, sweep test data
SENTINEL_OFFSET = 255        # Should contain 0x5A


# ---------------------------------------------------------------------------
# XXTEA Implementation
# ---------------------------------------------------------------------------

def _mx(z: int, y: int, total: int, key: list[int], p: int, e: int) -> int:
    """XXTEA mixing function."""
    return (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z)))


def _u32(val: int) -> int:
    """Ensure unsigned 32-bit integer."""
    return val & 0xFFFFFFFF


def xxtea_decrypt(data_words: list[int], key: list[int]) -> list[int]:
    """Decrypt a list of uint32 words using XXTEA."""
    n = len(data_words)
    if n < 2:
        raise ValueError("XXTEA requires at least 2 words")

    v = [_u32(w) for w in data_words]
    rounds = 6 + 52 // n
    total = _u32(rounds * DELTA)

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
        total = _u32(total - DELTA)

    return v


def _bytes_to_key(key_bytes: bytes) -> list[int]:
    """Convert 16-byte key to list of 4 uint32 LE words."""
    return list(struct.unpack("<4I", key_bytes))


# ---------------------------------------------------------------------------
# Decryption Functions
# ---------------------------------------------------------------------------

def decrypt_region_xxtea(ciphertext: bytes, key_index: int) -> bytes:
    """Decrypt using XXTEA only (upstream Rust approach)."""
    n_words = len(ciphertext) // 4
    words = list(struct.unpack(f"<{n_words}I", ciphertext))
    key = _bytes_to_key(KEY_LARGE[key_index])
    decrypted = xxtea_decrypt(words, key)
    return struct.pack(f"<{n_words}I", *decrypted)


def decrypt_region_xxtea_xor(ciphertext: bytes, key_index: int) -> bytes:
    """Decrypt using XXTEA then XOR post-processing."""
    n_words = len(ciphertext) // 4
    words = list(struct.unpack(f"<{n_words}I", ciphertext))
    key = _bytes_to_key(KEY_LARGE[key_index])
    decrypted = xxtea_decrypt(words, key)
    xor_val = KEY_SMALL[key_index]
    decrypted = [_u32(w ^ xor_val) for w in decrypted]
    return struct.pack(f"<{n_words}I", *decrypted)


def decrypt_region_xor(ciphertext: bytes, key_index: int) -> bytes:
    """Decrypt using XOR-only mode."""
    n_words = len(ciphertext) // 4
    words = list(struct.unpack(f"<{n_words}I", ciphertext))
    xor_val = KEY_SMALL[key_index]
    decrypted = [_u32(w ^ xor_val) for w in words]
    return struct.pack(f"<{n_words}I", *decrypted)


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass
class EEPROMHeader:
    """Parsed EEPROM header."""
    version: int = 0
    algorithm: str = "unknown"
    key_index: int = 0
    sentinel_ok: bool = False


@dataclass
class BoardIdentity:
    """Region 1: Board identity data (96 bytes)."""
    board_serial: str = ""
    chip_die: str = ""
    chip_marking: str = ""
    chip_bin: int = 0
    ft_version: str = ""
    pcb_version: int = 0
    bom_version: int = 0
    asic_sensor_type: int = 0
    asic_sensor_addrs: list[int] = field(default_factory=list)
    pic_sensor_type: int = 0
    pic_sensor_addr: int = 0
    chip_tech: str = ""
    board_name: str = ""
    factory_job: str = ""
    pt1_result: int = 0
    pt1_count: int = 0
    pt1_crc: int = 0


@dataclass
class FactoryTest:
    """Region 2: Factory test parameters (16 bytes)."""
    voltage_cv: int = 0
    frequency_mhz: int = 0
    nonce_rate: int = 0
    pcb_temp_in: int = 0
    pcb_temp_out: int = 0
    test_version: int = 0
    test_standard: int = 0
    pt2_result: int = 0
    pt2_count: int = 0
    pt2_crc: int = 0

    @property
    def voltage_v(self) -> float:
        return self.voltage_cv / 100.0


@dataclass
class EEPROMData:
    """Complete decrypted EEPROM data."""
    header: EEPROMHeader
    board: BoardIdentity
    factory: FactoryTest
    sweep_raw: bytes = b""
    method: str = ""
    score: int = 0
    raw: bytes = b""

    def to_dict(self) -> dict:
        return {
            "header": {
                "version": self.header.version,
                "algorithm": self.header.algorithm,
                "key_index": self.header.key_index,
                "sentinel_ok": self.header.sentinel_ok,
            },
            "board": {
                "serial": self.board.board_serial,
                "name": self.board.board_name,
                "chip_die": self.board.chip_die,
                "chip_marking": self.board.chip_marking,
                "chip_bin": self.board.chip_bin,
                "chip_tech": self.board.chip_tech,
                "pcb_version": self.board.pcb_version,
                "bom_version": self.board.bom_version,
                "factory_job": self.board.factory_job,
            },
            "factory": {
                "voltage_v": self.factory.voltage_v,
                "frequency_mhz": self.factory.frequency_mhz,
                "nonce_rate": self.factory.nonce_rate,
                "pcb_temp_in": self.factory.pcb_temp_in,
                "pcb_temp_out": self.factory.pcb_temp_out,
            },
            "method": self.method,
            "score": self.score,
        }


# ---------------------------------------------------------------------------
# Parsing Functions
# ---------------------------------------------------------------------------

def _parse_ascii(data: bytes, start: int, length: int) -> str:
    """Extract ASCII string, stripping nulls and non-printable chars."""
    raw = data[start:start + length]
    text = raw.decode("ascii", errors="replace").rstrip("\x00").rstrip()
    return text


def _is_plausible_ascii(data: bytes, start: int, length: int) -> bool:
    """Check if a byte range contains plausible ASCII text."""
    raw = data[start:start + length]
    printable_count = sum(1 for b in raw if 0x20 <= b <= 0x7E)
    null_count = sum(1 for b in raw if b == 0x00)
    return (printable_count + null_count) > (length * 0.6)


def _parse_board_identity(plaintext: bytes) -> BoardIdentity:
    """Parse decrypted Region 1 (96 bytes)."""
    return BoardIdentity(
        board_serial=_parse_ascii(plaintext, 0, 18),
        chip_die=_parse_ascii(plaintext, 18, 3),
        chip_marking=_parse_ascii(plaintext, 21, 14),
        chip_bin=plaintext[35],
        ft_version=_parse_ascii(plaintext, 36, 10),
        pcb_version=struct.unpack("<H", plaintext[46:48])[0],
        bom_version=struct.unpack("<H", plaintext[48:50])[0],
        asic_sensor_type=plaintext[50],
        asic_sensor_addrs=list(plaintext[51:55]),
        pic_sensor_type=plaintext[55],
        pic_sensor_addr=plaintext[56],
        chip_tech=_parse_ascii(plaintext, 57, 3),
        board_name=_parse_ascii(plaintext, 60, 9),
        factory_job=_parse_ascii(plaintext, 69, 24),
        pt1_result=plaintext[93],
        pt1_count=plaintext[94],
        pt1_crc=plaintext[95],
    )


def _parse_factory_test(plaintext: bytes) -> FactoryTest:
    """Parse decrypted Region 2 (16 bytes)."""
    return FactoryTest(
        voltage_cv=struct.unpack("<H", plaintext[0:2])[0],
        frequency_mhz=struct.unpack("<H", plaintext[2:4])[0],
        nonce_rate=struct.unpack("<H", plaintext[4:6])[0],
        pcb_temp_in=struct.unpack("b", plaintext[6:7])[0],
        pcb_temp_out=struct.unpack("b", plaintext[7:8])[0],
        test_version=plaintext[8],
        test_standard=plaintext[9],
        pt2_result=plaintext[10],
        pt2_count=plaintext[11],
        pt2_crc=plaintext[15],
    )


# ---------------------------------------------------------------------------
# Main Decryption API
# ---------------------------------------------------------------------------

def decrypt_eeprom(raw: bytes, try_all_keys: bool = False) -> EEPROMData | None:
    """Decrypt a 256-byte EEPROM dump.

    Automatically selects algorithm based on header, tries multiple methods,
    and returns the best result based on plausibility scoring.

    Args:
        raw: 256-byte raw EEPROM data
        try_all_keys: If True, try all 4 key indices

    Returns:
        EEPROMData with parsed fields, or None if decryption fails
    """
    if len(raw) < 256:
        raw = raw + b"\xff" * (256 - len(raw))
    raw = raw[:256]

    # Parse header
    header = EEPROMHeader()
    header.version = raw[0]
    algo_nibble = (raw[1] >> 4) & 0x0F
    header.key_index = raw[1] & 0x0F
    header.sentinel_ok = raw[SENTINEL_OFFSET] == 0x5A

    if algo_nibble == 1:
        header.algorithm = "xxtea"
    elif algo_nibble == 2:
        header.algorithm = "xor"
    else:
        header.algorithm = f"unknown(0x{algo_nibble:X})"

    # Build method list — XXTEA and XOR are mutually exclusive modes
    # per upstream Rust source (skot/amlogic-cb-tools). XXTEA+XOR combo
    # is only tried as last resort for unknown algorithm headers.
    methods = []
    if header.algorithm == "xxtea":
        methods.append(("XXTEA", decrypt_region_xxtea))
    elif header.algorithm == "xor":
        methods.append(("XOR", decrypt_region_xor))
    else:
        # Unknown algorithm — try all methods including combo as fallback
        methods.append(("XXTEA", decrypt_region_xxtea))
        methods.append(("XOR", decrypt_region_xor))
        methods.append(("XXTEA+XOR", decrypt_region_xxtea_xor))

    key_indices = range(4) if try_all_keys else [min(header.key_index, 3)]

    best: EEPROMData | None = None
    best_score = 0
    unexpected_errors: list[tuple[str, int, BaseException]] = []

    for ki in key_indices:
        for method_name, decrypt_fn in methods:
            try:
                r1 = decrypt_fn(raw[REGION_1[0]:REGION_1[1]], ki)
                r2 = decrypt_fn(raw[REGION_2[0]:REGION_2[1]], ki)
                r3 = decrypt_fn(raw[REGION_3[0]:REGION_3[1]], ki)

                board = _parse_board_identity(r1)
                factory = _parse_factory_test(r2)

                # Plausibility scoring
                score = 0
                if board.board_name.startswith(("BHB", "BHL")):
                    score += 50
                if _is_plausible_ascii(r1, 0, 18):
                    score += 20
                if _is_plausible_ascii(r1, 60, 9):
                    score += 20
                if 100 <= factory.voltage_cv <= 2000:
                    score += 10
                if 100 <= factory.frequency_mhz <= 1000:
                    score += 10

                if score > best_score:
                    best_score = score
                    best = EEPROMData(
                        header=header,
                        board=board,
                        factory=factory,
                        sweep_raw=r3,
                        method=method_name,
                        score=score,
                        raw=raw,
                    )
            except (struct.error, ValueError):
                # Expected: wrong key/method produced undecodable ciphertext.
                continue
            except Exception as exc:
                # Unexpected: programmer bug (KeyError, TypeError, etc.) — log
                # at WARNING so it surfaces during development, then keep trying
                # other key/method combinations rather than aborting.
                log.warning(
                    "decrypt_eeprom: unexpected error (method=%s ki=%d): %r",
                    method_name, ki, exc,
                )
                unexpected_errors.append((method_name, ki, exc))
                continue

    if best is None and unexpected_errors:
        log.debug(
            "decrypt_eeprom: all attempts failed; %d unexpected error(s): %s",
            len(unexpected_errors),
            "; ".join(f"{m}[{k}]: {e!r}" for m, k, e in unexpected_errors),
        )

    return best


def parse_hex_dump(text: str) -> bytes:
    """Parse EEPROM hex dump from various formats.

    Supports:
        - "0xHH 0xHH ..." (live recon format)
        - "HH HH HH ..." (space-separated)
        - "HHHHHH..." (continuous hex)
    """
    if "0x" in text:
        tokens = text.split()
        raw = []
        for token in tokens:
            token = token.strip().rstrip(",")
            if token.startswith(("0x", "0X")):
                raw.append(int(token, 16))
        return bytes(raw)

    hex_str = text.strip().replace(" ", "").replace("\n", "").replace("\r", "")
    if all(c in "0123456789abcdefABCDEF" for c in hex_str):
        return bytes.fromhex(hex_str)

    raise ValueError("Cannot parse hex format")
