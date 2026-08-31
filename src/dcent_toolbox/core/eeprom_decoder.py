# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Clean-room EEPROM classification and decode helpers.

Format 4 (``0x04 0x11``) and format 5 (``0x05 0x11``) are both **XXTEA**, and
both are closed byte-exact against a 20-sample known-plaintext corpus (delta
``0x9E3779B9``; three independent XXTEA blocks with round counts 8/19/7; key
``KEY_LARGE[1]``, already held in-tree). A working stdlib-only offline decoder
lives at
internal development notes and
``17/20`` corpus samples decode to 37/37 fields exact and re-encrypt to a
byte-identical page. The old "``0x05`` = AES / shell out to ``bosminer``"
model is **retired** — formats 4/5 are decodable offline; ``bosminer
eeprom-parse`` is a fallback convenience, not a requirement.

The XXTEA implementation here is the public algorithm. This module's built-in
``decode_x19_plain``/``decode_x21_aes`` helpers still take caller-supplied key
material and do not bake in the three-block region layout — use the evidence
decoder above for a full offline decode.

Format 1 (``0x01 0x41``, e.g. A3HB70xxx S21 Pro/XP) exposes ``board_name`` in
plaintext behind a 16-byte plaintext header; ``0x41`` is ``board_name[0]``
(``'A'``), NOT a key-version selector. Its enciphered body key is unrecovered.
"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any


XXTEA_DELTA = 0x9E3779B9
X19_PAYLOAD_START = 2
X19_PAYLOAD_END = 250
X21_PAYLOAD_START = 2
X21_DEFAULT_PAYLOAD_END = 0x72
AES_BLOCK_SIZE = 16


class EepromDecodeError(ValueError):
    """Base EEPROM decode error."""


class EepromUnsupportedError(EepromDecodeError):
    """Raised when a parser is known but not supported offline."""


@dataclass(frozen=True)
class EepromClassification:
    """Parser-family classification from EEPROM public header bytes."""

    parser: str
    family: str
    preamble: str
    encrypted: bool
    offline_status: str
    notes: str = ""


@dataclass(frozen=True)
class EepromDecodeResult:
    """Minimal offline decode result for formats we can process cleanly."""

    classification: EepromClassification
    plaintext: bytes = b""
    parsed: dict[str, Any] = field(default_factory=dict)
    method: str = ""


def _u32(value: int) -> int:
    return value & 0xFFFFFFFF


def _mx(z: int, y: int, total: int, key: list[int], p: int, e: int) -> int:
    return (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z)))


def _key_words(key: bytes) -> list[int]:
    if len(key) != 16:
        raise ValueError("XXTEA key must be exactly 16 bytes")
    return list(struct.unpack("<4I", key))


def _parse_aes_key(key: bytes | str) -> bytes:
    if isinstance(key, bytes):
        key_bytes = key
    else:
        key_bytes = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", key))
    if len(key_bytes) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    return key_bytes


def _aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    if len(ciphertext) % AES_BLOCK_SIZE != 0:
        raise ValueError("AES ciphertext length must be a multiple of 16 bytes")
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover - dependency is declared in pyproject
        raise EepromUnsupportedError(
            "x21 AES decode requires the 'cryptography' package"
        ) from exc

    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def _words_from_bytes(data: bytes) -> list[int]:
    if len(data) % 4 != 0:
        raise ValueError("XXTEA data length must be a multiple of 4 bytes")
    if len(data) < 8:
        raise ValueError("XXTEA requires at least two 32-bit words")
    return list(struct.unpack(f"<{len(data) // 4}I", data))


def _bytes_from_words(words: list[int]) -> bytes:
    return struct.pack(f"<{len(words)}I", *[_u32(word) for word in words])


def xxtea_encrypt_bytes(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt bytes with the public XXTEA algorithm."""
    v = [_u32(word) for word in _words_from_bytes(plaintext)]
    k = _key_words(key)
    n = len(v)
    rounds = 6 + 52 // n
    total = 0
    z = v[n - 1]

    for _ in range(rounds):
        total = _u32(total + XXTEA_DELTA)
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = _u32(v[p] + _mx(z, y, total, k, p, e))
            z = v[p]
        y = v[0]
        v[n - 1] = _u32(v[n - 1] + _mx(z, y, total, k, n - 1, e))
        z = v[n - 1]

    return _bytes_from_words(v)


def xxtea_decrypt_bytes(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt bytes with the public XXTEA algorithm."""
    v = [_u32(word) for word in _words_from_bytes(ciphertext)]
    k = _key_words(key)
    n = len(v)
    rounds = 6 + 52 // n
    total = _u32(rounds * XXTEA_DELTA)
    y = v[0]

    for _ in range(rounds):
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = _u32(v[p] - _mx(z, y, total, k, p, e))
            y = v[p]
        z = v[n - 1]
        v[0] = _u32(v[0] - _mx(z, y, total, k, 0, e))
        y = v[0]
        total = _u32(total - XXTEA_DELTA)

    return _bytes_from_words(v)


def parse_eeprom_bytes(value: bytes | str) -> bytes:
    """Parse EEPROM bytes from raw bytes, 0xHH lists, or continuous hex."""
    if isinstance(value, bytes):
        return value

    if "0x" in value or "0X" in value:
        raw: list[int] = []
        for token in re.split(r"[\s,\[\]]+", value):
            token = token.strip()
            if token.startswith(("0x", "0X")):
                raw.append(int(token, 16))
        return bytes(raw)

    hex_text = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(hex_text) % 2 != 0:
        raise ValueError("hex EEPROM text has an odd number of digits")
    return bytes.fromhex(hex_text)


# ─── x17 plaintext page shape (BM1397 17 family, read-only) ────────────────
# RE-derived 2026-08-27 (agent A3, from the stock S17 bmminer of sig_5835):
# the 17-era hashboard page at I2C 0x50|(chain&7) is PLAINTEXT with TWO
# CRC-16/MODBUS checks — NOT an XXTEA format-4/5 page. Constants mirror
# tools/decrypt_eeprom.py (campaign B2 reuses them read-only; field DECODE is
# future work pending one live 256-byte dump).
X17_PAGE_LEN = 256
X17_MAGIC = 0x1397                    # BM1397 chip id, stored LE ("97 13")
X17_MAGIC_OFFSETS = (0x00, 0x20)      # checked at both offsets by the stock loader
X17_CRC1_SPAN = (0x00, 0x1E)          # CRC over bytes [0x00, 0x1E)
X17_CRC1_AT = 0x1E                    # stored u16 LE
X17_CRC2_SPAN = (0x20, 0xC9)          # A3 documented a +-1 boundary ambiguity
X17_CRC2_AT = 0xC9                    # vs a CRC stored at 0xC8; first live page settles it


def x17_crc16(data: bytes) -> int:
    """CRC-16/MODBUS (poly 0x8005 reflected 0xA001, init 0xFFFF, no xorout).

    Bit-identical to the stock bmminer table CRC (A3: FUN_0006667c).
    Diagnostic only.
    """
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def classify_x17_page(raw: bytes | str) -> dict[str, object]:
    """Recognize (NOT field-decode) a 17-series plaintext "x17" page.

    Returns a diagnostic dict: magic agreement + both CRC verdicts. A True
    ``is_x17`` carries ZERO identity beyond shape + CRC — the field map needs
    one live 256-byte dump. Read-only: EEPROM pages at 0x50-0x57 are
    write-DENIED on every DCENT surface (0x50-0x57 write-deny contract).
    """
    import struct as _struct

    data = parse_eeprom_bytes(raw)
    if len(data) < X17_PAGE_LEN:
        return {"is_x17": False, "reason": f"page shorter than {X17_PAGE_LEN} bytes"}
    magics = [_struct.unpack_from("<H", data, off)[0] for off in X17_MAGIC_OFFSETS]
    crc1_stored = _struct.unpack_from("<H", data, X17_CRC1_AT)[0]
    crc2_stored = _struct.unpack_from("<H", data, X17_CRC2_AT)[0]
    shape: dict[str, object] = {
        "is_x17": magics == [X17_MAGIC, X17_MAGIC],
        "magic_0x00": magics[0],
        "magic_0x20": magics[1],
        "crc1_stored": crc1_stored,
        "crc1_calc": x17_crc16(data[X17_CRC1_SPAN[0]:X17_CRC1_SPAN[1]]),
        "crc2_stored": crc2_stored,
        "crc2_calc": x17_crc16(data[X17_CRC2_SPAN[0]:X17_CRC2_SPAN[1]]),
        "write_policy": "0x50-0x57 write-denied (read-only classification)",
    }
    shape["crcs_agree"] = (
        shape["crc1_stored"] == shape["crc1_calc"]
        and shape["crc2_stored"] == shape["crc2_calc"]
    )
    return shape


def classify_eeprom(raw: bytes | str) -> EepromClassification:
    """Classify known Antminer/Braiins EEPROM parser family from header bytes."""
    data = parse_eeprom_bytes(raw)
    if len(data) < 2:
        return EepromClassification(
            parser="unknown",
            family="unknown",
            preamble=data.hex(" "),
            encrypted=False,
            offline_status="unknown",
            notes="too short to classify",
        )

    preamble = f"0x{data[0]:02x} 0x{data[1]:02x}"
    # 17-series plaintext page: magic 0x1397 ("97 13") LE at BOTH 0x00 and
    # 0x20. Checked first so the byte pair 0x97/0x13 can never fall into the
    # 0x04/0x05/0x01 format arms below.
    if len(data) >= 0x22 and data[0:2] == b"\x97\x13" and data[0x20:0x22] == b"\x97\x13":
        return EepromClassification(
            parser="x17_plain",
            family="BHB07601/07602/07701/07702 (BM1397 17 family)",
            preamble="0x97 0x13",
            encrypted=False,
            offline_status="shape_check_only",
            notes=(
                "Plaintext x17 page (A3 2026-08-27): CRC-16/MODBUS at 0x1E "
                "and 0xC9, magic 0x1397 at 0x00/0x20. Field decode pending "
                "one live dump; classify_x17_page() gives the CRC verdict. "
                "Read-only: 0x50-0x57 are write-denied."
            ),
        )
    if data[:3] == b"Br!":
        return EepromClassification(
            parser="braiinsminer",
            family="BMM100/BMM101",
            preamble=data[:3].hex(" "),
            encrypted=False,
            offline_status="unsupported",
            notes="Braiins board EEPROM parser is not implemented in dcent-toolbox",
        )
    if data[0] == 0x04 and data[1] == 0x11:
        return EepromClassification(
            parser="x19_xxtea",
            family="BHB42xxx (BM1362 / early x19)",
            preamble=preamble,
            encrypted=True,
            offline_status="supported_with_key",
            notes="x19 payload uses XXTEA; caller must provide key material",
        )
    if data[0] == 0x05 and data[1] == 0x11:
        return EepromClassification(
            # `parser` is a legacy dispatch token retained for the
            # `decode_x21_aes` caller path; the cipher is XXTEA, not AES.
            parser="x21_aes",
            family="BHB56xxx / BHB68xxx (BM1366/1368/1370)",
            preamble=preamble,
            encrypted=True,
            offline_status="decodable_offline_xxtea",
            notes=(
                "Format 5 is XXTEA (delta 0x9E3779B9; three blocks, rounds "
                "8/19/7; key held in-tree), closed byte-exact. Offline decoder: "
                "internal development notes "
                "The old '0x05 = AES / shell out to bosminer' claim is retired. "
                "A3HB70xxx (S21 Pro/XP) is NOT this format — it is format 1 "
                "(0x01 0x41), decoded elsewhere."
            ),
        )
    if data[0] == 0x01:
        # Format 1 (A3HB4xxxx / A3HB7xxxx, S21 Pro/Pro+/XP/+, BM1370).
        # Dispatch on byte 0 ONLY: byte 1 is board_name[0] (e.g. 0x41 = 'A'),
        # not a key-version selector. Identity is the plaintext NUL-padded
        # board_name at raw[1:16]; the enciphered body raw[16:256] uses a key
        # D-Central does not hold, so classification is identity-only and
        # never claims factory V/F or sweep values.
        return EepromClassification(
            parser="format1_plaintext_name",
            family="A3HB4xxxx / A3HB7xxxx (S21 Pro/XP; BM1370)",
            preamble=preamble,
            encrypted=True,
            offline_status="identity_only_plaintext_name",
            notes=(
                "Format 1: board_name is plaintext at raw[1:16] (byte 1 is its "
                "first character, NOT a key selector); the body is enciphered "
                "under an unrecovered key, so only identity is available. "
                "Full fail-closed page decoder: tools/decrypt_eeprom.py."
            ),
        )

    return EepromClassification(
        parser="unknown",
        family="unknown",
        preamble=preamble,
        encrypted=False,
        offline_status="unknown",
        notes="unknown EEPROM preamble",
    )


def decode_x19_plain(raw: bytes | str, *, key: bytes | None = None) -> EepromDecodeResult:
    """Decrypt the x19 XXTEA payload when a caller supplies key material."""
    data = parse_eeprom_bytes(raw)
    classification = classify_eeprom(data)
    if classification.parser != "x19_xxtea":
        raise EepromUnsupportedError(f"not an x19 XXTEA EEPROM: {classification.parser}")
    if key is None:
        raise EepromUnsupportedError("x19 XXTEA decode requires caller-supplied key material")
    if len(data) < X19_PAYLOAD_END:
        data = data + b"\xff" * (X19_PAYLOAD_END - len(data))
    payload = data[X19_PAYLOAD_START:X19_PAYLOAD_END]
    plaintext = xxtea_decrypt_bytes(payload, key)
    return EepromDecodeResult(
        classification=classification,
        plaintext=plaintext,
        method="x19_xxtea",
    )


def decode_x21_aes(
    raw: bytes | str,
    *,
    key: bytes | str | None = None,
    payload_start: int = X21_PAYLOAD_START,
    payload_end: int = X21_DEFAULT_PAYLOAD_END,
) -> EepromDecodeResult:
    """Decrypt the x21 AES payload when a caller supplies key material.

    DCENT does not ship the BHB56902/BHB56xxx keygen or extracted keys. This
    helper only decrypts an explicit payload span with caller-owned key
    material, preserving the clean-room boundary documented in
    `BOSMINER_EEPROM_PARSERS_RE.md`.
    """
    data = parse_eeprom_bytes(raw)
    classification = classify_eeprom(data)
    if classification.parser != "x21_aes":
        raise EepromUnsupportedError(f"not an x21 AES EEPROM: {classification.parser}")
    if key is None:
        raise EepromUnsupportedError(
            "x21 AES decode requires caller-supplied key material or bosminer eeprom-parse"
        )
    if payload_start < 0 or payload_end > len(data) or payload_start >= payload_end:
        raise ValueError("invalid x21 AES payload span")

    payload = data[payload_start:payload_end]
    if len(payload) % AES_BLOCK_SIZE != 0:
        raise ValueError("x21 AES payload span must be block-aligned")

    plaintext = _aes_ecb_decrypt(payload, _parse_aes_key(key))
    return EepromDecodeResult(
        classification=classification,
        plaintext=plaintext,
        parsed={
            "payload_start": payload_start,
            "payload_end": payload_end,
            "payload_len": len(payload),
            "cipher": "aes-ecb",
            "key_source": "caller_supplied",
        },
        method="x21_aes_external_key",
    )


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _looks_like_bosminer_eeprom_json(parsed: Any) -> bool:
    if isinstance(parsed, list):
        return any(_looks_like_bosminer_eeprom_json(item) for item in parsed)
    if not isinstance(parsed, dict):
        return False
    return "hashboard_info" in parsed or "detected_model" in parsed or "parse_errors" in parsed


def extract_bosminer_json(output: str) -> Any:
    """Extract JSON from `bosminer eeprom-parse` output with log prefixes."""
    clean = _ANSI_RE.sub("", output)
    decoder = json.JSONDecoder()
    for index, char in enumerate(clean):
        if char not in "[{":
            continue
        try:
            parsed, _ = decoder.raw_decode(clean[index:])
            if not _looks_like_bosminer_eeprom_json(parsed):
                continue
            return parsed
        except json.JSONDecodeError:
            continue
    raise ValueError("no JSON document found in bosminer eeprom-parse output")


def bosminer_first_hashboard_info(output: str) -> dict[str, Any]:
    """Return the first hashboard_info object from bosminer JSON output."""
    parsed = extract_bosminer_json(output)
    if isinstance(parsed, list) and parsed:
        first = parsed[0]
    elif isinstance(parsed, dict):
        first = parsed
    else:
        raise ValueError("bosminer JSON did not contain an object")

    info = first.get("hashboard_info") if isinstance(first, dict) else None
    if not isinstance(info, dict):
        raise ValueError("bosminer JSON did not contain hashboard_info")
    return info
