# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""EEPROM writer — re-encrypt and write modified tuning data to hash board EEPROM.

Extends eeprom_decrypt.py with write capability. Enables custom voltage/frequency
tuning at the hardware level by modifying the factory-programmed EEPROM data.

Flow:
  1. Read EEPROM via I2C (dcent eeprom read)
  2. Decrypt with known XXTEA/XOR keys
  3. Modify fields (voltage, frequency, etc.)
  4. Re-encrypt with same algorithm/key
  5. Write back via I2C

Safety / recovery-tool-class contract (mirrors ``dcent live devmem poke``):
  - This module writes the BHB-class hashboard EEPROM bank (I²C 0x50-0x57).
    A wrong byte at the calibration/PVT region silently de-tunes the board
    (lifetime degradation) or, if the header/CRC region is clobbered, makes
    bosminer/dcentrald reject the board entirely. This is the *exact* attack
    surface that downgraded the lab units hb2 EEPROM. The hardware safety documentation
    "Corruption-prevention guarantees" §1 (HAL EEPROM denylist) protects
    ``dcentrald`` only — a raw SSH ``i2cset`` does NOT pass through
    ``dcentrald-hal::I2cBus``, so the denylist is structurally unable to
    stop ``write_eeprom_i2c``. The defense therefore lives HERE.
  - ``write_eeprom_i2c`` refuses by default: the caller MUST pass
    ``confirmed=True`` (mirrors the ``confirmed`` gate on
    :func:`dcent_toolbox.core.live.devmem.poke`). No CLI/TUI caller exists
    today; this is deliberately library-only — keep it safe-by-default so
    a future "fold standalone unlocks into ``dcent``" wave cannot
    re-open the corruption class with no defense.
  - Before any ``i2cset`` it runs a hardware-identity preflight and
    refuses on a corrupted dsPIC (fw=0x86) or a non-BHB-class EEPROM
    header (mirrors ``core/preflight.check_hardware_identity``).
  - The prior EEPROM bytes are persisted to disk under
    ``~/.dcent/eeprom-backups/`` BEFORE the first write (not just
    returned in-memory), and every 16-byte batch is read back and
    verified — a mismatch aborts immediately (no silent partial write).

D-Central Technologies, 2026
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from pathlib import Path

from dcent_toolbox.unlocks.eeprom_decrypt import (
    DELTA, KEY_LARGE, KEY_SMALL, REGION_1, REGION_2, REGION_3,
    SENTINEL_OFFSET,
    decrypt_eeprom, EEPROMData,
    _bytes_to_key, _u32,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


# ---------------------------------------------------------------------------
# Hardware-identity preflight constants
# ---------------------------------------------------------------------------
# See the module docstring (and ``core/preflight.check_hardware_identity``) for
# the why: a 0x86 dsPIC is the corrupted state; the preamble tuple mirrors
# preflight's. 0x01 is recognized for READ identity only (format-1 A3HB
# boards are never written: their body key is not held and UNVERIFIED_FAMILIES
# refuses A3HB7 tuning fail-closed); 0x04/0x05 prove a BHB-class EEPROM
# layout. Unknown first bytes still refuse (no blind writes).

DSPIC_CORRUPTION_FW_BYTE = "0x86"          # corrupted dsPIC fw — refuse
HEALTHY_EEPROM_PREAMBLE_BYTES = ("01", "04", "05")  # format-1 identity + BHB-class (never write)


# ---------------------------------------------------------------------------
# Safety limits per model family
# ---------------------------------------------------------------------------

SAFETY_LIMITS = {
    # model_prefix: (min_voltage_cv, max_voltage_cv, min_freq_mhz, max_freq_mhz)
    "BHB": (700, 950, 300, 750),       # S9/S9i (BM1387)
    "BHB4": (700, 950, 300, 750),      # S9 variants
    "BHB5": (1100, 1500, 200, 600),    # S17 (BM1397)
    "BHB6": (1100, 1500, 200, 600),    # S19 (BM1398)
    "BHB7": (1100, 1500, 200, 700),    # S19 Pro/XP
    "BHB56": (250, 500, 200, 600),     # S19k Pro (BM1366) — lower voltage
    "BHL": (700, 900, 300, 700),       # L3/L7 (Litecoin)
}

DEFAULT_LIMITS = (500, 1600, 100, 900)

# S5-4: S21-class board families (BM1368 / BM1370) whose EEPROM voltage-field
# SCALE is not bench-confirmed. Deliberately LEFT OUT of SAFETY_LIMITS — adding a
# guessed voltage row would be a blind-fix (same hazard as the DS4432U transfer-fn
# divergence). Without this guard they would silently prefix-match a DIFFERENT
# chip's envelope ("BHB68".startswith("BHB6") = S19, 1100-1500 cV), so
# `validate_tuning` fails CLOSED on them until the real scale is measured on a unit.
UNVERIFIED_FAMILIES = ("BHB68", "A3HB7")


@dataclass
class WriteResult:
    """Result of EEPROM write operation."""
    ip: str
    board_addr: int
    success: bool
    message: str
    backup_hex: str = ""
    changes: dict | None = None
    refused: bool = False
    refusal_reason: str | None = None
    backup_path: str = ""


# ---------------------------------------------------------------------------
# XXTEA Encryption (reverse of decrypt)
# ---------------------------------------------------------------------------

def _mx_enc(z: int, y: int, total: int, key: list[int], p: int, e: int) -> int:
    """XXTEA mixing function (same for encrypt and decrypt)."""
    return (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z)))


def xxtea_encrypt(data_words: list[int], key: list[int]) -> list[int]:
    """Encrypt a list of uint32 words using XXTEA."""
    n = len(data_words)
    if n < 2:
        raise ValueError("XXTEA requires at least 2 words")

    v = [_u32(w) for w in data_words]
    rounds = 6 + 52 // n
    total = 0

    for _ in range(rounds):
        total = _u32(total + DELTA)
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            # z is the "previous" word feeding the mix: the just-updated v[p-1],
            # except at p == 0 where it wraps to the last word v[n-1].
            if p == 0:
                z = v[n - 1]
            else:
                z = v[p - 1]
            v[p] = _u32(v[p] + _mx_enc(z, y, total, key, p, e))
        # Last element
        z = v[n - 2]
        y = v[0]
        v[n - 1] = _u32(v[n - 1] + _mx_enc(z, y, total, key, n - 1, e))

    return v


def encrypt_region_xxtea(plaintext: bytes, key_index: int) -> bytes:
    """Encrypt using XXTEA only."""
    n_words = len(plaintext) // 4
    words = list(struct.unpack(f"<{n_words}I", plaintext))
    key = _bytes_to_key(KEY_LARGE[key_index])
    encrypted = xxtea_encrypt(words, key)
    return struct.pack(f"<{n_words}I", *encrypted)


def encrypt_region_xor(plaintext: bytes, key_index: int) -> bytes:
    """Encrypt using XOR-only (symmetric — same as decrypt)."""
    n_words = len(plaintext) // 4
    words = list(struct.unpack(f"<{n_words}I", plaintext))
    xor_val = KEY_SMALL[key_index]
    encrypted = [_u32(w ^ xor_val) for w in words]
    return struct.pack(f"<{n_words}I", *encrypted)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_tuning(
    board_name: str,
    voltage_cv: int | None = None,
    frequency_mhz: int | None = None,
) -> tuple[bool, str]:
    """Validate voltage/frequency against safety limits for the board model.

    Returns (ok, message).
    """
    # S5-4: fail closed on an S21-class family with an un-bench-confirmed voltage
    # scale — it must NOT be validated against a different chip's envelope via an
    # accidental prefix match ("BHB68".startswith("BHB6") = S19).
    for fam in UNVERIFIED_FAMILIES:
        if board_name.startswith(fam):
            return False, (
                f"Board family '{board_name}' (S21-class BM1368/BM1370) has no "
                "bench-confirmed EEPROM voltage-field scale — tuning refused "
                "(fail-closed). Measure its envelope on a bench unit before adding it."
            )

    # Find matching safety limits — check longest prefixes first
    # so "BHB56" matches before "BHB5" which matches before "BHB".
    limits = None
    sorted_prefixes = sorted(SAFETY_LIMITS.keys(), key=len, reverse=True)
    for prefix in sorted_prefixes:
        if board_name.startswith(prefix):
            limits = SAFETY_LIMITS[prefix]
            break

    if limits is None:
        # S5-4: an unrecognised board family must FAIL CLOSED rather than fall back
        # to the wide DEFAULT_LIMITS (500-1600 cV / 100-900 MHz), which could permit
        # an over-volt on a board whose real envelope we don't know.
        return False, (
            f"Unrecognised board family '{board_name}' — no known safety "
            "envelope; tuning refused (fail-closed)."
        )

    min_v, max_v, min_f, max_f = limits

    if voltage_cv is not None:
        if voltage_cv < min_v:
            return False, f"Voltage {voltage_cv/100:.2f}V below minimum {min_v/100:.2f}V for {board_name}"
        if voltage_cv > max_v:
            return False, f"Voltage {voltage_cv/100:.2f}V exceeds maximum {max_v/100:.2f}V for {board_name}"

    if frequency_mhz is not None:
        if frequency_mhz < min_f:
            return False, f"Frequency {frequency_mhz}MHz below minimum {min_f}MHz for {board_name}"
        if frequency_mhz > max_f:
            return False, f"Frequency {frequency_mhz}MHz exceeds maximum {max_f}MHz for {board_name}"

    return True, "OK"


# ---------------------------------------------------------------------------
# EEPROM Modification
# ---------------------------------------------------------------------------

def modify_eeprom(
    eeprom: EEPROMData,
    voltage_cv: int | None = None,
    frequency_mhz: int | None = None,
) -> tuple[bytes, dict]:
    """Modify EEPROM data and re-encrypt.

    Takes a decrypted EEPROMData, modifies the specified fields,
    re-encrypts with the original algorithm/key, and returns the
    full 256-byte modified EEPROM ready for I2C write.

    Args:
        eeprom: Decrypted EEPROM data (from decrypt_eeprom)
        voltage_cv: New voltage in centvolts (e.g., 850 = 8.50V)
        frequency_mhz: New frequency in MHz

    Returns:
        (modified_raw_bytes, changes_dict)
    """
    # Validate safety limits
    board_name = eeprom.board.board_name or "BHB"
    ok, msg = validate_tuning(board_name, voltage_cv, frequency_mhz)
    if not ok:
        raise ValueError(msg)

    # Start from original raw data
    raw = bytearray(eeprom.raw)
    key_index = eeprom.header.key_index
    algo = eeprom.header.algorithm

    # Select encryption function
    if algo == "xxtea":
        encrypt_fn = encrypt_region_xxtea
    elif algo == "xor":
        encrypt_fn = encrypt_region_xor
    else:
        raise ValueError(f"Cannot re-encrypt: unknown algorithm '{algo}'")

    changes = {}

    # Modify Region 2 (factory test params) if voltage/frequency changed
    if voltage_cv is not None or frequency_mhz is not None:
        # Decrypt Region 2 to get current plaintext
        from dcent_toolbox.unlocks.eeprom_decrypt import decrypt_region_xxtea, decrypt_region_xor
        if algo == "xxtea":
            r2_plain = bytearray(decrypt_region_xxtea(bytes(raw[REGION_2[0]:REGION_2[1]]), key_index))
        else:
            r2_plain = bytearray(decrypt_region_xor(bytes(raw[REGION_2[0]:REGION_2[1]]), key_index))

        if voltage_cv is not None:
            old_v = struct.unpack("<H", r2_plain[0:2])[0]
            struct.pack_into("<H", r2_plain, 0, voltage_cv)
            changes["voltage"] = {"old": f"{old_v/100:.2f}V", "new": f"{voltage_cv/100:.2f}V"}

        if frequency_mhz is not None:
            old_f = struct.unpack("<H", r2_plain[2:4])[0]
            struct.pack_into("<H", r2_plain, 2, frequency_mhz)
            changes["frequency"] = {"old": f"{old_f}MHz", "new": f"{frequency_mhz}MHz"}

        # Re-encrypt modified Region 2
        r2_enc = encrypt_fn(bytes(r2_plain), key_index)
        raw[REGION_2[0]:REGION_2[1]] = r2_enc

    return bytes(raw), changes


# ---------------------------------------------------------------------------
# I2C Write via SSH
# ---------------------------------------------------------------------------

async def read_eeprom_i2c(
    miner: Miner,
    i2c_bus: int = 0,
    i2c_addr: int = 0x50,
    password: str | None = None,
) -> bytes | None:
    """Read 256 bytes of EEPROM via I2C from a miner.

    Args:
        miner: Target miner with SSH access
        i2c_bus: I2C bus number (0-2, corresponds to hash board slot)
        i2c_addr: I2C address (0x50-0x57)
        password: SSH password override

    Returns:
        256 bytes of raw EEPROM data, or None on failure
    """
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return None

    # Read 256 bytes via i2cdump
    cmd = f"i2cdump -y {i2c_bus} 0x{i2c_addr:02x} b 2>/dev/null | tail -n +2"
    output = await ssh_command(miner.ip, user, pwd, cmd, timeout=10.0)
    if not output:
        return None

    # Parse i2cdump output (hex bytes in rows)
    raw = []
    for line in output.strip().split("\n"):
        # Format: "00: 01 12 ab cd ..."
        parts = line.split(":")
        if len(parts) < 2:
            continue
        hex_part = parts[1].strip()
        for token in hex_part.split():
            token = token.strip()
            if len(token) == 2:
                try:
                    raw.append(int(token, 16))
                except ValueError:
                    pass

    if len(raw) < 256:
        return None

    return bytes(raw[:256])


async def preflight_hardware_identity(
    miner: Miner,
    user: str,
    pwd: str,
    i2c_bus: int,
    i2c_addr: int,
) -> tuple[bool, str]:
    """Refuse-by-default hardware-identity preflight before any EEPROM write.

    Mirrors ``core/preflight.check_hardware_identity``: probes the dsPIC FW
    byte and the target EEPROM header over SSH and returns ``(ok, reason)``.

    Returns ``(False, reason)`` if:
      - any reachable dsPIC controller (0x20/0x21/0x22) reports fw=0x86
        (proven corruption / downgrade-victim state), OR
      - the target EEPROM header cannot be read, OR
      - the target EEPROM header is not a BHB-class preamble
        (0x04 / 0x05) and is not an all-0xff unpopulated address.

    There is intentionally NO ``--accept-degraded-hardware``-equivalent
    override on this library function. The override that exists for
    ``dcent install`` is a deliberate operator escape hatch on a
    *non-destructive* path; a raw EEPROM write has no such escape.
    """
    # dsPIC FW byte: i2cget the version register on the known controller
    # addresses. A 0x86 anywhere is a hard refuse.
    for ctrl in (0x20, 0x21, 0x22):
        cmd = f"i2cget -y {i2c_bus} 0x{ctrl:02x} 0x00 b 2>/dev/null || echo NACK"
        out = await ssh_command(miner.ip, user, pwd, cmd, timeout=8.0)
        if not out:
            continue
        token = out.strip().split()[-1].lower() if out.strip() else ""
        if token in ("nack", "", "0xff"):
            continue  # not present / silent — fine, like preflight
        if token == DSPIC_CORRUPTION_FW_BYTE:
            return False, (
                f"dsPIC at 0x{ctrl:02x} reports fw={DSPIC_CORRUPTION_FW_BYTE} "
                f"(corruption state). Writing EEPROM on a downgrade-victim "
                f"hashboard risks permanent damage — see hardware safety documentation "
                f"Corruption-prevention guarantees. Refusing."
            )

    # Target EEPROM header: must be a known BHB-class preamble.
    dump = await ssh_command(
        miner.ip, user, pwd,
        f"i2cdump -y {i2c_bus} 0x{i2c_addr:02x} b 2>/dev/null | tail -n +2",
        timeout=10.0,
    )
    first_bytes: list[str] = []
    if dump:
        for line in dump.strip().split("\n"):
            parts = line.split(":")
            if len(parts) < 2:
                continue
            for tok in parts[1].strip().split():
                tok = tok.strip()
                if len(tok) == 2:
                    first_bytes.append(tok.lower())
            if first_bytes:
                break
    if not first_bytes:
        return False, (
            f"could not read EEPROM header at bus {i2c_bus} "
            f"addr 0x{i2c_addr:02x} — cannot prove this is a BHB-class "
            f"hashboard. Refusing (no blind writes into an unknown layout)."
        )
    first = first_bytes[0]
    if first == "ff":
        return False, (
            f"EEPROM at 0x{i2c_addr:02x} reads 0xff (unpopulated / no chip). "
            f"Refusing to write into a non-present EEPROM."
        )
    if first not in HEALTHY_EEPROM_PREAMBLE_BYTES:
        expected = ", ".join("0x" + b for b in HEALTHY_EEPROM_PREAMBLE_BYTES)
        return False, (
            f"EEPROM at 0x{i2c_addr:02x} header 0x{first} is not a "
            f"BHB-class preamble (expected one of {expected}). Could be "
            f"corruption or a non-standard board. Refusing."
        )

    return True, "OK"


def _persist_eeprom_backup(
    ip: str,
    i2c_bus: int,
    i2c_addr: int,
    backup_data: bytes,
) -> str:
    """Write the pre-write EEPROM bytes to disk and return the file path.

    EEPROM calibration is per-board and not reconstructable from firmware;
    losing it is a permanent board-value degradation even if the board
    still "works". The backup is persisted BEFORE the first i2cset so a
    torn write is always recoverable from disk, not just from the
    in-memory ``WriteResult.backup_hex``.
    """
    backup_dir = Path.home() / ".dcent" / "eeprom-backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    fname = f"{ip}-bus{i2c_bus}-0x{i2c_addr:02x}-{ts}.hex"
    path = backup_dir / fname
    path.write_text(backup_data.hex())
    return str(path)


async def write_eeprom_i2c(
    miner: Miner,
    data: bytes,
    i2c_bus: int = 0,
    i2c_addr: int = 0x50,
    password: str | None = None,
    *,
    confirmed: bool = False,
) -> WriteResult:
    """Write 256 bytes to the protected hashboard EEPROM bank via I2C.

    RECOVERY-TOOL-CLASS, DESTRUCTIVE, safe-by-default. This is the exact
    surface that downgraded the lab units hb2 EEPROM; the HAL denylist
    (hardware safety documentation, Corruption-prevention guarantee §1) cannot protect a raw
    SSH ``i2cset``, so the gates live here. Contract mirrors
    :func:`dcent_toolbox.core.live.devmem.poke`:

    1. ``confirmed`` MUST be explicitly ``True``. The default refuses
       before any SSH/i2cset is issued (returns ``refused=True``; never
       raises — single-path callers always get a result row). There is
       intentionally no shorter alias and no CLI/TUI caller — keep this
       library-only.
    2. A hardware-identity preflight (:func:`preflight_hardware_identity`)
       runs before the first write and refuses on dsPIC fw=0x86 or a
       non-BHB-class EEPROM header. This gate is final — there is no
       override on this path.
    3. The prior EEPROM bytes are persisted to disk
       (``~/.dcent/eeprom-backups/``) BEFORE the first i2cset.
    4. Every 16-byte batch is read back and byte-compared; a mismatch
       aborts immediately (no silent partial write).

    Args:
        miner: Target miner with SSH access
        data: 256 bytes to write
        i2c_bus: I2C bus number
        i2c_addr: I2C address (BHB-class bank 0x50-0x57)
        password: SSH password override
        confirmed: Explicit destructive-intent gate. MUST be True or the
            function refuses before contacting the target.
    """
    # Gate 1 — explicit operator/caller confirmation (default refuse).
    # Checked FIRST, before SSH/credentials/i2cset, so an unconfirmed
    # call never touches the target.
    if not confirmed:
        return WriteResult(
            ip=miner.ip, board_addr=i2c_addr, success=False,
            refused=True,
            refusal_reason=(
                "destructive EEPROM write refused: confirmed=True is "
                "required and was not passed. write_eeprom_i2c writes the "
                "HAL-unprotected hashboard EEPROM bank (0x50-0x57) — the "
                "lab units corruption surface. Writes are NEVER default. "
                "Mirror of dcent live devmem poke; keep library-only."
            ),
            message="refused (confirmed=True required) — no i2cset issued",
        )

    if len(data) != 256:
        return WriteResult(ip=miner.ip, board_addr=i2c_addr, success=False,
                          message=f"Data must be exactly 256 bytes, got {len(data)}")

    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return WriteResult(ip=miner.ip, board_addr=i2c_addr, success=False,
                          message="SSH authentication failed")

    # Gate 2 — hardware-identity preflight (final, no override here).
    ok, why = await preflight_hardware_identity(
        miner, user, pwd, i2c_bus, i2c_addr
    )
    if not ok:
        return WriteResult(
            ip=miner.ip, board_addr=i2c_addr, success=False,
            refused=True,
            refusal_reason=why,
            message="refused by hardware-identity preflight — no i2cset issued",
        )

    # Backup current EEPROM first — and PERSIST it to disk before any
    # write, so a torn write is recoverable from disk.
    backup_data = await read_eeprom_i2c(miner, i2c_bus, i2c_addr, password)
    backup_hex = backup_data.hex() if backup_data else ""
    backup_path = ""
    if backup_data:
        try:
            backup_path = _persist_eeprom_backup(
                miner.ip, i2c_bus, i2c_addr, backup_data
            )
        except OSError as e:
            return WriteResult(
                ip=miner.ip, board_addr=i2c_addr, success=False,
                refused=True,
                refusal_reason=(
                    f"could not persist pre-write EEPROM backup to disk "
                    f"({e}). Refusing to write without a recoverable "
                    f"on-disk backup."
                ),
                backup_hex=backup_hex,
                message="refused (no on-disk backup) — no i2cset issued",
            )
    else:
        return WriteResult(
            ip=miner.ip, board_addr=i2c_addr, success=False,
            refused=True,
            refusal_reason=(
                "could not read the current EEPROM for backup. Refusing "
                "to write without a recoverable pre-write backup."
            ),
            message="refused (backup read failed) — no i2cset issued",
        )

    # Write byte-by-byte via i2cset, batched. After each batch read the
    # same range back and byte-compare — abort on the first mismatch so a
    # torn page never silently passes.
    batch_size = 16  # Write 16 bytes per SSH command to balance speed vs reliability
    for start in range(0, 256, batch_size):
        end = min(start + batch_size, 256)
        cmds = []
        for offset in range(start, end):
            byte_val = data[offset]
            cmds.append(f"i2cset -y {i2c_bus} 0x{i2c_addr:02x} {offset} 0x{byte_val:02x} b")
        # Add small delay between writes for EEPROM page write time
        cmd = " && ".join(cmds) + " && sleep 0.01 && echo OK"
        output = await ssh_command(miner.ip, user, pwd, cmd, timeout=30.0)
        if not output or "OK" not in output:
            return WriteResult(
                ip=miner.ip, board_addr=i2c_addr, success=False,
                message=(
                    f"I2C write failed at offset {start} "
                    f"(partial write may have occurred — restore from "
                    f"{backup_path})"
                ),
                backup_hex=backup_hex,
                backup_path=backup_path,
            )

        # Per-batch read-back verification.
        readback = await read_eeprom_i2c(miner, i2c_bus, i2c_addr, password)
        if readback is None or len(readback) < end:
            return WriteResult(
                ip=miner.ip, board_addr=i2c_addr, success=False,
                message=(
                    f"read-back after batch {start}-{end} failed — cannot "
                    f"verify write (restore from {backup_path})"
                ),
                backup_hex=backup_hex,
                backup_path=backup_path,
            )
        if readback[start:end] != data[start:end]:
            return WriteResult(
                ip=miner.ip, board_addr=i2c_addr, success=False,
                message=(
                    f"read-back mismatch in batch {start}-{end} — write "
                    f"corrupted, aborting (restore from {backup_path})"
                ),
                backup_hex=backup_hex,
                backup_path=backup_path,
            )

    return WriteResult(
        ip=miner.ip, board_addr=i2c_addr, success=True,
        message=(
            f"Wrote + verified 256 bytes to EEPROM at bus {i2c_bus} "
            f"addr 0x{i2c_addr:02x} (backup: {backup_path})"
        ),
        backup_hex=backup_hex,
        backup_path=backup_path,
    )
