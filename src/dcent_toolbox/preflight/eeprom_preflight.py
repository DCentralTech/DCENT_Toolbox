# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A08 — EEPROM placeholder-template guard (read-only).

Source: goldmine finding s6-IC-2.

Some S9-family units ship with a 12-byte ``/etc/eeprom.dump`` template file
as a placeholder.  The template contains a fixed byte pattern that looks
superficially like real EEPROM identity data but carries no per-board
information:

    aa 55 33 ee 41 33 33 35 42 4e 4c 54

If this template is accepted as the board's identity, every unit would
share the same (false) identity, which can cause:

* Corrupt per-board freq-bin / bad-core autotune decisions
* False EEPROM-hash matches in the ``dcent eeprom`` pipeline
* Silent misclassification of the board family / SKU

The guard is **always** read-only: it never writes to the EEPROM or the
filesystem.  It is a utility guard and, as of this writing, is NOT yet invoked
by the install/flash preflight pipeline (``core.preflight.run_preflight_checks``
never calls it); wiring it is a tracked follow-up. In the meantime the live
install path is still protected for the on-EEPROM case by
``core.preflight.check_hardware_identity``, which blocks a live 0x50-0x52 read
whose first byte is neither 0x04 nor 0x05 (the template's 0xAA first byte is
rejected there). The placeholder-in-a-FILE case this guard targets is what
remains uncovered until it is wired in.

Real board identity must always come from a live I²C read of the hashboard
EEPROM at addresses 0x50–0x52 (per platform: am2 → i2c-0; am3-aml → i2c-1).
This is consistent with the existing EEPROM write-protect guarantee (am2 HAL
denylist 0x50–0x57) — that guarantee protects writes; this guard protects
reads from being satisfied by a stale template.
"""

from __future__ import annotations

from dcent_toolbox.core.preflight import PreflightCheck, Severity

# ---------------------------------------------------------------------------
# A08 — eeprom.dump placeholder template
#
# Source: goldmine s6-IC-2. These 12 bytes appear in /etc/eeprom.dump on
# S9-family units where the EEPROM has never been written or read back into
# the file. They carry no per-board identity and must NEVER be used as such.
#
# ASCII interpretation of bytes 4-11: 'A335BNLT' (AM335x BeagleBone-family
# board designator baked into some early S9 control-board eeprom.dump
# templates). The leading 0xAA 0x55 0x33 0xEE magic is a Bitmain placeholder
# sentinel, not a real EEPROM header preamble.
# ---------------------------------------------------------------------------

EEPROM_DUMP_TEMPLATE: bytes = bytes([
    0xAA, 0x55, 0x33, 0xEE,
    0x41, 0x33, 0x33, 0x35,
    0x42, 0x4E, 0x4C, 0x54,
])

_TEMPLATE_LEN: int = len(EEPROM_DUMP_TEMPLATE)  # 12 bytes


def is_eeprom_dump_template(data: bytes) -> bool:
    """Return True if *data* begins with (or equals) the placeholder template.

    Matching is prefix-based: if the first 12 bytes of *data* equal
    :data:`EEPROM_DUMP_TEMPLATE` this function returns ``True`` regardless of
    any trailing bytes.  An input shorter than 12 bytes never matches
    (a truncated read is inconclusive, not a template hit).
    """
    if not data:
        # None or empty: a failed / absent EEPROM read is inconclusive, NOT a
        # template hit. `len(None)` would raise TypeError, so an I²C probe that
        # returns None on failure must not crash the install preflight — it is
        # simply "not the placeholder" (the separate degraded-hardware / BHB-
        # preamble gate is what blocks an unreadable EEPROM).
        return False
    return (
        len(data) >= _TEMPLATE_LEN
        and data[:_TEMPLATE_LEN] == EEPROM_DUMP_TEMPLATE
    )


def check_eeprom_identity_not_template(
    eeprom_data: bytes,
    *,
    source: str = "/etc/eeprom.dump",
) -> PreflightCheck:
    """Guard against the eeprom.dump placeholder being used as board identity.

    Rejects *eeprom_data* with a BLOCKER when it begins with the known
    12-byte placeholder template.  A real, per-board EEPROM read must be
    used instead (live I²C at 0x50-0x52 on the appropriate bus).

    This check is **read-only** — it never contacts the miner or modifies
    any file.

    Args:
        eeprom_data: Bytes from an EEPROM source (file, SSH cat, I²C read).
        source: Human-readable description of where *eeprom_data* came from
            (used in the detail message only).

    Returns:
        A :class:`~dcent_toolbox.core.preflight.PreflightCheck` with:

        * ``Severity.BLOCKER`` — data is the placeholder template.
        * ``Severity.INFO``    — data does not match the template (acceptable).
    """
    if is_eeprom_dump_template(eeprom_data):
        template_hex = " ".join(f"{b:02x}" for b in EEPROM_DUMP_TEMPLATE)
        return PreflightCheck(
            Severity.BLOCKER,
            "A08: EEPROM identity is the placeholder template — BLOCKER",
            (
                f"The EEPROM data from '{source}' matches the 12-byte "
                "eeprom.dump placeholder template "
                f"({template_hex}). "
                "This template carries no per-board identity information; "
                "using it would assign a false shared identity to every unit "
                "that has not had its EEPROM read. "
                "Require a live I²C read (0x50-0x52) before proceeding."
            ),
        )

    return PreflightCheck(
        Severity.INFO,
        "A08: EEPROM identity is not the placeholder template",
        (
            f"EEPROM data from '{source}' does not match the known "
            "placeholder template. Proceed with normal identity resolution."
        ),
    )
