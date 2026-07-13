# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A07 — PIC16F1704 reset-vector integrity preflight (read-only).

Source: goldmine finding s6-IC-1.

The PIC16F1704 voltage controller on Bitmain am2 S19j Pro (and related)
hashboards has a canonical 16-byte application-flash prefix starting at
address 0x00 (the reset vector).  Verifying this prefix before any install
operation catches a corrupted or wrong PIC firmware early rather than after
a failed bring-up.

The check is **read-only** — it never writes to the PIC. It is a utility
guard: as of this writing it is NOT yet invoked by the install/flash preflight
pipeline (``core.preflight.run_preflight_checks`` does not collect the 16-byte
PIC application-flash prefix and never calls this function). Wiring it into
GATHER_STATE is a tracked follow-up; until then callers must invoke it
explicitly. There is no reset-vector backstop elsewhere in the pipeline, so do
NOT assume a corrupt reset vector is otherwise caught before install.

Canonical reset-vector prefix (16 bytes, hex):
    80 31 0F 28 FF 3F FF 3F 7E 14 80 31 20 00 7F 08

Source: goldmine lane s6-IC-1 (PIC16F1704 gpdasm analysis,
internal development notes).
"""

from __future__ import annotations

from dcent_toolbox.core.preflight import PreflightCheck, Severity

# ---------------------------------------------------------------------------
# Canonical PIC16F1704 reset-vector prefix.
#
# These 16 bytes appear at program-memory address 0x0000 (the RESET vector)
# in all known-good S19j Pro / am2 PIC16F1704 application images.
# Source: goldmine s6-IC-1 gpdasm analysis of the stock PIC flash.
# ---------------------------------------------------------------------------

PIC16F1704_RESET_VECTOR_PREFIX: bytes = bytes([
    0x80, 0x31, 0x0F, 0x28, 0xFF, 0x3F, 0xFF, 0x3F,
    0x7E, 0x14, 0x80, 0x31, 0x20, 0x00, 0x7F, 0x08,
])

_PREFIX_LEN: int = len(PIC16F1704_RESET_VECTOR_PREFIX)  # 16 bytes


def check_pic16f1704_reset_vector(pic_flash_prefix: bytes) -> PreflightCheck:
    """Check the PIC16F1704 application-flash reset vector.

    Compares the first ``_PREFIX_LEN`` (16) bytes of *pic_flash_prefix*
    against the canonical reset-vector bytes derived from s6-IC-1.

    This function is read-only: it never issues any I²C write, RESET, or
    erase command.  Call it with the raw bytes returned by an ``i2cdump``
    or ``i2ctransfer`` read of the PIC application-flash region
    (I²C addresses 0x55–0x57 on am2).

    Args:
        pic_flash_prefix: Raw bytes from a non-destructive PIC flash read.
            Must contain at least 16 bytes.

    Returns:
        A :class:`~dcent_toolbox.core.preflight.PreflightCheck` with
        severity BLOCKER (mismatch / too-short) or INFO (canonical prefix
        confirmed).
    """
    if len(pic_flash_prefix) < _PREFIX_LEN:
        return PreflightCheck(
            Severity.BLOCKER,
            "A07: PIC flash read too short",
            (
                f"Expected at least {_PREFIX_LEN} bytes from the PIC16F1704 "
                f"application-flash prefix; got {len(pic_flash_prefix)}. "
                "Cannot verify reset-vector integrity."
            ),
        )

    actual = pic_flash_prefix[:_PREFIX_LEN]
    if actual == PIC16F1704_RESET_VECTOR_PREFIX:
        return PreflightCheck(
            Severity.INFO,
            "A07: PIC16F1704 reset-vector prefix matches canonical",
            (
                "First 16 bytes of PIC application flash match the canonical "
                "S19j Pro PIC16F1704 reset-vector prefix (s6-IC-1). "
                "PIC integrity confirmed; safe to proceed with install."
            ),
        )

    actual_hex = " ".join(f"{b:02x}" for b in actual)
    expected_hex = " ".join(f"{b:02x}" for b in PIC16F1704_RESET_VECTOR_PREFIX)
    return PreflightCheck(
        Severity.BLOCKER,
        "A07: PIC16F1704 reset-vector mismatch — BLOCKER",
        (
            "PIC16F1704 application-flash prefix does not match the canonical "
            "reset-vector bytes. The PIC firmware is corrupted or this is the "
            "wrong PIC chip version. Do not proceed with install until the PIC "
            "firmware is verified or recovered.\n"
            f"  Expected: {expected_hex}\n"
            f"  Actual:   {actual_hex}"
        ),
    )
