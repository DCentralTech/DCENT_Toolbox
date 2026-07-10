# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A07 — PIC16F1704 reset-vector integrity preflight unit tests.

Validates that:

* An i2c-style flash read with the canonical 16-byte prefix returns INFO.
* Any mismatch in that prefix triggers a BLOCKER.
* Fewer than 16 bytes always triggers a BLOCKER.
* The canonical constant is pinned byte-for-byte.

All tests are offline — no miner, I²C, or live hardware is contacted.

Source: goldmine finding s6-IC-1.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.preflight.pic_preflight import (
    PIC16F1704_RESET_VECTOR_PREFIX,
    _PREFIX_LEN,
    check_pic16f1704_reset_vector,
)
from dcent_toolbox.core.preflight import Severity


# ---------------------------------------------------------------------------
# Canonical 16-byte prefix (hardcoded in the test to pin future changes)
# ---------------------------------------------------------------------------

_CANONICAL = bytes([
    0x80, 0x31, 0x0F, 0x28, 0xFF, 0x3F, 0xFF, 0x3F,
    0x7E, 0x14, 0x80, 0x31, 0x20, 0x00, 0x7F, 0x08,
])


# ---------------------------------------------------------------------------
# A07 tests
# ---------------------------------------------------------------------------


class TestA07PicResetVector:
    """Covers check_pic16f1704_reset_vector() for all relevant cases."""

    # --- Pass cases ---

    def test_canonical_prefix_is_info(self):
        """The canonical 16-byte prefix must produce INFO (preflight OK)."""
        result = check_pic16f1704_reset_vector(_CANONICAL)
        assert result.severity == Severity.INFO, (
            "canonical reset-vector prefix must return INFO (no block)"
        )

    def test_canonical_prefix_with_trailing_bytes_is_info(self):
        """Canonical prefix followed by arbitrary bytes must still pass."""
        data = _CANONICAL + b"\x00" * 64
        result = check_pic16f1704_reset_vector(data)
        assert result.severity == Severity.INFO

    def test_canonical_prefix_detail_confirms_ok(self):
        """INFO detail must convey that the integrity check passed."""
        result = check_pic16f1704_reset_vector(_CANONICAL)
        lower = result.detail.lower()
        assert any(word in lower for word in ("match", "ok", "safe", "confirmed", "canonical")), (
            "INFO detail should confirm prefix matches canonical s6-IC-1"
        )

    # --- Failure: too-short input ---

    def test_empty_data_is_blocker(self):
        """Empty bytes must produce a BLOCKER."""
        result = check_pic16f1704_reset_vector(b"")
        assert result.severity == Severity.BLOCKER

    def test_15_bytes_is_blocker(self):
        """15 bytes (one short of required 16) must produce a BLOCKER."""
        result = check_pic16f1704_reset_vector(_CANONICAL[:15])
        assert result.severity == Severity.BLOCKER

    def test_1_byte_is_blocker(self):
        """Single byte must produce a BLOCKER."""
        result = check_pic16f1704_reset_vector(b"\x80")
        assert result.severity == Severity.BLOCKER

    def test_too_short_blocker_mentions_length(self):
        """BLOCKER for short input must mention the length constraint."""
        result = check_pic16f1704_reset_vector(b"\x80\x31")
        lower = result.detail.lower()
        assert any(word in lower for word in ("short", "16", "byte", "len", "prefix")), (
            "too-short BLOCKER detail should describe the minimum length"
        )

    # --- Failure: mismatch cases ---

    def test_all_zeros_is_blocker(self):
        """16 zero bytes must produce a BLOCKER."""
        result = check_pic16f1704_reset_vector(b"\x00" * 16)
        assert result.severity == Severity.BLOCKER

    def test_all_ff_is_blocker(self):
        """Erased flash (0xFF * 16) must produce a BLOCKER."""
        result = check_pic16f1704_reset_vector(b"\xFF" * 16)
        assert result.severity == Severity.BLOCKER

    def test_single_byte_diff_first_byte_is_blocker(self):
        """Mutating only the first byte must produce a BLOCKER."""
        mutated = bytes([_CANONICAL[0] ^ 0x01]) + _CANONICAL[1:]
        result = check_pic16f1704_reset_vector(mutated)
        assert result.severity == Severity.BLOCKER

    def test_single_byte_diff_last_byte_is_blocker(self):
        """Mutating only the last byte of the prefix must produce a BLOCKER."""
        mutated = _CANONICAL[:15] + bytes([_CANONICAL[15] ^ 0x01])
        result = check_pic16f1704_reset_vector(mutated)
        assert result.severity == Severity.BLOCKER

    def test_mismatch_blocker_mentions_expected(self):
        """BLOCKER for mismatch must mention the expected or actual bytes."""
        data = b"\xDE\xAD" * 8  # 16 bytes, clearly wrong
        result = check_pic16f1704_reset_vector(data)
        lower = result.detail.lower()
        assert any(word in lower for word in ("expected", "actual", "mismatch", "match")), (
            "mismatch BLOCKER detail should show expected vs actual bytes"
        )

    # --- Constant pinning ---

    def test_canonical_constant_matches_expected(self):
        """Pin the canonical constant byte-for-byte against the spec value."""
        assert PIC16F1704_RESET_VECTOR_PREFIX == _CANONICAL, (
            "PIC16F1704_RESET_VECTOR_PREFIX must exactly match s6-IC-1 spec bytes"
        )

    def test_prefix_length_is_16(self):
        """_PREFIX_LEN must be 16."""
        assert _PREFIX_LEN == 16

    def test_constant_length_is_16(self):
        """The constant itself must be exactly 16 bytes."""
        assert len(PIC16F1704_RESET_VECTOR_PREFIX) == 16

    # --- Re-exported from preflight package ---

    def test_importable_from_preflight_package(self):
        """The function and constant must be importable from dcent_toolbox.preflight."""
        from dcent_toolbox.preflight import (
            PIC16F1704_RESET_VECTOR_PREFIX as PKG_PREFIX,
            check_pic16f1704_reset_vector as pkg_check,
        )
        assert PKG_PREFIX == _CANONICAL
        result = pkg_check(_CANONICAL)
        assert result.severity == Severity.INFO
