# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A09 — BB uImage magic validation unit tests.

Validates that:

* A uImage starting with the upstream ARM magic ``0x27051956`` triggers a
  BLOCKER (would hard-brick the Bitmain S19j Pro BeagleBone board at bootm).
* A uImage starting with the correct Bitmain AM335x magic ``0x27053956``
  passes (returns INFO / PASS).
* Too-short data (fewer than 4 bytes) triggers a BLOCKER with an
  informative message.

All tests are offline — no miner or I²C is contacted.

Source: goldmine finding s6-IC-3.
"""

from __future__ import annotations

import struct

import pytest

from dcent_toolbox.bitmain_bb.bitmain_bb_install import (
    BB_UIMAGE_MAGIC,
    UPSTREAM_UIMAGE_MAGIC,
    validate_bb_uimage_magic,
)
from dcent_toolbox.core.preflight import Severity


# ---------------------------------------------------------------------------
# Helper: build a minimal fake uImage header with a given magic
# ---------------------------------------------------------------------------


def _make_uimage_header(magic: int, extra_bytes: int = 60) -> bytes:
    """Return ``extra_bytes + 4`` bytes whose first 4 bytes encode ``magic``
    in big-endian (matching the u-boot ``image_header`` layout)."""
    return struct.pack(">I", magic) + b"\x00" * extra_bytes


# ---------------------------------------------------------------------------
# A09 tests
# ---------------------------------------------------------------------------


class TestA09ValidateBbUimageMagic:
    """Covers validate_bb_uimage_magic() for all relevant cases."""

    def test_upstream_magic_is_blocker(self):
        """0x27051956 (upstream u-boot) must produce a BLOCKER."""
        data = _make_uimage_header(UPSTREAM_UIMAGE_MAGIC)
        result = validate_bb_uimage_magic(data)
        assert result.severity == Severity.BLOCKER, (
            "upstream uImage magic 0x27051956 must be a BLOCKER on the BB path"
        )

    def test_upstream_magic_blocker_mentions_hint(self):
        """The BLOCKER detail for 0x27051956 must mention the upstream magic
        value so operators understand why the check failed."""
        data = _make_uimage_header(UPSTREAM_UIMAGE_MAGIC)
        result = validate_bb_uimage_magic(data)
        # The detail should call out 0x27051956 by value or description.
        assert "27051956" in result.detail.lower() or "upstream" in result.detail.lower(), (
            "BLOCKER detail should mention the wrong magic value or 'upstream'"
        )

    def test_correct_bb_magic_is_pass(self):
        """0x27053956 (Bitmain AM335x BB magic) must return INFO / PASS."""
        data = _make_uimage_header(BB_UIMAGE_MAGIC)
        result = validate_bb_uimage_magic(data)
        assert result.severity == Severity.INFO, (
            "correct BB magic 0x27053956 must be INFO (PASS)"
        )

    def test_correct_bb_magic_detail_confirms_ok(self):
        """The INFO detail for 0x27053956 must convey that the check passed."""
        data = _make_uimage_header(BB_UIMAGE_MAGIC)
        result = validate_bb_uimage_magic(data)
        lower = result.detail.lower()
        assert any(word in lower for word in ("ok", "safe", "match", "correct")), (
            "INFO detail should confirm the image is OK to flash"
        )

    def test_too_short_data_is_blocker(self):
        """Fewer than 4 bytes must produce a BLOCKER (cannot read magic)."""
        result = validate_bb_uimage_magic(b"\x27\x05")
        assert result.severity == Severity.BLOCKER

    def test_empty_data_is_blocker(self):
        """Empty bytes must produce a BLOCKER."""
        result = validate_bb_uimage_magic(b"")
        assert result.severity == Severity.BLOCKER

    def test_unknown_magic_is_blocker(self):
        """Any magic value other than 0x27053956 must produce a BLOCKER."""
        data = _make_uimage_header(0xDEADBEEF)
        result = validate_bb_uimage_magic(data)
        assert result.severity == Severity.BLOCKER

    def test_bb_uimage_magic_constant_value(self):
        """Pin the BB magic constant so a future edit is visible in tests."""
        assert BB_UIMAGE_MAGIC == 0x27053956

    def test_upstream_uimage_magic_constant_value(self):
        """Pin the upstream magic constant."""
        assert UPSTREAM_UIMAGE_MAGIC == 0x27051956

    def test_exactly_4_bytes_of_bb_magic_is_pass(self):
        """Minimal 4-byte input with correct magic must pass."""
        data = struct.pack(">I", BB_UIMAGE_MAGIC)
        result = validate_bb_uimage_magic(data)
        assert result.severity == Severity.INFO
