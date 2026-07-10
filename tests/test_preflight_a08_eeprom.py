# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A08 — EEPROM placeholder template guard unit tests.

Validates that:

* The 12-byte placeholder template triggers a BLOCKER in the identity
  resolver (``check_eeprom_identity_not_template``).
* Real per-board EEPROM data (anything whose first 12 bytes differ from
  the template) returns INFO.
* ``is_eeprom_dump_template`` helper function agrees with the primary
  check function.
* The ``EEPROM_DUMP_TEMPLATE`` constant is pinned byte-for-byte.

All tests are offline — no miner, I²C, or file-system access occurs.

Source: goldmine finding s6-IC-2.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.preflight.eeprom_preflight import (
    EEPROM_DUMP_TEMPLATE,
    _TEMPLATE_LEN,
    check_eeprom_identity_not_template,
    is_eeprom_dump_template,
)
from dcent_toolbox.core.preflight import Severity


# ---------------------------------------------------------------------------
# Canonical template (pinned separately so a mutation is visible in tests)
# ---------------------------------------------------------------------------

_TEMPLATE = bytes([
    0xAA, 0x55, 0x33, 0xEE,
    0x41, 0x33, 0x33, 0x35,
    0x42, 0x4E, 0x4C, 0x54,
])


# ---------------------------------------------------------------------------
# Helper: make a real-looking (non-template) EEPROM dump
# ---------------------------------------------------------------------------


def _real_eeprom(extra_bytes: int = 20) -> bytes:
    """Return bytes that look like a real per-board EEPROM (not the template).

    The preamble used here is the BHB-class 0x04 header preamble that
    dcent install's preflight expects, followed by arbitrary per-board bytes.
    """
    preamble = bytes([0x04, 0x00, 0x01, 0x00])  # BHB-class header
    return preamble + b"\xAB" * (extra_bytes - len(preamble))


# ---------------------------------------------------------------------------
# A08 tests — is_eeprom_dump_template()
# ---------------------------------------------------------------------------


class TestA08IsEepromDumpTemplate:
    """Unit tests for the low-level is_eeprom_dump_template() predicate."""

    def test_exact_template_is_detected(self):
        """Exactly 12 bytes matching the template must return True."""
        assert is_eeprom_dump_template(_TEMPLATE) is True

    def test_template_with_trailing_bytes_is_detected(self):
        """Template prefix followed by extra bytes must still return True."""
        data = _TEMPLATE + b"\x00" * 100
        assert is_eeprom_dump_template(data) is True

    def test_real_eeprom_is_not_detected(self):
        """Real per-board EEPROM data must return False."""
        assert is_eeprom_dump_template(_real_eeprom()) is False

    def test_all_zeros_is_not_template(self):
        """All-zero data must not be flagged as the template."""
        assert is_eeprom_dump_template(b"\x00" * 12) is False

    def test_all_ff_is_not_template(self):
        """Erased data (0xFF bytes) must not be flagged as the template."""
        assert is_eeprom_dump_template(b"\xFF" * 12) is False

    def test_too_short_is_not_template(self):
        """Fewer than 12 bytes must not be flagged as a template match.
        (Inconclusive short read, not a confirmed template hit.)"""
        assert is_eeprom_dump_template(_TEMPLATE[:11]) is False

    def test_empty_is_not_template(self):
        """Empty bytes must return False."""
        assert is_eeprom_dump_template(b"") is False

    def test_none_is_not_template_and_does_not_crash(self):
        """A None input (a failed I²C read that returns None instead of b'')
        must return False and never raise — the install preflight must not crash
        on an unreadable EEPROM (len(None) would TypeError)."""
        assert is_eeprom_dump_template(None) is False

    def test_single_byte_mutation_is_not_template(self):
        """Changing any byte of the template must break the match."""
        for i in range(_TEMPLATE_LEN):
            mutated = bytearray(_TEMPLATE)
            mutated[i] ^= 0xFF
            assert is_eeprom_dump_template(bytes(mutated)) is False, (
                f"mutation at index {i} should break the template match"
            )


# ---------------------------------------------------------------------------
# A08 tests — check_eeprom_identity_not_template()
# ---------------------------------------------------------------------------


class TestA08CheckEepromIdentityNotTemplate:
    """Unit tests for the preflight gate function."""

    # --- Template → BLOCKER ---

    def test_template_data_is_blocker(self):
        """The 12-byte template must produce a BLOCKER."""
        result = check_eeprom_identity_not_template(_TEMPLATE)
        assert result.severity == Severity.BLOCKER, (
            "eeprom.dump placeholder template must be a BLOCKER"
        )

    def test_template_with_trailing_bytes_is_blocker(self):
        """Template prefix + extra bytes must still produce a BLOCKER."""
        result = check_eeprom_identity_not_template(_TEMPLATE + b"\x00" * 50)
        assert result.severity == Severity.BLOCKER

    def test_blocker_detail_mentions_template(self):
        """BLOCKER detail must describe the placeholder or template."""
        result = check_eeprom_identity_not_template(_TEMPLATE)
        lower = result.detail.lower()
        assert any(word in lower for word in ("template", "placeholder", "dummy")), (
            "BLOCKER detail should call out the placeholder template"
        )

    def test_blocker_detail_mentions_source_default(self):
        """BLOCKER detail should mention the default source path."""
        result = check_eeprom_identity_not_template(_TEMPLATE)
        assert "/etc/eeprom.dump" in result.detail

    def test_blocker_detail_mentions_custom_source(self):
        """BLOCKER detail should mention a custom source if provided."""
        result = check_eeprom_identity_not_template(
            _TEMPLATE, source="i2c:0x50"
        )
        assert "i2c:0x50" in result.detail

    def test_blocker_detail_mentions_hex_bytes(self):
        """BLOCKER detail should print the template hex bytes for operator clarity."""
        result = check_eeprom_identity_not_template(_TEMPLATE)
        # At least one of the first bytes of the template must appear in hex form.
        lower = result.detail.lower()
        assert "aa" in lower or "55" in lower, (
            "BLOCKER detail should show some of the template bytes as hex"
        )

    # --- Real data → INFO ---

    def test_real_eeprom_is_info(self):
        """Real per-board EEPROM data must produce INFO (proceed)."""
        result = check_eeprom_identity_not_template(_real_eeprom())
        assert result.severity == Severity.INFO

    def test_all_zeros_is_info(self):
        """All-zero bytes must produce INFO (not the template)."""
        result = check_eeprom_identity_not_template(b"\x00" * 32)
        assert result.severity == Severity.INFO

    def test_empty_is_info(self):
        """Empty bytes (too short to match template) must produce INFO.
        The caller is responsible for deciding if empty = no EEPROM;
        this guard only blocks the known-bad template pattern."""
        result = check_eeprom_identity_not_template(b"")
        assert result.severity == Severity.INFO

    def test_info_detail_indicates_safe(self):
        """INFO detail must convey that the check passed."""
        result = check_eeprom_identity_not_template(_real_eeprom())
        lower = result.detail.lower()
        assert any(word in lower for word in ("proceed", "not", "safe", "ok", "does not")), (
            "INFO detail should confirm the data is not the placeholder"
        )

    # --- Constant pinning ---

    def test_template_constant_value(self):
        """Pin EEPROM_DUMP_TEMPLATE byte-for-byte against the spec."""
        assert EEPROM_DUMP_TEMPLATE == _TEMPLATE

    def test_template_length_constant(self):
        """_TEMPLATE_LEN must be 12."""
        assert _TEMPLATE_LEN == 12

    def test_template_constant_is_12_bytes(self):
        """The constant itself must be exactly 12 bytes."""
        assert len(EEPROM_DUMP_TEMPLATE) == 12

    # --- Re-exported from preflight package ---

    def test_importable_from_preflight_package(self):
        """Symbols must be importable from dcent_toolbox.preflight."""
        from dcent_toolbox.preflight import (
            EEPROM_DUMP_TEMPLATE as PKG_TEMPLATE,
            check_eeprom_identity_not_template as pkg_check,
            is_eeprom_dump_template as pkg_is,
        )
        assert PKG_TEMPLATE == _TEMPLATE
        assert pkg_is(_TEMPLATE) is True
        assert pkg_check(_TEMPLATE).severity == Severity.BLOCKER
        assert pkg_check(_real_eeprom()).severity == Severity.INFO
