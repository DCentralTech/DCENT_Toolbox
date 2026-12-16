"""Tests for the host-side retired-unit preflight gate (W1.6, 2026-05-07).

These tests exercise `dcent_toolbox.preflight.retired.check_retired` and
related helpers. They DO NOT touch the network, SSH, or any miner state.
The gate runs in `dcent install`'s GATHER_STATE phase before any
target-contacting probe, so the tests are pure host-side lookups.
"""

from __future__ import annotations

import json
import re

import pytest

from dcent_toolbox.preflight.retired import (
    PRIVATE_RETIRED_MAC_REGISTRY_ENV,
    RETIRED_MACS,
    RetirementInfo,
    canonicalize_mac,
    check_retired,
    format_block_message,
)


# ---------------------------------------------------------------------------
# canonicalize_mac
# ---------------------------------------------------------------------------


def test_canonicalize_mac_empty_returns_empty():
    assert canonicalize_mac("") == ""


def test_canonicalize_mac_lowercases_and_normalizes_separators():
    assert canonicalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
    assert canonicalize_mac("aa-BB-cc-DD-ee-FF") == "aa:bb:cc:dd:ee:ff"


def test_canonicalize_mac_accepts_unbroken_hex():
    assert canonicalize_mac("AABBCCDDEEFF") == "aa:bb:cc:dd:ee:ff"


def test_canonicalize_mac_passes_through_non_mac_strings():
    # The placeholder sentinel must round-trip unchanged so the test
    # registry lookup keeps working while real MACs live in a private file.
    assert canonicalize_mac("__placeholder_74__") == "__placeholder_74__"


# ---------------------------------------------------------------------------
# check_retired — negative cases
# ---------------------------------------------------------------------------


def test_check_retired_returns_none_for_empty_mac():
    assert check_retired("") is None


def test_check_retired_returns_none_for_arbitrary_macs():
    # Healthy production unit — must not match.
    assert check_retired("aa:bb:cc:dd:ee:ff") is None
    assert check_retired("00:11:22:33:44:55") is None
    # All-zero / all-ff edge cases — must not match.
    assert check_retired("00:00:00:00:00:00") is None
    assert check_retired("ff:ff:ff:ff:ff:ff") is None


# ---------------------------------------------------------------------------
# check_retired — placeholder lab unit entry
# ---------------------------------------------------------------------------


def test_placeholder_74_entry_is_present_in_registry():
    """The lab unit placeholder must remain in the tracked registry.

    If this test fails after a placeholder removal, the new commit must
    also remove the corresponding `RETIRED UNITS` section in
    `the DCENT_OS firmware repo` (the doc and the registry are
    deliberately maintained in lockstep).
    """
    info = check_retired("__placeholder_74__")
    assert isinstance(info, RetirementInfo)
    assert info.label.startswith("lab unit")
    assert "S19j Pro" in info.label
    assert info.incident_date == "2026-04-29"
    assert info.last_seen_ip == "203.0.113.74"
    assert "ICSP" in info.recovery_path
    assert "RETIRED UNITS" in info.docs_anchor


def test_check_retired_normalizes_input_mac_form():
    # When the operator supplies a private registry entry, the lookup must
    # remain tolerant of MAC formatting. Simulate that here by injecting a
    # temporary canonical key and probing with several human-typed forms.
    fake_mac_canonical = "12:34:56:78:9a:bc"
    fake_info = RetirementInfo(
        mac=fake_mac_canonical,
        label="test-fake",
        reason="test",
        incident_date="2026-05-07",
        last_seen_ip="0.0.0.0",
        recovery_path="test",
        docs_anchor="test",
    )
    RETIRED_MACS[fake_mac_canonical] = fake_info
    try:
        assert check_retired("12:34:56:78:9a:bc") is fake_info
        assert check_retired("12-34-56-78-9A-BC") is fake_info
        assert check_retired("123456789ABC") is fake_info
        assert check_retired("  12:34:56:78:9A:BC  ") is fake_info
    finally:
        del RETIRED_MACS[fake_mac_canonical]


def test_check_retired_loads_private_registry_file(monkeypatch, tmp_path):
    private_mac = "02:00:00:00:00:74"
    registry = tmp_path / "retired_macs.json"
    registry.write_text(
        json.dumps(
            {
                "retired_macs": [
                    {
                        "mac": private_mac,
                        "label": "private lab unit test entry",
                        "reason": "private registry test",
                        "incident_date": "2026-07-03",
                        "last_seen_ip": "203.0.113.74",
                        "recovery_path": "private registry test recovery",
                        "docs_anchor": "private registry test docs",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(PRIVATE_RETIRED_MAC_REGISTRY_ENV, str(registry))

    info = check_retired("02-00-00-00-00-74")

    assert isinstance(info, RetirementInfo)
    assert info.mac == private_mac
    assert info.label == "private lab unit test entry"
    assert info.reason == "private registry test"


def test_private_registry_file_missing_fails_closed(monkeypatch, tmp_path):
    missing = tmp_path / "missing-retired-macs.json"
    monkeypatch.setenv(PRIVATE_RETIRED_MAC_REGISTRY_ENV, str(missing))

    with pytest.raises(RuntimeError, match="private retired MAC registry not found"):
        check_retired("02:00:00:00:00:74")


# ---------------------------------------------------------------------------
# format_block_message
# ---------------------------------------------------------------------------


def test_format_block_message_includes_mac_reason_and_docs_anchor():
    info = check_retired("__placeholder_74__")
    assert info is not None
    msg = format_block_message(info)
    assert "RETIRED" in msg
    assert "Install refused" in msg
    assert info.docs_anchor in msg


# ---------------------------------------------------------------------------
# Registry shape invariants
# ---------------------------------------------------------------------------


def test_every_registry_entry_has_required_fields():
    """Every RETIRED_MACS entry must carry operator-facing context.

    Empty strings on any field would produce a confusing CLI block
    message ("Target MAC ... is RETIRED ()."), so the registry shape
    is validated here rather than at import time.
    """
    assert len(RETIRED_MACS) >= 1
    for key, info in RETIRED_MACS.items():
        assert isinstance(info, RetirementInfo), key
        assert info.label, f"empty label for {key}"
        assert info.reason, f"empty reason for {key}"
        assert info.incident_date, f"empty incident_date for {key}"
        assert info.recovery_path, f"empty recovery_path for {key}"
        assert info.docs_anchor, f"empty docs_anchor for {key}"


def test_tracked_registry_contains_no_concrete_mac_keys():
    concrete_mac = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
    for key in RETIRED_MACS:
        assert concrete_mac.fullmatch(key) is None, key
