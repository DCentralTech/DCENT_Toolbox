"""Tests for the wave 5b firmware-filter contract.

Covers :func:`dcent_toolbox.tui.tools.tool_applies_to`, the retrofit on
every existing ToolSpec, and the bulk-selection eligibility rule.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.tools import (
    ToolSpec,
    list_tools,
    tool_applies_to,
)


def _spec(applies: tuple[str, ...]) -> ToolSpec:
    """Construct a minimal-but-valid ToolSpec for a filter test."""
    return ToolSpec(
        name=f"_fake_{'_'.join(applies) or 'all'}",
        title="fake",
        risk="read",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=False,
        applies_to_firmware=applies,
    )


def test_no_filter_applies_to_everything():
    s = _spec(())
    assert tool_applies_to(s, "stock") is True
    assert tool_applies_to(s, "vnish") is True
    assert tool_applies_to(s, "bitaxe") is True
    assert tool_applies_to(s, "luxos") is True
    assert tool_applies_to(s, None) is True


def test_bitaxe_only_filter_rejects_stock():
    s = _spec(("bitaxe",))
    assert tool_applies_to(s, "stock") is False


def test_bitaxe_only_filter_accepts_bitaxe():
    s = _spec(("bitaxe",))
    assert tool_applies_to(s, "bitaxe") is True


def test_unknown_firmware_passes_through_filter():
    """None firmware is wildcard — operator can fingerprint first."""
    s = _spec(("bitaxe",))
    assert tool_applies_to(s, None) is True


def test_bitmain_family_filter_accepts_each_member():
    fam = ("stock", "braiinsos", "vnish", "dcentos", "luxos")
    s = _spec(fam)
    for fw in fam:
        assert tool_applies_to(s, fw) is True, fw
    assert tool_applies_to(s, "bitaxe") is False


def _applies_to_all(spec: ToolSpec, firmwares: list) -> bool:
    return all(tool_applies_to(spec, fw) for fw in firmwares)


def test_bulk_two_bitaxe_with_bitaxe_spec_eligible():
    s = _spec(("bitaxe",))
    assert _applies_to_all(s, ["bitaxe", "bitaxe"]) is True


def test_bulk_mixed_one_stock_one_bitaxe_with_bitaxe_spec_hidden():
    s = _spec(("bitaxe",))
    assert _applies_to_all(s, ["bitaxe", "stock"]) is False


def test_bulk_with_one_unknown_does_not_break_eligibility():
    s = _spec(("bitaxe",))
    assert _applies_to_all(s, ["bitaxe", None]) is True


def test_bulk_with_empty_filter_always_eligible():
    s = _spec(())
    assert _applies_to_all(s, ["stock", "vnish", "bitaxe"]) is True


def test_every_existing_spec_has_applies_to_firmware_attribute():
    """The dataclass default is an empty tuple, so every spec should
    have the attribute. We assert it's a tuple of strings so a future
    drift to e.g. a list-of-enums is caught early."""
    for spec in list_tools():
        assert isinstance(spec.applies_to_firmware, tuple), spec.name
        for fw in spec.applies_to_firmware:
            assert isinstance(fw, str), f"{spec.name}: non-str fw {fw!r}"


def test_firmware_strings_match_FirmwareType_values():
    """No filter spec uses a string the FirmwareType enum doesn't know."""
    from dcent_toolbox.core.miner import FirmwareType

    valid = {fw.value for fw in FirmwareType}
    for spec in list_tools():
        for fw in spec.applies_to_firmware:
            assert fw in valid, (
                f"{spec.name} declares applies_to_firmware {fw!r} "
                f"which is not a FirmwareType value (known: {sorted(valid)})"
            )


# Targeted spot-checks: the task's explicit expectations.
_EXPECTED_FILTERS = {
    "axe-flash-usb":            ("bitaxe",),
    "axe-ota":                  ("bitaxe",),
    "install-dcentaxe-wizard":  ("bitaxe",),
    "clean":                    ("vnish",),
    "unlock":                   ("stock", "vnish"),
    "flash":                    ("stock", "vnish"),
    "flash-usb":                ("bitaxe",),
    "execute":                  ("stock", "vnish"),
    "scan":                     (),
    "detect":                   (),
    "info":                     (),
    "password":                 (),
    "build":                    (),
}


@pytest.mark.parametrize("name,expected", list(_EXPECTED_FILTERS.items()))
def test_known_spec_filters(name: str, expected):
    by_name = {s.name: s for s in list_tools()}
    assert name in by_name, f"missing spec {name}"
    assert by_name[name].applies_to_firmware == expected, (
        f"{name}: got {by_name[name].applies_to_firmware}, expected {expected}"
    )


def test_bitmain_family_filters_include_stock_and_dcentos():
    """At least the obvious Bitmain-family entries filter to the full set."""
    targets = {"audit", "install", "reboot", "diagnose"}
    by_name = {s.name: s for s in list_tools() if s.name in targets}
    for name in targets:
        assert name in by_name, name
        got = by_name[name].applies_to_firmware
        for fw in ("stock", "braiinsos", "vnish", "dcentos"):
            assert fw in got, f"{name}: missing {fw} in {got}"
