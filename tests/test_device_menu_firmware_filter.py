"""Tests for the DeviceActionMenu firmware filter (wave 5b).

The DeviceActionMenu now accepts a ``target_firmwares`` list — one
canonical firmware-string per target — and hides ToolSpecs whose
``applies_to_firmware`` whitelist does not include EVERY target's
firmware. Operators can toggle the filter off with Ctrl+A.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.tools import ToolSpec


def _target_spec(
    name: str,
    *,
    applies_to_firmware: tuple[str, ...] = (),
) -> ToolSpec:
    return ToolSpec(
        name=name,
        title=name,
        risk="read",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=False,
        description="test tool",
        category="test",
        applies_to_firmware=applies_to_firmware,
    )


@pytest.mark.asyncio
async def test_stock_antminer_hides_bitaxe_tools():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=20, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.10"],
            target_firmwares=["stock"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        for forbidden in (
            "axe-ota",
            "axe-flash-usb",
            "install-dcentaxe-wizard",
        ):
            assert forbidden not in eligible, f"{forbidden} leaked into stock menu"
        await app.pop_screen()


@pytest.mark.asyncio
async def test_bitaxe_hides_bitmain_tools():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=21, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.50"],
            target_firmwares=["bitaxe"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        for forbidden in (
            "clean",
            "harden",
            "unlock",
            "flash",
            "eeprom",
            "install",
            "install-dcentos-wizard",
        ):
            assert forbidden not in eligible, (
                f"{forbidden} leaked into bitaxe menu"
            )
        # And the bitaxe-only tools ARE present — including the DCENT_axe
        # install wizard meta-entry (the install ACTION for a Bitaxe), which
        # is special-cased in for a single bitaxe target despite
        # requires_target=False.
        for needed in ("axe-ota", "install-dcentaxe-wizard"):
            assert needed in eligible, f"{needed} missing from bitaxe menu"
        await app.pop_screen()


@pytest.mark.asyncio
async def test_axe_wizard_not_surfaced_for_bulk_bitaxe_selection():
    """The DCENT_axe install wizard meta-entry (supports_bulk=False) is only
    surfaced for a SINGLE bitaxe target, never a bulk selection."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=27, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.50", "192.168.1.51"],
            target_firmwares=["bitaxe", "bitaxe"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        assert "install-dcentaxe-wizard" not in eligible
        await app.pop_screen()


@pytest.mark.asyncio
async def test_vnish_target_shows_clean():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=22, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.74"],
            target_firmwares=["vnish"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        assert "clean" in eligible, "VNish-only clean tool missing on a VNish miner"
        # Bitmain-family tools also apply to VNish.
        for needed in ("audit", "harden", "unlock", "flash"):
            assert needed in eligible, f"{needed} missing on VNish target"
        # And BitAxe tools are NOT present.
        assert "axe-ota" not in eligible
        await app.pop_screen()


@pytest.mark.asyncio
async def test_ctrl_a_toggles_filter_off_shows_all():
    """Ctrl+A flips the firmware filter off — the full registry is
    surfaced again (except for the bulk/requires_target gates).
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=23, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.10"],
            target_firmwares=["stock"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        # Filter ON — bitaxe tools should be hidden.
        on_eligible = {s.name for s in menu.eligible_specs}
        assert "axe-ota" not in on_eligible
        # Toggle off via action.
        menu.action_toggle_firmware_filter()
        await pilot.pause()
        # Filter OFF — bitaxe tools should now appear.
        off_eligible = {s.name for s in menu.eligible_specs}
        assert "axe-ota" in off_eligible
        # Toggle back ON.
        menu.action_toggle_firmware_filter()
        await pilot.pause()
        back_on_eligible = {s.name for s in menu.eligible_specs}
        assert "axe-ota" not in back_on_eligible
        await app.pop_screen()


@pytest.mark.asyncio
async def test_bulk_mixed_firmware_hides_specific_tools():
    """Bulk: 1 BitAxe + 1 Stock. A bitaxe-only tool must be hidden
    because the spec doesn't apply to the stock miner."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=24, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["192.168.1.50", "192.168.1.10"],
            target_firmwares=["bitaxe", "stock"],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        # axe-ota applies only to bitaxe → hidden in mixed selection.
        assert "axe-ota" not in eligible
        # clean (vnish-only) → also hidden.
        assert "clean" not in eligible
        # info (universal) → still present.
        assert "info" in eligible
        await app.pop_screen()


@pytest.mark.asyncio
async def test_unknown_firmware_does_not_hide_anything():
    """target_firmwares=[None, None] (un-fingerprinted) → no filter applied."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=25, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["1.2.3.4"],
            target_firmwares=[None],
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        # When the target firmware is unknown, EVERY filtered tool is
        # shown — operator can run detect first.
        assert "axe-ota" in eligible
        assert "clean" in eligible
        assert "info" in eligible
        await app.pop_screen()


@pytest.mark.asyncio
async def test_no_filter_kwarg_back_compatible():
    """If the caller never passes target_firmwares, behaviour matches
    the wave-4 contract (no firmware filter applied)."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=26, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(targets=["1.2.3.4"])
        await app.push_screen(menu)
        await pilot.pause()
        eligible = {s.name for s in menu.eligible_specs}
        # All target-requiring tools are eligible because no filter is in play.
        assert "axe-ota" in eligible
        assert "clean" in eligible
        assert "info" in eligible
        await app.pop_screen()


def test_filtered_empty_state_explains_ctrl_a_escape_hatch():
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    menu = DeviceActionMenu(
        targets=["192.168.1.10"],
        specs=[_target_spec("bitaxe-only", applies_to_firmware=("bitaxe",))],
        target_firmwares=["stock"],
    )
    options = menu._compose_options()
    assert len(options) == 1
    assert options[0].id == "__empty__"
    assert getattr(options[0], "disabled", False) is True
    prompt = str(options[0].prompt)
    assert "firmware-compatible tools" in prompt.lower()
    assert "Ctrl+A" in prompt

    footer = menu._render_footer_text()
    assert "filter ON: stock" in footer
    assert "1 hidden" in footer

    menu.action_toggle_firmware_filter()
    assert [spec.name for spec in menu.eligible_specs] == ["bitaxe-only"]
    assert "filter OFF" in menu._render_footer_text()
