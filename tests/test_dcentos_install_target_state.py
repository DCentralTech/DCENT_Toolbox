from __future__ import annotations

from dcent_toolbox.core import board_catalog
from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.route_registry import find_route_by_id, render_route_table
from dcent_toolbox.core.support_matrix import build_support_matrix_dict
from dcent_toolbox.tui.tools import list_tools, tool_applies_to


DISABLED_ROUTE_IDS = {
    "stock-whatsminer-m60s-evidence-gap": "whatsminer",
    "stock-avalon-q-k230-evidence-gap": "avalon",
    "stock-avalon-nano3-evidence-gap": "avalon",
    "stock-innosilicon-t2tz-evidence-gap": "innosilicon",
}


def test_dcent_os_disabled_family_install_targets_are_visible():
    rows = {route.route_id: route for route in map(find_route_by_id, DISABLED_ROUTE_IDS)}
    assert set(rows) == set(DISABLED_ROUTE_IDS)

    for route_id, expected_family in DISABLED_ROUTE_IDS.items():
        route = rows[route_id]
        assert route is not None
        payload = route.to_dict()
        assert payload["is_dcent_os_install"] is True
        assert payload["install_enabled"] is False
        assert payload["install_target_state"] == "disabled_coming_later"
        assert route.required_capabilities == ()
        assert route.transports == ()
        assert route.install_method == ""
        assert expected_family in route.board_family or expected_family in route.board_target

    # 2026-09 reconciliation (22d9a553a): the compact terminal table view
    # replaced install_state with availability/maturity; install_state stays
    # in the wide view, which is what this visibility pin asserts.
    table = render_route_table(list(rows.values()), fmt="table", wide=True)
    assert "install_state" in table.splitlines()[0]
    assert "disabled_coming_later" in table


def test_enabled_families_keep_dcent_os_install_state_enabled():
    by_id = {fact.route_id: fact for fact in iter_install_support_facts()}
    for route_id in (
        "braiinsos-am1-s9-ubi_replace",
        "braiinsos-am2-s19jpro-zynq-persistent-lab",
        "dcentos-esp-bitaxe-gamma-ota-usb",
    ):
        fact = by_id[route_id]
        state = fact.install_target_state or board_catalog.install_target_state_for_board_family(
            fact.board_family
        )
        assert fact.is_dcent_os_install is True
        assert state == "enabled"


def test_board_catalog_and_support_matrix_share_install_target_state():
    assert board_catalog.device_family_for_board_target("am1-s9") == "antminer"
    assert board_catalog.install_target_state_for_board_target("am1-s9") == "enabled"
    assert board_catalog.device_family_for_board_target("bitaxe-gamma") == "esp"
    assert board_catalog.install_target_state_for_board_target("bitaxe-gamma") == "enabled"
    assert board_catalog.device_family_for_board_target("whatsminer-m60s") == "whatsminer"
    assert (
        board_catalog.install_target_state_for_board_target("whatsminer-m60s")
        == "disabled_coming_later"
    )
    assert board_catalog.device_family_for_board_target("avalon-q-k230") == "avalon"
    assert (
        board_catalog.install_target_state_for_board_target("avalon-q-k230")
        == "disabled_coming_later"
    )
    assert board_catalog.device_family_for_board_target("innosilicon-t2tz") == "innosilicon"

    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )

    for profile in held_xilinx_media_profiles():
        # am2-s17plus / am2-t17plus also carry guarded DCENT_OS
        # persistent-lab install facts (antminer family), so their catalog
        # install posture is honestly "enabled"; every other held-media-only
        # target must stay disabled_coming_later.
        if profile.board_target in {"am2-s17plus", "am2-t17plus"}:
            assert (
                board_catalog.install_target_state_for_board_target(profile.board_target)
                == "enabled"
            )
            continue
        assert (
            board_catalog.install_target_state_for_board_target(profile.board_target)
            == "disabled_coming_later"
        )

    support_rows = {
        row["route_id"]: row
        for row in build_support_matrix_dict()["rows"]
        if row["kind"] == "install"
    }
    assert support_rows["dcentos-esp-bitaxe-gamma-ota-usb"]["install_target_state"] == "enabled"
    assert support_rows["stock-whatsminer-m60s-evidence-gap"]["device_family"] == "whatsminer"
    assert (
        support_rows["stock-whatsminer-m60s-evidence-gap"]["install_target_state"]
        == "disabled_coming_later"
    )
    assert support_rows["stock-avalon-q-k230-evidence-gap"]["device_family"] == "avalon"
    assert (
        support_rows["stock-avalon-q-k230-evidence-gap"]["install_target_state"]
        == "disabled_coming_later"
    )


def test_dcent_os_install_tools_do_not_apply_to_disabled_vendor_firmware():
    tools = {tool.name: tool for tool in list_tools()}
    dcent_os_install_tools = {
        name for name, tool in tools.items() if tool.is_dcent_os_install
    }
    assert {
        "install",
        "install-dcentos-wizard",
        "install-dcentaxe-wizard",
        "axe-flash-usb",
        "axe-ota",
    } <= dcent_os_install_tools

    for firmware in ("stock_whatsminer", "stock_canaan"):
        reachable = {
            tool.name
            for tool in tools.values()
            if tool.is_dcent_os_install and tool_applies_to(tool, firmware)
        }
        assert reachable == set()

    vendor_management = {
        tool.name
        for tool in tools.values()
        if tool_applies_to(tool, "stock_whatsminer")
        and not tool.is_dcent_os_install
    }
    assert "info" in vendor_management


# ── K210 Avalon industrial surface (2026-08-23, additive) ──────────────────
# Exact A1246/A1246N stock-canaan routes + the coarse avalon-stock fallback
# for unmapped AvalonMiner product strings. Same pure-signpost shape as the
# disabled routes above; per-gate blockers come from the K210 gauntlet
# snapshot. Full detection/planner coverage lives in
# tests/test_avalon_k210_install_route.py.

K210_AVALON_DISABLED_ROUTE_IDS = {
    "stock-avalon-k210-a1246-evidence-gap": "avalon",
    "stock-avalon-k210-a1246n-evidence-gap": "avalon",
    "stock-avalon-unmapped-evidence-gap": "avalon",
}


def test_dcent_os_k210_avalon_install_targets_are_visible():
    rows = {
        route.route_id: route for route in map(find_route_by_id, K210_AVALON_DISABLED_ROUTE_IDS)
    }
    assert set(rows) == set(K210_AVALON_DISABLED_ROUTE_IDS)

    for route_id, expected_family in K210_AVALON_DISABLED_ROUTE_IDS.items():
        route = rows[route_id]
        assert route is not None
        payload = route.to_dict()
        assert payload["is_dcent_os_install"] is True
        assert payload["install_enabled"] is False
        assert payload["install_target_state"] == "disabled_coming_later"
        assert route.required_capabilities == ()
        assert route.transports == ()
        assert route.install_method == ""
        assert expected_family in route.board_family or expected_family in route.board_target

    # 2026-09 reconciliation (22d9a553a): install_state lives in the wide
    # table view; the compact view swapped it for availability/maturity.
    table = render_route_table(list(rows.values()), fmt="table", wide=True)
    assert "install_state" in table.splitlines()[0]
    assert "disabled_coming_later" in table


def test_board_catalog_and_support_matrix_share_k210_avalon_target_state():
    for target in ("avalon-k210-a1246", "avalon-k210-a1246n", "avalon-stock"):
        assert board_catalog.device_family_for_board_target(target) == "avalon"
        assert (
            board_catalog.install_target_state_for_board_target(target)
            == "disabled_coming_later"
        )

    support_rows = {
        row["route_id"]: row
        for row in build_support_matrix_dict()["rows"]
        if row["kind"] == "install"
    }
    for route_id in K210_AVALON_DISABLED_ROUTE_IDS:
        assert support_rows[route_id]["device_family"] == "avalon"
        assert support_rows[route_id]["install_target_state"] == "disabled_coming_later"
