# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""C2 migrate-wizard inventory — honesty tests.

The inventory must report what exists (backends, config translation, revert)
and refuse what does not (ePIC, device-level wizard) without pretending.
"""

from __future__ import annotations

from dcent_toolbox.backends import iter_backend_metadata
from dcent_toolbox.core.migrate_inventory import (
    MIGRATE_SOURCES,
    build_migrate_inventory,
    migrate_row_for,
    render_inventory_table,
)


def test_inventory_covers_the_campaign_source_set():
    rows = build_migrate_inventory()
    assert tuple(row.firmware for row in rows) == MIGRATE_SOURCES
    assert MIGRATE_SOURCES == ("stock", "braiinsos", "luxos", "vnish", "epic")


def test_backend_facet_matches_the_live_registry():
    """Backend facts must come from the SAME registry the SUPPORT_MATRIX uses."""
    registry = {fw.value: md.backend_id for fw, md in iter_backend_metadata()}
    for row in build_migrate_inventory():
        if row.firmware == "epic":
            assert row.backend_id == ""
            assert "epic" not in registry
        else:
            assert row.backend_id == registry[row.firmware]


def test_epic_is_refused_with_the_real_reason():
    row = migrate_row_for("epic")
    assert row is not None
    assert row.overall == "refused"
    assert row.refusal_reason
    assert "no ePIC backend" in row.refusal_reason
    assert row.plan == ()
    states = {cap.name: cap.state for cap in row.capabilities}
    assert states["backend"] == "absent"
    assert states["config_translation"] == "absent"
    assert states["device_migrate_wizard"] == "absent"


def test_supported_sources_are_plannable_with_real_commands():
    for fw in ("stock", "braiinsos", "luxos", "vnish"):
        row = migrate_row_for(fw)
        assert row.overall == "plannable", fw
        assert row.plan
        assert any("migrate-config" in line for line in row.plan), fw
        assert any("verify" in line for line in row.plan), fw
        wizard = next(c for c in row.capabilities if c.name == "device_migrate_wizard")
        assert wizard.state == "partial"  # honest: no dedicated wizard
        assert "--auto-unlock" in wizard.command or "--image" in wizard.command


def test_stock_revert_is_not_applicable_and_custom_os_revert_exists():
    stock = migrate_row_for("stock")
    revert = next(c for c in stock.capabilities if c.name == "revert_to_stock")
    assert revert.state == "not_applicable"

    vnish = migrate_row_for("vnish")
    revert_v = next(c for c in vnish.capabilities if c.name == "revert_to_stock")
    assert revert_v.state == "implemented"
    assert "--revert-to-stock" in revert_v.command


def test_rendered_table_carries_fund_link_and_no_contact_posture():
    text = render_inventory_table()
    assert "https://d-central.tech/fund/" in text
    assert "contacts no miner" in text
    assert "REFUSAL:" in text  # the ePIC refusal is visible
    assert "0% fee" in text


def test_unknown_source_returns_none():
    assert migrate_row_for("mahjong-os") is None
