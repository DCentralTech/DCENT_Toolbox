# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G13 neighbour-first fleet discovery. No CIDR required. No 6-port /24."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.core.fleet_discovery import (
    FLEET_MODE_NEIGHBOURS,
    FLEET_MODE_PRESENCE,
    candidate_ips_for_fleet,
    enrich_fleet_row,
    is_neighbour_first_range,
    plan_fleet_discovery,
)
from dcent_toolbox.tui.widgets.fleet_onboarding_wizard import FleetOnboardingWizard


ARP = """
Interface: 10.0.0.5 --- 0x5
  203.0.113.40             aa-bb-cc-dd-ee-ff     dynamic
"""


def test_empty_range_is_neighbour_first_not_cidr():
    plan = plan_fleet_discovery(range_spec="")
    assert plan.mode == FLEET_MODE_NEIGHBOURS
    assert plan.cidr_required is False
    assert plan.six_port_cidr is False
    assert plan.identify_scope == "responders_only"
    assert plan.execution_allowed is False
    assert plan.destructive is False
    assert "--yes" not in plan.next_action
    payload = plan.to_dict()
    assert payload["six_port_cidr"] is False
    assert payload["cidr_required"] is False


def test_auto_and_neighbors_tokens_are_neighbour_first():
    for token in ("auto", "neighbors", "neighbours", None):
        assert is_neighbour_first_range(token)
        plan = plan_fleet_discovery(range_spec=token)
        assert plan.mode == FLEET_MODE_NEIGHBOURS
        assert plan.six_port_cidr is False


def test_explicit_cidr_is_presence_then_identify_not_six_port():
    plan = plan_fleet_discovery(range_spec="192.168.1.0/24")
    assert plan.mode == FLEET_MODE_PRESENCE
    assert plan.six_port_cidr is False
    assert plan.cidr_required is False
    assert plan.identify_scope == "responders_only"
    assert "--yes" not in plan.next_action


def test_arp_neighbours_become_fleet_ips_without_cidr():
    found = candidate_ips_for_fleet(
        range_spec="",
        arp_text=ARP,
        read_arp=True,
    )
    assert "203.0.113.40" in found.ips
    assert found.plan.mode == FLEET_MODE_NEIGHBOURS
    assert found.plan.six_port_cidr is False
    assert found.discovery.cidr_required is False


def test_empty_arp_without_presence_has_no_ips():
    found = candidate_ips_for_fleet(
        range_spec="",
        arp_text="",
        read_arp=False,
        presence_hits=(),
    )
    assert found.ips == ()
    assert found.plan.six_port_cidr is False


def test_presence_hits_are_responders_only():
    found = candidate_ips_for_fleet(
        range_spec="203.0.113.0/24",
        arp_text="",
        read_arp=False,
        presence_hits=("203.0.113.40", "203.0.113.41"),
    )
    assert found.ips == ("203.0.113.40", "203.0.113.41")
    assert found.plan.mode == FLEET_MODE_PRESENCE
    assert found.plan.six_port_cidr is False


def test_enrich_s19_model_stays_ambiguous():
    row = enrich_fleet_row("203.0.113.40", model="Antminer S19", firmware="stock")
    assert row["capability_status"] == "ambiguous"
    assert row["board_target"] == ""
    assert row["execution_allowed"] is False
    assert row["customer_writable"] is not True


def test_enrich_s19k_is_not_s21():
    row = enrich_fleet_row("203.0.113.78", model="S19k Pro", firmware="stock")
    assert "s21" not in (row.get("board_target") or "").lower()
    assert row["execution_allowed"] is False


def test_wizard_default_does_not_require_cidr():
    w = FleetOnboardingWizard()
    assert w._cidr == ""
    plan = plan_fleet_discovery(range_spec=w._cidr)
    assert plan.mode == FLEET_MODE_NEIGHBOURS
    assert plan.cidr_required is False


def test_discover_fleet_probes_only_presence_responders(monkeypatch):
    import asyncio

    from dcent_toolbox.cli.commands import fleet as fleet_cmd

    seen: list[str] = []

    async def fake_port(ip, port, timeout=1.0):
        seen.append(ip)
        return True

    async def fake_device(ip, timeout=3.0):
        return fleet_cmd.FleetDevice(ip=ip, model="BM1366")

    monkeypatch.setattr(fleet_cmd, "check_port", fake_port)
    monkeypatch.setattr(fleet_cmd, "discover_device", fake_device)
    devices = asyncio.run(
        fleet_cmd.discover_fleet(
            "203.0.113.0/24",
            arp_text="",
            read_arp=False,
            presence_hits=("203.0.113.40",),
            probe=False,
        )
    )
    assert [d.ip for d in devices] == ["203.0.113.40"]
    assert seen == ["203.0.113.40"]
    assert "203.0.113.1" not in seen


def test_fleet_status_default_range_is_neighbour_first(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import fleet as fleet_cmd

    captured: dict[str, str] = {}

    async def fake_discover(network, *args, **kwargs):
        captured["network"] = network or ""
        return []

    monkeypatch.setattr(fleet_cmd, "discover_fleet", fake_discover)
    ns = argparse.Namespace()
    fleet_cmd.run_status_default(ns)
    assert is_neighbour_first_range(ns.range)
    assert is_neighbour_first_range(captured.get("network"))
    capsys.readouterr()
