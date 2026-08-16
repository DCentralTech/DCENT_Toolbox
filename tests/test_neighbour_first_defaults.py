# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G14 leftover /24 defaults must not expand into a 6-port CIDR identify."""

from __future__ import annotations

import argparse
import asyncio

from dcent_toolbox.core.fleet_discovery import (
    FLEET_MODE_NEIGHBOURS,
    is_neighbour_first_range,
    plan_fleet_discovery,
)
from dcent_toolbox.core.serve.daemon import DEFAULT_SCAN, ServeConfig, _default_scan
from dcent_toolbox.tui.tools.wrappers import core as core_wrap
from dcent_toolbox.tui.tools.wrappers import fleet as fleet_wrap


def _parser_for(register) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    register(sub)
    return parser


def test_leaderboard_default_range_is_neighbour_first():
    from dcent_toolbox.cli.commands import leaderboard

    parser = _parser_for(leaderboard.register)
    ns = parser.parse_args(["leaderboard"])
    assert is_neighbour_first_range(ns.range)
    plan = plan_fleet_discovery(range_spec=ns.range)
    assert plan.mode == FLEET_MODE_NEIGHBOURS
    assert plan.six_port_cidr is False


def test_bot_default_scan_is_neighbour_first():
    from dcent_toolbox.cli.commands import bot

    parser = _parser_for(bot.register)
    ns = parser.parse_args(["bot", "run"])
    assert is_neighbour_first_range(ns.scan)
    daemon = bot._build_serve_daemon(ns)
    assert is_neighbour_first_range(daemon.config.scan_network)
    assert plan_fleet_discovery(range_spec=daemon.config.scan_network).six_port_cidr is False


def test_serve_default_scan_is_neighbour_first():
    from dcent_toolbox.cli.commands import serve

    parser = _parser_for(serve.register)
    ns = parser.parse_args(["serve"])
    assert is_neighbour_first_range(ns.scan)
    cfg = ServeConfig(scan_network=ns.scan)
    assert is_neighbour_first_range(cfg.scan_network)
    assert is_neighbour_first_range(DEFAULT_SCAN)
    assert ServeConfig().scan_network == DEFAULT_SCAN


def test_serve_default_scan_does_not_call_scan_network(monkeypatch):
    async def boom(*args, **kwargs):
        raise AssertionError("scan_network must not run on the default serve path")

    captured: dict[str, object] = {}

    async def fake_identify(**kwargs):
        captured.update(kwargs)
        return [], None

    monkeypatch.setattr(
        "dcent_toolbox.core.scanner.scan_network", boom
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.lan_discovery.neighbour_first_identify",
        fake_identify,
    )
    scan = _default_scan()
    miners = asyncio.run(
        scan("", concurrency=10, timeout=0.2, miners_only=True)
    )
    assert miners == []
    assert "fallback_cidr" in captured
    assert captured.get("identify") is True


def test_leaderboard_run_passes_neighbour_first_to_discover_fleet(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import leaderboard

    seen: dict[str, str] = {}

    async def fake_discover(network, *args, **kwargs):
        seen["network"] = network or ""
        return []

    monkeypatch.setattr(leaderboard, "discover_fleet", fake_discover)
    leaderboard.run(argparse.Namespace(range="", category=None, timeout=2.0, concurrency=10))
    assert is_neighbour_first_range(seen.get("network"))
    capsys.readouterr()


def test_fleet_map_empty_scan_is_not_hardcoded_slash24():
    from dcent_toolbox.cli.commands.fleet import _build_fleet_map_data_source

    ns = argparse.Namespace(
        scan="",
        mock=False,
        no_fx=True,
        seed=None,
        targets="",
        auto_scan=False,
    )
    ds, _fx, _hook = _build_fleet_map_data_source(ns)
    assert getattr(ds, "_cfg").scan_range != "192.168.1.0/24"
    assert is_neighbour_first_range(getattr(ds, "_cfg").scan_range)


def test_help_discovery_examples_are_neighbour_first():
    from dcent_toolbox.cli import help_content

    fleet = help_content.TOPIC_REGISTRY["fleet"].workflow_example
    start = help_content.TOPIC_REGISTRY["getting-started"].workflow_example
    assert "dcent fleet map --no-fx" in fleet
    assert "dcent fleet status --watch" in fleet
    assert "dcent scan --range 192.168.1.0/24" not in fleet
    assert "dcent tui --scan 192.168.1.0/24" not in start
    assert "dcent tui" in start


def test_tui_scan_wrapper_default_is_neighbour_first():
    spec = core_wrap._SCAN_SPEC
    range_arg = next(a for a in spec.args if a.name == "range")
    assert is_neighbour_first_range(range_arg.default)
    range_spec = {}.get("range", "") or ""
    assert is_neighbour_first_range(range_spec)
    assert plan_fleet_discovery(range_spec=range_spec).six_port_cidr is False


def test_tui_fleet_wrappers_do_not_revive_hardcoded_slash24():
    status_arg = next(a for a in fleet_wrap._FLEET_STATUS_SPEC.args if a.name == "range")
    assert is_neighbour_first_range(status_arg.default)
    leader_arg = next(
        a for a in fleet_wrap._LEADERBOARD_SPEC.args if a.name == "range"
    )
    assert is_neighbour_first_range(leader_arg.default)


def test_tui_fleet_status_wrapper_passes_empty_range_to_cli(monkeypatch):
    seen: dict[str, object] = {}

    async def fake_handler(func, ns, on_log=None):
        seen["range"] = getattr(ns, "range", None)
        return '{"device_count": 0, "results": []}'

    monkeypatch.setattr(fleet_wrap, "call_cli_handler", fake_handler)
    result = asyncio.run(
        fleet_wrap._run_fleet_status(targets=[], args={}, plan_only=False, on_log=None)
    )
    assert is_neighbour_first_range(seen.get("range"))
    assert result.ok is True
    assert "192.168.1.0/24" not in (result.summary or "")
