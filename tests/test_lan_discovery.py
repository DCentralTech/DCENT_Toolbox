# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CIDR-free ARP/UDP discovery. MAC/model are not a control board."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.core.lan_discovery import (
    DISCOVERY_SOURCE_ARP,
    DISCOVERY_SOURCE_UDP,
    candidate_from_udp_datagram,
    discover_without_cidr,
    parse_arp_table,
    presence_probe_targets,
    vendor_hint_from_mac,
)
from dcent_toolbox.core.wizard_identity import (
    attach_shared_profiles,
    profile_bundle_for_target,
)
from dcent_toolbox.tui.install.wizard_steps.artifact import ArtifactStep
from dcent_toolbox.tui.install.wizard_steps.target import TargetStep


WIN_ARP = """
Interface: 203.0.113.12 --- 0x5
  203.0.113.1              00-11-22-33-44-55     dynamic
  203.0.113.25             aa-bb-cc-dd-ee-ff     dynamic
  127.0.0.1             ff-ff-ff-ff-ff-ff     static
  224.0.0.22                                  static
"""

LINUX_NEIGH = """
203.0.113.50 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
203.0.113.51 dev eth0 FAILED
"""


def test_parse_arp_table_skips_loopback_and_multicast():
    rows = parse_arp_table(WIN_ARP)
    ips = [row.ip for row in rows]
    assert "203.0.113.1" in ips
    assert "203.0.113.25" in ips
    assert "203.0.113.12" not in ips
    assert "127.0.0.1" not in ips
    assert "224.0.0.22" not in ips
    by_ip = {row.ip: row for row in rows}
    assert by_ip["203.0.113.25"].mac == "aa:bb:cc:dd:ee:ff"
    assert by_ip["203.0.113.25"].vendor_hint == "bitmain"
    assert by_ip["203.0.113.25"].board_target == ""
    assert by_ip["203.0.113.25"].identity_status == "incomplete"
    assert by_ip["203.0.113.25"].source == DISCOVERY_SOURCE_ARP
    assert by_ip["203.0.113.1"].vendor_hint == ""


def test_vendor_hint_from_mac_is_not_identity():
    assert vendor_hint_from_mac("00:0a:35:00:01:02") == "xilinx"
    assert vendor_hint_from_mac("aa:bb:cc:dd:ee:ff") == "bitmain"
    assert vendor_hint_from_mac("aa:bb:cc:dd:ee:ff") == ""
    assert vendor_hint_from_mac("") == ""
    cand = parse_arp_table(
        "  203.0.113.78        aa-bb-cc-dd-ee-ff     dynamic\n"
    )[0]
    assert cand.vendor_hint == "bitmain"
    assert cand.board_target == ""
    assert cand.identity_status == "incomplete"
    assert "s21" not in cand.board_target


def test_parse_ip_neigh():
    rows = parse_arp_table(LINUX_NEIGH)
    assert [row.ip for row in rows] == ["203.0.113.50", "203.0.113.51"]
    assert rows[0].mac == "aa:bb:cc:dd:ee:ff"


def test_discover_without_cidr_does_not_need_a_subnet():
    result = discover_without_cidr(arp_text=WIN_ARP, read_arp=True)
    assert result.cidr_required is False
    assert "203.0.113.25" in result.ips()
    assert DISCOVERY_SOURCE_ARP in result.sources
    payload = result.to_dict()
    assert payload["cidr_required"] is False
    for cand in payload["candidates"]:
        assert cand["board_target"] == ""
        assert cand["confirmed_miner"] is False


def test_udp_s19k_model_is_not_a_board_or_s21():
    payload = b"S19k Pro,203.0.113.78,aa:bb:cc:dd:ee:ff"
    cand = candidate_from_udp_datagram("203.0.113.78", payload, port=14235)
    assert cand is not None
    assert cand.ip == "203.0.113.78"
    assert cand.source == DISCOVERY_SOURCE_UDP
    assert cand.board_target == ""
    assert cand.identity_status == "incomplete"
    assert cand.confirmed_miner is False
    assert "s21" not in (cand.model or "").lower() or cand.board_target == ""
    merged = discover_without_cidr(
        arp_text="",
        datagrams=[("203.0.113.78", payload, 14235)],
        read_arp=False,
    )
    assert merged.ips() == ("203.0.113.78",)
    assert merged.candidates[0].board_target == ""


def test_empty_arp_does_not_require_cidr_identify():
    result = discover_without_cidr(arp_text="", read_arp=True)
    assert result.ips() == ()
    assert result.cidr_required is False
    assert "presence" in result.reason.lower()


def test_stale_arp_failed_is_not_a_neighbour():
    result = discover_without_cidr(arp_text=LINUX_NEIGH, read_arp=True)
    assert "203.0.113.50" in result.ips()
    assert "203.0.113.51" not in result.ips()
    stale = [c for c in result.candidates if c.ip == "203.0.113.51"]
    assert stale and stale[0].stale is True


def test_empty_arp_uses_presence_hits_not_cidr_identify():
    result = discover_without_cidr(
        arp_text="",
        read_arp=True,
        presence_hits=("203.0.113.77", "127.0.0.1"),
    )
    assert result.ips() == ("203.0.113.77",)
    assert result.candidates[0].source == "presence-probe"
    assert result.candidates[0].board_target == ""
    assert result.cidr_required is False


def test_wizard_s9_uses_shared_artifact_names():
    bundle = profile_bundle_for_target(
        "203.0.113.36",
        {"firmware_type": "stock", "family": "am1-s9", "asic": "bm1387"},
    )
    assert bundle["status"] == "beta"
    assert bundle["board_target"] == "am1-s9"
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in bundle["artifact"]["expected_filenames"]
    assert bundle["artifact"]["fetch_plan"]["url"] is None
    assert bundle["execution_allowed"] is False
    assert "--yes" not in (bundle["next_action"] or "")
    assert bundle["prepare"]["execution_allowed"] is False


def test_wizard_s19j_model_only_stays_ambiguous():
    bundle = profile_bundle_for_target(
        "192.168.1.51",
        {"model": "Antminer S19j Pro", "firmware_type": "stock"},
    )
    assert bundle["status"] == "ambiguous"
    assert bundle["board_target"] == ""
    assert bundle["artifact"]["expected_filenames"] == []
    assert bundle["artifact"]["fetch_plan"]["url"] is None
    assert "--yes" not in (bundle["next_action"] or "")


def test_target_step_renders_shared_profile_and_expected_package():
    state = {
        "targets": ["203.0.113.36"],
        "contexts": {
            "203.0.113.36": {"firmware_type": "stock", "family": "am1-s9", "asic": "bm1387"}
        },
    }
    body = TargetStep.render(state)
    assert "Antminer S9" in body
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in body
    assert "--yes" not in body
    assert "shared_profiles" in state
    assert state["shared_profiles"]["203.0.113.36"]["board_target"] == "am1-s9"


def test_target_step_model_only_does_not_pick_amlogic():
    state = {
        "targets": ["192.168.1.51"],
        "contexts": {
            "192.168.1.51": {"model": "Antminer S19j Pro", "firmware_type": "stock"}
        },
    }
    body = TargetStep.render(state)
    assert "amlogic" not in body.lower() or "not unique" in body.lower()
    assert "s21" not in body.lower()
    assert "--yes" not in body
    assert state["shared_profiles"]["192.168.1.51"]["status"] == "ambiguous"


def test_artifact_step_shows_fetch_none_and_expected_names():
    state = {
        "targets": ["203.0.113.36"],
        "contexts": {"203.0.113.36": {"family": "am1-s9"}},
        "filtered_artifacts": [],
    }
    attach_shared_profiles(state)
    body = ArtifactStep.render(state)
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in body
    assert "url=(none)" in body
    assert "download=false" in body
    assert "--yes" not in body


def test_neighbour_first_identify_uses_presence_hits_not_cidr(monkeypatch):
    import asyncio

    from dcent_toolbox.core import lan_discovery
    from dcent_toolbox.core.miner import Miner

    async def _no_probe(*args, **kwargs):
        raise AssertionError("live presence probe must not run when hits are injected")

    async def _scan_hosts(ips, **kwargs):
        assert ips == ["203.0.113.77"]
        return [Miner(ip="203.0.113.77")]

    monkeypatch.setattr(lan_discovery, "probe_presence", _no_probe)
    monkeypatch.setattr("dcent_toolbox.core.scanner.scan_hosts", _scan_hosts)

    async def _run():
        miners, found = await lan_discovery.neighbour_first_identify(
            fallback_cidr="203.0.113.0/24",
            presence_hits=("203.0.113.77",),
            read_arp=False,
            arp_text="",
            probe=True,
        )
        return miners, found

    miners, found = asyncio.run(_run())
    assert [m.ip for m in miners] == ["203.0.113.77"]
    assert found.ips() == ("203.0.113.77",)


def test_presence_probe_targets_are_hosts_not_identify():
    hosts = presence_probe_targets("203.0.113.0/30")
    assert "203.0.113.1" in hosts
    assert all(not h.endswith("/30") for h in hosts)


def test_scan_dry_run_empty_arp_plans_presence_probe(capsys, monkeypatch):
    from dcent_toolbox.cli.commands import scan
    from dcent_toolbox.core.lan_discovery import LanDiscoveryResult

    monkeypatch.setattr(
        scan,
        "discover_without_cidr",
        lambda **kwargs: LanDiscoveryResult(
            candidates=(),
            sources=("arp",),
            cidr_required=False,
            reason="empty",
        ),
    )
    monkeypatch.setattr(scan, "local_default_cidr", lambda: "203.0.113.0/24")
    monkeypatch.setattr(
        scan,
        "scan_network",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no 6-port CIDR")),
    )
    ns = argparse.Namespace(
        range=None,
        timeout=1.0,
        concurrency=50,
        no_identify=False,
        dry_run=True,
        output_format="json",
        no_arp=False,
        neighbors=False,
        listen=0.0,
        capabilities=False,
        use_asic_rs=False,
    )
    scan.run(ns)
    payload = json.loads(capsys.readouterr().out)
    assert payload["range"].startswith("presence-probe:")
    assert payload["discovery"]["cidr_required"] is False
    assert "6-port" in payload["discovery"]["reason"]


def test_extract_family_does_not_unique_pick_s19j_pro():
    from dcent_toolbox.tui.wave4_install_screen_mixin import _extract_family

    class _M:
        model = "Antminer S19j Pro"

    assert _extract_family(_M()) == ""


def test_scan_dry_run_without_range_uses_arp_discovery(capsys, monkeypatch):
    from dcent_toolbox.cli.commands import scan

    def fake_discover(**kwargs):
        from dcent_toolbox.core.lan_discovery import (
            DiscoveryCandidate,
            LanDiscoveryResult,
        )

        return LanDiscoveryResult(
            candidates=(
                DiscoveryCandidate(ip="203.0.113.25", mac="aa:bb:cc:dd:ee:ff"),
            ),
            sources=("arp",),
            cidr_required=False,
            reason="fixture",
        )

    monkeypatch.setattr(scan, "discover_without_cidr", fake_discover)

    def fail_scan(*args, **kwargs):
        raise AssertionError("scan_network must not run during --dry-run")

    monkeypatch.setattr(scan, "scan_network", fail_scan)
    ns = argparse.Namespace(
        range=None,
        timeout=1.0,
        concurrency=50,
        no_identify=False,
        dry_run=True,
        output_format="json",
        no_arp=False,
        neighbors=False,
        listen=0.0,
        capabilities=False,
        use_asic_rs=False,
    )
    scan.run(ns)
    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_state"] == "dry_run_ready"
    assert payload["discovery"]["cidr_required"] is False
    assert "203.0.113.25" in payload["discovery"]["ips"]
    assert payload["discovery"]["candidates"][0]["board_target"] == ""
    assert payload["range"] == "203.0.113.25"
