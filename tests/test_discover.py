# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent discover`` — CIDR fleet scan + device table (stock on-ramp S1/S2 UX).

All tests are offline: every device-facing path runs behind the
:class:`dcent_toolbox.core.discover.DiscoveryProbe` protocol with scripted
fakes — zero sockets. The live adapter is never constructed here.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.app import main
from dcent_toolbox.cli.commands import register_all
from dcent_toolbox.cli.common import add_global_args
from dcent_toolbox.core.discover import (
    DEVICE_CONTACT_SCAN,
    DISCOVER_STATE_COMPLETED,
    OS_TYPE_DCENT,
    OS_TYPE_STOCK,
    OS_TYPE_UNKNOWN,
    DiscoverRangeError,
    SshEvidence,
    WebEvidence,
    classify_discovered_host,
    discover_fleet,
    discover_host,
    expand_ranges,
    make_retrying_port_prober,
)


# ---------------------------------------------------------------------------
# Fakes (scripted evidence; zero sockets)
# ---------------------------------------------------------------------------


class FakeProbe:
    """Scripted per-host evidence: host -> {surfaces, summary, web, ssh}."""

    def __init__(self, script: dict[str, dict[str, Any]] | None = None):
        self.script = script or {}

    def probe_surfaces(self, host: str) -> set[str]:
        return set(self.script.get(host, {}).get("surfaces", ()))

    def cgminer_summary(self, host: str) -> dict[str, Any] | None:
        return self.script.get(host, {}).get("summary")

    def web_evidence(self, host: str) -> WebEvidence:
        web = self.script.get(host, {}).get("web")
        return web if isinstance(web, WebEvidence) else WebEvidence()

    def ssh_evidence(self, host: str) -> SshEvidence:
        ssh = self.script.get(host, {}).get("ssh")
        return ssh if isinstance(ssh, SshEvidence) else SshEvidence()


class BlockingCountingProbe(FakeProbe):
    """Tracks concurrent probe_surfaces() calls to pin the pool bound."""

    def __init__(self, hosts: int = 30, delay_s: float = 0.02):
        super().__init__({f"10.0.0.{i}": {"surfaces": {"stock_web"}} for i in range(1, hosts + 1)})
        self.delay_s = delay_s
        self._lock = threading.Lock()
        self.in_flight = 0
        self.max_in_flight = 0

    def probe_surfaces(self, host: str) -> set[str]:
        with self._lock:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        time.sleep(self.delay_s)
        try:
            return super().probe_surfaces(host)
        finally:
            with self._lock:
                self.in_flight -= 1


STOCK_SUMMARY = {
    "STATUS": [{"Status": "S", "When": 1234}],
    "SUMMARY": [{"MHS av": 0.0}],
}

CPUINFO_AMLOGIC = "Processor : AArch64 Processor\nHardware : Amlogic\n"
CPUINFO_XILINX_S9 = "Processor : ARMv7\nHardware : Xilinx Zynq\n"
CPUINFO_UNKNOWN = "Processor : AArch64\nHardware : Qualcomm Technologies, Inc SDM845\n"

FLEET_SCRIPT = {
    # Stock unit on Amlogic with a readable FR label (all three surfaces).
    "10.0.0.21": {
        "surfaces": {"cgminer_api", "stock_web", "ssh"},
        "summary": STOCK_SUMMARY,
        "web": WebEvidence(system_info={"system_filesystem_version": "FR3.1.0"}),
        "ssh": SshEvidence(reachable=True, cpuinfo_text=CPUINFO_AMLOGIC),
    },
    # DCENT unit: AxeOS-compatible REST payload carries the DCENT markers.
    "10.0.0.22": {
        "surfaces": {"cgminer_api", "stock_web", "ssh"},
        "summary": STOCK_SUMMARY,
        "web": WebEvidence(
            dcent_info={
                "firmware": "DCENTos",
                "axeOSVersion": "1.2.0",
                "api_version": "1",
                "deviceModel": "Antminer",
            }
        ),
        "ssh": SshEvidence(reachable=True, cpuinfo_text=CPUINFO_AMLOGIC),
    },
    # Unknown board marker: refused classification for the board, row kept.
    "10.0.0.23": {
        "surfaces": {"stock_web", "ssh"},
        "web": WebEvidence(digest_challenge=True),
        "ssh": SshEvidence(reachable=True, cpuinfo_text=CPUINFO_UNKNOWN),
    },
}


# ---------------------------------------------------------------------------
# CIDR expansion edges
# ---------------------------------------------------------------------------


def test_expand_ranges_single_ip_and_slash_32():
    assert expand_ranges("10.0.0.7") == ["10.0.0.7"]
    assert expand_ranges("10.0.0.7/32") == ["10.0.0.7"]
    assert expand_ranges("10.0.0.7/32,10.0.0.9") == ["10.0.0.7", "10.0.0.9"]


def test_expand_ranges_slash_24_excludes_network_and_broadcast():
    hosts = expand_ranges("192.168.1.0/24")
    assert len(hosts) == 254
    assert hosts[0] == "192.168.1.1"
    assert hosts[-1] == "192.168.1.254"
    # Ascending numeric order, deterministic.
    assert hosts == sorted(hosts, key=lambda ip: int(ip.split(".")[-1]))


def test_expand_ranges_slash_31_keeps_both_addresses():
    assert expand_ranges("10.0.0.0/31") == ["10.0.0.0", "10.0.0.1"]


def test_expand_ranges_multiple_ranges_dedup_and_order():
    # 10.0.0.4/30 covers .5/.6; the duplicate bare .4-in-range and extra
    # single IP keep input range order with duplicates dropped.
    hosts = expand_ranges("10.0.0.4/30,10.0.0.5,10.0.0.9")
    assert hosts == ["10.0.0.5", "10.0.0.6", "10.0.0.9"]


@pytest.mark.parametrize(
    "spec",
    [
        "999.1.2.3",
        "10.0.0.0/33",
        "10.0.0.5-10",  # dash ranges are intentionally not part of this surface
        "fe80::/64",  # IPv6 refused — miners live on IPv4 LANs
        "not-a-range",
        "",
        ",,",
    ],
)
def test_expand_ranges_refuses_invalid_input(spec):
    with pytest.raises(DiscoverRangeError):
        expand_ranges(spec)


def test_expand_ranges_refuses_zero_usable_hosts():
    # 127.0.0.1 is syntactically valid but loopback — nothing to probe.
    with pytest.raises(DiscoverRangeError):
        expand_ranges("127.0.0.1")


def test_expand_ranges_refuses_oversized_scan():
    with pytest.raises(DiscoverRangeError, match="bound"):
        expand_ranges("10.0.0.0/8")


# ---------------------------------------------------------------------------
# Classification table from fixture probe results
# ---------------------------------------------------------------------------


def test_classify_stock_amlogic_with_fr_label():
    row = discover_host("10.0.0.21", FakeProbe(FLEET_SCRIPT))
    assert row is not None
    assert row.os_type == OS_TYPE_STOCK
    assert row.board_family == "amlogic"
    assert row.stock_label == "FR3.1.0"
    assert row.source_surface == "stock_web"
    assert row.surfaces == frozenset({"cgminer_api", "stock_web", "ssh"})
    assert all("unknown_stock_refused" not in note for note in row.notes)


def test_classify_dcent_unit():
    row = discover_host("10.0.0.22", FakeProbe(FLEET_SCRIPT))
    assert row is not None
    assert row.os_type == OS_TYPE_DCENT
    assert row.source_surface == "stock_web"
    # Model hint carried from the web payload, never inferred.
    assert row.model == "Antminer"
    assert row.os_type_display == "DCENT"
    # DCENT precedence beats the stock-shaped cgminer summary.
    assert "cgminer_first_cut_unconfirmed" not in " ".join(row.notes)


def test_classify_unknown_marker_row_keeps_unknown_stock_refused_note():
    row = discover_host("10.0.0.23", FakeProbe(FLEET_SCRIPT))
    assert row is not None
    assert row.board_family == "unknown"
    assert any("unknown_stock_refused" in note for note in row.notes)
    # The digest challenge still classifies the OS; the refusal is per-row.
    assert row.os_type == OS_TYPE_STOCK


def test_classify_digest_challenge_only_stock_without_label():
    row = classify_discovered_host(
        "10.0.0.5",
        surfaces={"stock_web"},
        web=WebEvidence(digest_challenge=True),
        ssh=SshEvidence(reachable=False),
    )
    assert row.os_type == OS_TYPE_STOCK
    assert row.stock_label == ""
    assert row.source_surface == "stock_web"
    assert any("digest" in note for note in row.notes)


def test_classify_summary_only_stays_unknown():
    row = classify_discovered_host(
        "10.0.0.6",
        surfaces={"cgminer_api"},
        summary=STOCK_SUMMARY,
    )
    assert row.os_type == OS_TYPE_UNKNOWN
    assert row.source_surface == "cgminer_api"
    assert any("cgminer_first_cut_unconfirmed" in note for note in row.notes)


def test_classify_ssh_unreachable_note_when_web_seen():
    row = classify_discovered_host(
        "10.0.0.7",
        surfaces={"stock_web"},
        web=WebEvidence(digest_challenge=True),
        ssh=SshEvidence(reachable=False),
    )
    assert any("ssh_board_marker_not_read" in note for note in row.notes)
    assert row.board_family == "unknown"


def test_classify_source_surface_falls_back_to_first_reachable():
    row = classify_discovered_host(
        "10.0.0.8",
        surfaces={"ssh", "cgminer_api"},
        summary=None,
        ssh=SshEvidence(reachable=False),
    )
    assert row.os_type == OS_TYPE_UNKNOWN
    assert row.board_family == "unknown"
    assert row.source_surface == "cgminer_api"  # STOCK_SURFACES order


def test_classify_xilinx_maps_to_am2_family():
    # Reuse of the stock_onramp S2 marker allowlist through discover rows.
    row = classify_discovered_host(
        "10.0.0.24",
        surfaces={"ssh", "stock_web"},
        web=WebEvidence(system_info={"system_filesystem_version": "FR 1.2"}),
        ssh=SshEvidence(reachable=True, cpuinfo_text=CPUINFO_XILINX_S9),
    )
    assert row.board_family == "am2"
    assert row.stock_label == "FR1.2"
    assert row.source_surface == "stock_web"


def test_discover_host_returns_none_when_no_surface_answers():
    assert discover_host("10.0.0.99", FakeProbe(FLEET_SCRIPT)) is None


# ---------------------------------------------------------------------------
# Fleet orchestration — JSON shape, determinism, concurrency bound
# ---------------------------------------------------------------------------


def _fleet():
    # 10.0.0.16/28 covers hosts .17-.30, which contains the scripted
    # devices .21/.22/.23.
    return discover_fleet("10.0.0.16/28", FakeProbe(FLEET_SCRIPT), concurrency=8)


def test_fleet_json_envelope_shape_is_stable():
    payload = _fleet().to_json_dict()
    assert set(payload.keys()) == {
        "discover_state",
        "device_contact",
        "ranges",
        "hosts_scanned",
        "devices_found",
        "detail",
        "results",
    }
    assert payload["discover_state"] == DISCOVER_STATE_COMPLETED
    assert payload["device_contact"] == DEVICE_CONTACT_SCAN
    assert payload["ranges"] == "10.0.0.16/28"
    assert payload["hosts_scanned"] == 14
    assert payload["devices_found"] == 3
    for row in payload["results"]:
        assert set(row.keys()) == {
            "host",
            "os_type",
            "board_family",
            "stock_label",
            "model",
            "source_surface",
            "surfaces",
            "notes",
        }


def test_fleet_rows_are_deterministic_and_ordered():
    first = _fleet().to_json_dict()
    second = _fleet().to_json_dict()
    assert first == second
    hosts = [row["host"] for row in first["results"]]
    assert hosts == sorted(hosts)
    assert hosts == ["10.0.0.21", "10.0.0.22", "10.0.0.23"]


def test_fleet_empty_result_is_valid_success():
    result = discover_fleet("10.0.0.0/29", FakeProbe({}), concurrency=4)
    assert result.state == DISCOVER_STATE_COMPLETED
    assert result.rows == ()
    assert result.devices_found == 0
    assert result.hosts_scanned == 6


def test_fleet_respects_concurrency_bound():
    probe = BlockingCountingProbe(hosts=30, delay_s=0.02)
    result = discover_fleet("10.0.0.0/27", probe, concurrency=4)
    assert result.devices_found == 30
    assert probe.max_in_flight <= 4
    # time.sleep releases the GIL, so the pool genuinely overlaps.
    assert probe.max_in_flight >= 2


def test_fleet_skips_host_whose_probe_raises():
    class ExplodingProbe(FakeProbe):
        def probe_surfaces(self, host: str) -> set[str]:
            if host == "10.0.0.2":
                raise RuntimeError("boom")
            return {"stock_web"}

    result = discover_fleet("10.0.0.0/29", ExplodingProbe(FLEET_SCRIPT))
    hosts = [row.host for row in result.rows]
    assert "10.0.0.2" not in hosts
    assert "10.0.0.1" in hosts


# ---------------------------------------------------------------------------
# Retry wrapper (injected sleeper — no real sleeping)
# ---------------------------------------------------------------------------


def test_retrying_prober_retries_then_succeeds():
    sleeps: list[float] = []
    calls: list[int] = []

    def flaky(host: str, port: int) -> bool:
        calls.append(port)
        return len(calls) >= 3

    prober = make_retrying_port_prober(flaky, retries=2, sleeper=sleeps.append, retry_delay_s=0.5)
    assert prober("10.0.0.1", 4028) is True
    assert len(calls) == 3
    assert sleeps == [0.5, 0.5]  # between attempts only, never after the last


def test_retrying_prober_fails_closed_without_retries():
    sleeps: list[float] = []
    calls: list[str] = []

    def always_closed(host: str, port: int) -> bool:
        calls.append(host)
        return False

    prober = make_retrying_port_prober(always_closed, retries=0, sleeper=sleeps.append)
    assert prober("10.0.0.1", 4028) is False
    assert len(calls) == 1
    assert sleeps == []


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def _registered_choices() -> dict[str, Any]:
    parser = argparse.ArgumentParser(prog="dcent")
    add_global_args(parser)
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)
    return dict(subparsers.choices)


def test_discover_command_is_registered():
    assert "discover" in _registered_choices()


def test_cli_help_exits_zero_and_names_onward_path():
    with pytest.raises(SystemExit) as exc:
        main(["discover", "--help"])
    assert exc.value.code == 0


def test_cli_help_text_mentions_onward_path_only_as_separate_invocation():
    import argparse

    from dcent_toolbox.cli.commands import discover as discover_cmd

    # Wide formatter so argparse does not line-wrap the phrase mid-token.
    top = argparse.ArgumentParser(
        prog="dcent",
        formatter_class=lambda prog: argparse.HelpFormatter(prog, width=200),
    )
    sub = top.add_subparsers(dest="cmd")
    discover_cmd.register(sub)
    helptext = sub.choices["discover"].format_help()
    assert "install --from-stock --dry-run" in helptext
    assert "never auto-chains" in helptext.lower()


def test_cli_requires_ranges_flag():
    with pytest.raises(SystemExit) as exc:
        main(["discover"])
    assert exc.value.code == 2


def _run_cli(monkeypatch, capsys, argv: list[str]) -> tuple[int, str]:
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.discover._build_probe",
        lambda args: FakeProbe(FLEET_SCRIPT),
    )
    # app.py only raises SystemExit for NON-zero rc (REL-10); a successful
    # run returns normally, so derive the exit code from either path.
    try:
        main(argv)
        code = 0
    except SystemExit as exc:
        code = int(exc.code or 0)
    captured = capsys.readouterr()
    return code, captured.out


def test_cli_json_run_with_fake_probe(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28", "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["discover_state"] == DISCOVER_STATE_COMPLETED
    assert payload["devices_found"] == 3
    assert [row["os_type"] for row in payload["results"]] == [
        "stock",
        "dcent",
        "stock",
    ]


def test_cli_table_output_offers_no_contact_action(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28"])
    assert code == 0
    lowered = out.lower()
    # No-auto-chain guard: the table offers no follow-on contact action.
    for action_word in ("install", "flash", "unlock ", "reboot"):
        assert action_word not in lowered, f"action word {action_word!r} leaked"
    assert "read-only" in lowered
    assert "no action is taken" in lowered
    # Table columns render with display vocabulary.
    assert "Stock" in out and "DCENT" in out and "Unknown" in out
    assert "FR3.1.0" in out


def test_cli_json_envelope_contains_no_contact_action(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28", "--json"])
    assert code == 0
    lowered = out.lower()
    assert "install" not in lowered
    assert "next_action" not in lowered


def test_cli_invalid_range_input_error(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "999.1.2.3", "--json"])
    assert code == 1
    payload = json.loads(out)
    assert payload["discover_state"] == "input_error"
    assert payload["device_contact"] == "none"
    assert payload["results"] == []


def test_cli_quiet_suppresses_footer_but_keeps_table(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28", "-q"])
    assert code == 0
    assert "no action is taken" not in out
    assert "Host" in out and "OS Type" in out


def test_cli_verbose_prints_row_notes(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28", "-v"])
    assert code == 0
    assert "unknown_stock_refused" in out


def test_cli_empty_scan_is_success(monkeypatch, capsys):
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.discover._build_probe",
        lambda args: FakeProbe({}),
    )
    try:
        main(["discover", "--ranges", "10.0.0.0/29", "--json"])
        code = 0
    except SystemExit as exc:  # pragma: no cover - success path returns
        code = int(exc.code or 0)
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["devices_found"] == 0


def test_cli_csv_shape(monkeypatch, capsys):
    code, out = _run_cli(monkeypatch, capsys, ["discover", "--ranges", "10.0.0.16/28", "--csv"])
    assert code == 0
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines[0] == ("host,os_type,board_family,stock_label,source_surface,surfaces,notes")
    assert len(lines) == 4  # header + 3 devices


# ---------------------------------------------------------------------------
# Terminology — no third-party security vocabulary in new operator surfaces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        Path(__import__("dcent_toolbox.core.discover", fromlist=["x"]).__file__),
        Path(__import__("dcent_toolbox.cli.commands.discover", fromlist=["x"]).__file__),
    ],
)
def test_terminology_no_forbidden_word_in_new_modules(source: Path):
    text = source.read_text(encoding="utf-8").lower()
    forbidden = "ex" + "ploit"
    assert forbidden not in text, f"forbidden terminology in {source}"
