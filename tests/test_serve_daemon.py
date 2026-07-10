"""Tests for ``dcent serve`` — the host-side fleet daemon.

Everything is mocked: no real miners, no real network, no external alert
calls. The scanner / detector / backend factory seams are injected on
:class:`ServeDaemon`; the rules engine uses an in-memory storage + a
recording dispatcher (never reaches SMTP / HTTP).

Coverage:
  * Prometheus text-format correctness + labels + escaping
  * /status JSON shape
  * --once single-cycle path
  * poll-interval / bounded-loop handling
  * bind-default-localhost
  * one bad miner never breaks the cycle
  * rules engine runs on each tick and fires through the dispatcher
  * the HTTP server actually serves /metrics + /status
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Optional
from urllib.request import urlopen

import pytest

from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner as CoreMiner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)
from dcent_toolbox.core.serve.daemon import (
    DEFAULT_BIND,
    DEFAULT_PORT,
    ServeConfig,
    ServeDaemon,
    build_status_payload,
)
from dcent_toolbox.core.serve.metrics import (
    CONTENT_TYPE_LATEST,
    MinerSnapshot,
    render_metrics,
)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


@dataclass
class FakeBackend:
    """A backend that mutates the miner in-place like the real ones."""

    hashrate_ghs: float = 100_000.0  # 100 TH/s in GH/s
    accepted: int = 50
    rejected: int = 1
    hw_errors: int = 3
    uptime: int = 3600
    power_w: float = 3200.0
    temps: list[float] = field(default_factory=lambda: [62.0, 70.0])
    fan_speeds: list[int] = field(default_factory=lambda: [5400, 5600])
    pool_url: str = "stratum+tcp://btc.pool.dcentral:3333"
    fail: bool = False

    async def get_info(self, miner):
        if self.fail:
            raise RuntimeError("ssh connect timeout")
        if not miner.model:
            miner.model = "Antminer S19j Pro"
        return miner

    async def get_status(self, miner):
        return MinerStatus(
            hashrate_ghs=self.hashrate_ghs,
            accepted=self.accepted,
            rejected=self.rejected,
            hw_errors=self.hw_errors,
            uptime=self.uptime,
            temps=list(self.temps),
            fan_speeds=list(self.fan_speeds),
            power_w=self.power_w,
        )

    async def get_pools(self, miner):
        return [PoolConfig(url=self.pool_url, worker="rig01")]


def _miner(ip: str, *, fw=FirmwareType.STOCK_BITMAIN, model="Antminer S19j Pro"):
    return CoreMiner(ip=ip, firmware=fw, model=model, make=MinerMake.BITMAIN)


def _make_daemon(
    *,
    targets=None,
    backends=None,
    enable_rules=False,
    config_kwargs=None,
):
    """Build a ServeDaemon wired with fake seams.

    ``backends`` maps ip -> FakeBackend; missing ips get a default backend.
    """
    backends = backends or {}
    discovered = list((config_kwargs or {}).get("targets", targets or []))

    async def fake_scan(network, *, concurrency, timeout, miners_only):
        # Return confirmed miners for a couple of fixed IPs.
        return [_miner("10.0.0.1"), _miner("10.0.0.2", model="Antminer S21")]

    async def fake_detect(miner):
        # Pretend detection already classified the miner.
        if miner.firmware == FirmwareType.UNKNOWN:
            miner.firmware = FirmwareType.STOCK_BITMAIN
        return miner

    def fake_backend_factory(miner):
        return backends.get(miner.ip, FakeBackend())

    cfg_kwargs = dict(config_kwargs or {})
    cfg_kwargs.setdefault("targets", targets or [])
    cfg_kwargs.setdefault("enable_rules", enable_rules)
    cfg = ServeConfig(**cfg_kwargs)

    return ServeDaemon(
        cfg,
        scan=fake_scan,
        detect=fake_detect,
        backend_factory=fake_backend_factory,
    )


# ===========================================================================
# Prometheus text-format correctness
# ===========================================================================


def test_metrics_emits_help_type_and_per_miner_labels():
    snaps = [
        MinerSnapshot(
            ip="192.168.1.50",
            model="Antminer S19j Pro",
            firmware="stock",
            online=True,
            hashrate_ghs=104_000.0,
            accepted=50,
            rejected=1,
            hw_errors=2,
            uptime_s=3600,
            power_w=3200.0,
            temps=[62.0, 70.0],
            fan_speeds=[5400, 5600],
            pool_url="stratum+tcp://x:3333",
        )
    ]
    text = render_metrics(snaps)

    # HELP/TYPE present
    assert "# HELP dcent_miner_hashrate_ghs" in text
    assert "# TYPE dcent_miner_hashrate_ghs gauge" in text
    assert "# TYPE dcent_miner_shares_accepted_total counter" in text

    # Per-miner labels present + ordered ip/model/firmware
    assert (
        'dcent_miner_hashrate_ghs{ip="192.168.1.50",'
        'model="Antminer S19j Pro",firmware="stock"} 104000' in text
    )
    # up gauge
    assert (
        'dcent_miner_up{ip="192.168.1.50",model="Antminer S19j Pro",'
        'firmware="stock"} 1' in text
    )
    # fan label
    assert 'dcent_miner_fan_speed_rpm{ip="192.168.1.50",model="Antminer S19j Pro",firmware="stock",fan="0"} 5400' in text
    assert 'fan="1"} 5600' in text
    # max + avg temp computed
    assert "dcent_miner_temperature_celsius_max" in text
    assert "} 70" in text  # max of [62, 70]

    # ends with newline (Prometheus requires it)
    assert text.endswith("\n")


def test_metrics_offline_miner_only_emits_up_zero():
    snaps = [
        MinerSnapshot(ip="10.0.0.9", model="S9", firmware="braiinsos", online=False)
    ]
    text = render_metrics(snaps)
    assert 'dcent_miner_up{ip="10.0.0.9",model="S9",firmware="braiinsos"} 0' in text
    # No hashrate sample for an offline miner (would corrupt fleet sums).
    assert "dcent_miner_hashrate_ghs{" not in text


def test_metrics_online_miner_no_temps_omits_temperature():
    # B4: an online miner that answered but reported NO temps must NOT
    # publish `temperature_celsius_max 0` — that's a false 0 C reading,
    # indistinguishable from a real one (corrupts min by(firmware) /
    # low-temp alerts). `up`/hashrate still emit; temp is suppressed.
    snaps = [
        MinerSnapshot(
            ip="10.0.0.7", model="S9", firmware="dcentos",
            online=True, hashrate_ghs=12.0, temps=[],
        )
    ]
    text = render_metrics(snaps)
    assert 'dcent_miner_up{ip="10.0.0.7",model="S9",firmware="dcentos"} 1' in text
    assert 'dcent_miner_hashrate_ghs{ip="10.0.0.7"' in text
    # No per-miner temperature sample for the no-temp online miner.
    assert "dcent_miner_temperature_celsius_max{" not in text
    assert "dcent_miner_temperature_celsius_avg{" not in text
    # HELP/TYPE lines still present so the metric family doesn't vanish.
    assert "# TYPE dcent_miner_temperature_celsius_max gauge" in text


def test_metrics_online_miner_with_temps_still_emits_max_avg():
    snaps = [MinerSnapshot(ip="10.0.0.8", online=True, temps=[60.0, 80.0])]
    text = render_metrics(snaps)
    assert (
        'dcent_miner_temperature_celsius_max{ip="10.0.0.8",'
        'model="unknown",firmware="unknown"} 80' in text
    )
    assert (
        'dcent_miner_temperature_celsius_avg{ip="10.0.0.8",'
        'model="unknown",firmware="unknown"} 70' in text
    )


def test_metrics_label_escaping():
    # model with a quote + backslash + newline must be escaped.
    snaps = [
        MinerSnapshot(ip="1.2.3.4", model='weird"\\\nname', firmware="vnish", online=True)
    ]
    text = render_metrics(snaps)
    assert 'model="weird\\"\\\\\\nname"' in text


def test_metrics_fleet_aggregates():
    snaps = [
        MinerSnapshot(ip="a", online=True, hashrate_ghs=100.0, power_w=10.0, accepted=5),
        MinerSnapshot(ip="b", online=True, hashrate_ghs=50.0, power_w=20.0, accepted=7),
        MinerSnapshot(ip="c", online=False),
    ]
    text = render_metrics(snaps)
    assert "dcent_fleet_miners_total 3" in text
    assert "dcent_fleet_miners_online 2" in text
    assert "dcent_fleet_hashrate_ghs 150" in text
    assert "dcent_fleet_power_watts 30" in text
    assert "dcent_fleet_shares_accepted_total 12" in text


def test_metrics_empty_fleet_still_self_describing():
    text = render_metrics([])
    assert "# TYPE dcent_miner_hashrate_ghs gauge" in text
    assert "dcent_fleet_miners_total 0" in text
    assert text.endswith("\n")


def test_metrics_unknown_label_defaults():
    snaps = [MinerSnapshot(ip="9.9.9.9", online=True, hashrate_ghs=1.0)]
    text = render_metrics(snaps)
    assert 'model="unknown"' in text
    assert 'firmware="unknown"' in text


def test_metrics_serve_meta_gauges_present_when_supplied():
    text = render_metrics([], scrape_duration_s=0.25, last_scan_unixtime=1234.0)
    assert "dcent_serve_scrape_duration_seconds 0.25" in text
    assert "dcent_serve_last_scan_unixtime 1234" in text


def test_content_type_is_prometheus_text():
    assert "text/plain" in CONTENT_TYPE_LATEST
    assert "version=0.0.4" in CONTENT_TYPE_LATEST


# ===========================================================================
# /status JSON shape
# ===========================================================================


def test_status_payload_shape():
    snaps = {
        "1.1.1.1": MinerSnapshot(
            ip="1.1.1.1", model="S19", firmware="stock", online=True,
            hashrate_ghs=104.0, power_w=3200.0, accepted=10, rejected=1,
            temps=[60.0, 65.0], pool_url="stratum+tcp://p:3333",
        ),
        "2.2.2.2": MinerSnapshot(ip="2.2.2.2", online=False, last_error="timeout"),
    }
    cfg = ServeConfig(bind="127.0.0.1", port=9833)
    payload = build_status_payload(
        snaps, config=cfg, started_at=1000.0, last_scan_at=1100.0,
        last_scrape_duration_s=0.5, now=1110.0,
    )
    assert payload["service"] == "dcent-serve"
    assert payload["uptime_s"] == 110.0
    assert payload["bind"] == "127.0.0.1:9833"
    assert payload["fleet"]["total"] == 2
    assert payload["fleet"]["online"] == 1
    assert payload["fleet"]["hashrate_ghs"] == 104.0
    # miners sorted by ip
    ips = [m["ip"] for m in payload["miners"]]
    assert ips == ["1.1.1.1", "2.2.2.2"]
    offline = payload["miners"][1]
    assert offline["online"] is False
    assert offline["last_error"] == "timeout"
    # JSON-serializable
    json.dumps(payload)


# ===========================================================================
# --once path
# ===========================================================================


@pytest.mark.asyncio
async def test_run_once_discovers_polls_and_returns_status():
    daemon = _make_daemon()
    payload = await daemon.run_once()
    # fake_scan returns 2 miners; both poll OK.
    assert payload["fleet"]["total"] == 2
    assert payload["fleet"]["online"] == 2
    # 2 miners × 100 TH/s = 200 TH/s = 200000 GH/s
    assert payload["fleet"]["hashrate_ghs"] == 200_000.0
    models = sorted(m["model"] for m in payload["miners"])
    assert models == ["Antminer S19j Pro", "Antminer S21"]


@pytest.mark.asyncio
async def test_run_once_with_static_targets_skips_scan():
    scanned = {"called": False}

    async def boom_scan(*a, **k):
        scanned["called"] = True
        return []

    daemon = _make_daemon(targets=["10.0.0.5"])
    daemon._scan = boom_scan  # would set called=True if ever invoked
    payload = await daemon.run_once()
    assert scanned["called"] is False
    assert payload["fleet"]["total"] == 1
    assert payload["miners"][0]["ip"] == "10.0.0.5"


@pytest.mark.asyncio
async def test_metrics_text_after_once():
    daemon = _make_daemon()
    await daemon.run_once()
    text = daemon.render_metrics_text()
    assert "dcent_fleet_miners_online 2" in text
    assert 'dcent_miner_up{ip="10.0.0.1"' in text


# ===========================================================================
# One bad miner never breaks the cycle
# ===========================================================================


@pytest.mark.asyncio
async def test_one_bad_miner_does_not_break_cycle():
    backends = {
        "10.0.0.1": FakeBackend(fail=True),  # this one throws
        "10.0.0.2": FakeBackend(),
    }
    daemon = _make_daemon(backends=backends)
    payload = await daemon.run_once()
    assert payload["fleet"]["total"] == 2
    # one online, one offline-with-error
    assert payload["fleet"]["online"] == 1
    by_ip = {m["ip"]: m for m in payload["miners"]}
    assert by_ip["10.0.0.1"]["online"] is False
    assert by_ip["10.0.0.1"]["last_error"]
    # offline miner keeps its cached identity (model) — not blanked
    assert by_ip["10.0.0.2"]["online"] is True


# ===========================================================================
# Interval handling / bounded loop
# ===========================================================================


@pytest.mark.asyncio
async def test_run_forever_bounded_by_max_cycles():
    daemon = _make_daemon(config_kwargs={"poll_interval_s": 0.01, "port": 0})
    cycles_seen = {"n": 0}
    orig_poll = daemon.poll_once

    async def counting_poll():
        cycles_seen["n"] += 1
        return await orig_poll()

    daemon.poll_once = counting_poll
    await daemon.run_forever(max_cycles=3)
    # First cycle + up to (max_cycles-1) more; HTTP started + stopped cleanly.
    assert cycles_seen["n"] >= 1
    assert cycles_seen["n"] <= 3


@pytest.mark.asyncio
async def test_run_forever_stops_on_event():
    daemon = _make_daemon(config_kwargs={"poll_interval_s": 5.0, "port": 0})
    stop = asyncio.Event()

    async def stopper():
        await asyncio.sleep(0.05)
        stop.set()

    await asyncio.gather(daemon.run_forever(stop_event=stop), stopper())
    # If it returned, the stop_event short-circuited the long interval.
    assert daemon._http is None  # stop_http() ran in finally


# ===========================================================================
# Bind default is localhost
# ===========================================================================


def test_default_bind_is_localhost():
    assert DEFAULT_BIND == "127.0.0.1"
    cfg = ServeConfig()
    assert cfg.bind == "127.0.0.1"
    assert cfg.port == DEFAULT_PORT


def test_cli_register_defaults_to_localhost():
    import argparse

    from dcent_toolbox.cli.commands import serve as serve_cmd

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    serve_cmd.register(sub)
    ns = parser.parse_args(["serve"])
    assert ns.bind == "127.0.0.1"
    assert ns.port == 9833
    assert ns.once is False
    assert hasattr(ns, "func")


def test_cli_parse_targets_helper():
    from dcent_toolbox.cli.commands.serve import _parse_targets

    assert _parse_targets("") == []
    assert _parse_targets("1.2.3.4") == ["1.2.3.4"]
    assert _parse_targets(" 1.1.1.1 , 2.2.2.2 ,") == ["1.1.1.1", "2.2.2.2"]


# ===========================================================================
# HTTP server actually serves
# ===========================================================================


@pytest.mark.asyncio
async def test_http_server_serves_metrics_and_status():
    daemon = _make_daemon(config_kwargs={"port": 0})  # ephemeral port
    await daemon.run_once()
    port = daemon.start_http()
    try:
        # /metrics
        with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
            assert resp.status == 200
            ctype = resp.headers.get("Content-Type", "")
            assert "text/plain" in ctype
            body = resp.read().decode("utf-8")
            assert "dcent_fleet_miners_online 2" in body
        # /status
        with urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as resp:
            assert resp.status == 200
            assert "application/json" in resp.headers.get("Content-Type", "")
            data = json.loads(resp.read().decode("utf-8"))
            assert data["service"] == "dcent-serve"
            assert data["fleet"]["total"] == 2
        # /healthz
        with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            assert resp.status == 200
    finally:
        daemon.stop_http()


# ===========================================================================
# Rules engine runs each tick + fires through the dispatcher
# ===========================================================================


@pytest.mark.asyncio
async def test_rules_tick_fires_on_temperature_threshold():
    from dcent_toolbox.core.rules.engine import ActionResult, Engine
    from dcent_toolbox.core.rules.scheduler import Scheduler
    from dcent_toolbox.core.rules.storage import RuleStorage

    # A hot miner so a temp rule fires.
    backends = {"10.0.0.1": FakeBackend(temps=[95.0]), "10.0.0.2": FakeBackend(temps=[40.0])}

    fired: list[tuple] = []

    async def recording_dispatcher(rule, target):
        return ActionResult(
            target_ip=str(target.get("ip", "")),
            action_type=rule.action.type,
            success=True,
            detail="recorded (no real notification sent)",
        )

    # In-memory storage seeded with one temperature rule.
    import tempfile
    import os

    tmpdir = tempfile.mkdtemp()
    storage = RuleStorage(path=os.path.join(tmpdir, "rules.yaml"))
    from dcent_toolbox.core.rules.engine import load_rule_from_mapping

    storage.add(
        load_rule_from_mapping(
            {
                "schema_version": 1,
                "id": "hot-room",
                "name": "Alert on hot miner",
                "cooldown_s": 0,
                "trigger": {
                    "type": "temperature_threshold",
                    "condition": "greater_than",
                    "threshold": 90,
                    "duration_s": 0,
                },
                "action": {"type": "notify_webhook", "url": "http://localhost/hook"},
            }
        )
    )

    engine = Engine(audit_log=None, action_dispatcher=recording_dispatcher)

    daemon = _make_daemon(backends=backends, enable_rules=True)
    daemon._rules_storage = storage
    daemon._rules_engine = engine

    def on_fire(rule, evaluation, results):
        fired.append((rule.id, [r.target_ip for r in results]))

    daemon._on_fire = on_fire

    await daemon.cycle(do_discovery=True)

    assert fired, "temperature rule should have fired on the 95C miner"
    rule_id, targets = fired[0]
    assert rule_id == "hot-room"
    assert "10.0.0.1" in targets
    assert "10.0.0.2" not in targets  # the 40C miner is fine


@pytest.mark.asyncio
async def test_rules_disabled_means_no_scheduler_built():
    daemon = _make_daemon(enable_rules=False)
    out = await daemon.rules_tick()
    assert out == []
    assert daemon._scheduler is None


# ===========================================================================
# Telemetry adapter bridges snapshots into rules eval
# ===========================================================================


def test_snapshot_telemetry_provider_reads_state():
    from dcent_toolbox.core.serve.daemon import _SnapshotTelemetryProvider

    state = {
        "1.1.1.1": MinerSnapshot(
            ip="1.1.1.1", online=True, temps=[60.0, 80.0],
            hashrate_ghs=100.0, pool_url="stratum+tcp://p:1",
        ),
        "2.2.2.2": MinerSnapshot(ip="2.2.2.2", online=False),
        "3.3.3.3": MinerSnapshot(ip="3.3.3.3", online=True, hashrate_ghs=0.0),
    }
    tp = _SnapshotTelemetryProvider(lambda: state)
    assert tp.get_temperatures("1.1.1.1") == [60.0, 80.0]
    assert tp.get_pool_state("1.1.1.1") == "connected"
    assert tp.get_pool_state("2.2.2.2") == "disconnected"
    assert tp.get_pool_state("missing") == "unknown"
    # online but zero hashrate => 1 dead chain
    assert tp.get_dead_chain_count("3.3.3.3") == 1
    assert tp.get_dead_chain_count("1.1.1.1") == 0
    # accepted_share never false-fires from serve
    assert tp.get_recent_share_count("1.1.1.1", 0.0) == 0
