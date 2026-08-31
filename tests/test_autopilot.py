"""Tests for `dcent autopilot` — profit-aware 5-min loop.

Coverage:
    * Config schema (TOML load, ToU schedule, per-miner overrides,
      duplicate-hour rejection, empty file refusal).
    * Profile catalog (model alias resolution, home-mode cap filtering).
    * Hashprice client (Hashrate Index success path, fallback path,
      stale-cache fallback). All HTTP calls are mocked.
    * Decision evaluator unit tests: exclusion, profile-lock,
      home-mode caps, penalty knob threshold, no-hashprice short-circuit.
    * Engine integration: dry-run produces no apply calls;
      apply=True calls the injected apply with the new profile name;
      decision-log JSONL emission; state-file persistence.
    * CLI: dry-run with missing config refuses with the helpful
      missing-config envelope (the Phase S4 contract — `--config
      /dev/null` triggers this branch via the "empty file" rejection).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import autopilot as autopilot_cmd
from dcent_toolbox.core.autopilot import (
    AutopilotConfig,
    AutopilotEngine,
    DEFAULT_PENALTY_KNOB_USD,
    HOME_FAN_CAP_PWM,
    HOME_VOLTAGE_CAP_MV,
    PerMinerOverride,
    evaluate_decision,
    load_config,
    profile_profit_usd_per_day,
    profiles_for_model,
    save_config,
)
from dcent_toolbox.core.autopilot.config import (
    EXAMPLE_CONFIG_TOML,
    DEFAULT_LOOP_INTERVAL_S,
    DEFAULT_POWER_PRICE_KWH,
)
from dcent_toolbox.core.autopilot.engine import DecisionReason
from dcent_toolbox.core.autopilot.hashprice import (
    HashpriceSnapshot,
    SOURCE_FALLBACK_COINGECKO,
    SOURCE_HASHRATE_INDEX,
    SOURCE_STALE_CACHE,
    HashpriceClient,
)
from dcent_toolbox.core.autopilot.profiles import (
    MinerProfile,
    get_model_key,
    profile_by_name,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _hp(usd: float = 0.10, source: str = SOURCE_HASHRATE_INDEX) -> HashpriceSnapshot:
    return HashpriceSnapshot(usd_per_th_per_day=usd, source=source)


def _write_config(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "autopilot.toml"
    p.write_text(body, encoding="utf-8")
    return p


def _minimal_config(tmp_path: Path, **overrides: Any) -> AutopilotConfig:
    cfg = AutopilotConfig(
        power_price_kwh=0.10,
        home_mode=True,
        loop_interval_s=300,
        decision_log=str(tmp_path / "decisions.jsonl"),
        state_path=str(tmp_path / "state.json"),
        pid_path=str(tmp_path / "autopilot.pid"),
    )
    for k, v in overrides.items():
        setattr(cfg, k, v)
    return cfg


# ===========================================================================
# Profiles catalog
# ===========================================================================


class TestProfiles:
    def test_get_model_key_known_aliases(self):
        assert get_model_key("S19") == "s19"
        assert get_model_key("Antminer S19j Pro") == "s19k"
        assert get_model_key("S21") == "s21"
        assert get_model_key("Antminer S21 XP") == "s21xp"
        assert profiles_for_model("Antminer S21 XP") == ()
        assert get_model_key("Antminer S19 XP") == "s19xp"
        assert profiles_for_model("Antminer S19 XP") == ()
        assert get_model_key("Antminer S19j XP") == "s19jxp"
        assert profiles_for_model("Antminer S19j XP") == ()
        assert get_model_key("BitAxe") == "bitaxe"

    def test_get_model_key_unknown_falls_back_to_s19(self):
        assert get_model_key("") == "s19"
        assert get_model_key("some-random-rig") == "s19"

    def test_profiles_for_model_returns_four_profiles(self):
        ps = profiles_for_model("s19")
        names = [p.name for p in ps]
        assert names == ["silent", "eco", "stock", "turbo"]

    def test_profile_by_name_lookup(self):
        p = profile_by_name("s19", "eco")
        assert p is not None and p.name == "eco"
        assert profile_by_name("s19", "nope") is None

    def test_profiles_are_ascending_hashrate(self):
        # silent < eco < stock < turbo for every model.
        from dcent_toolbox.core.autopilot.profiles import DEFAULT_PROFILES

        for model, profiles in DEFAULT_PROFILES.items():
            if model in {"s19xp", "s19jxp", "s21xp"}:
                assert profiles == ()
                continue
            rates = [p.hashrate_ths for p in profiles]
            assert rates == sorted(rates), f"{model} not ascending: {rates}"

    def test_bitaxe_silent_fits_home_caps(self):
        # The silent profile is the space-heater contract — voltage AND
        # fan PWM must fit under home-mode caps so a home user always
        # has at least one eligible profile.
        ps = profiles_for_model("bitaxe")
        silent = next(p for p in ps if p.name == "silent")
        assert silent.voltage_mv <= HOME_VOLTAGE_CAP_MV
        assert silent.fan_pwm <= HOME_FAN_CAP_PWM

    def test_every_model_has_a_home_compliant_profile(self):
        # Every supported model needs at least one profile that fits
        # the home caps — otherwise home-mode evaluation drops every
        # candidate and the engine emits no_profiles_available forever.
        from dcent_toolbox.core.autopilot.profiles import DEFAULT_PROFILES

        for model, profiles in DEFAULT_PROFILES.items():
            if model in {"s19xp", "s19jxp", "s21xp"}:
                assert profiles == ()
                continue
            compliant = [
                p
                for p in profiles
                if p.voltage_mv <= HOME_VOLTAGE_CAP_MV and p.fan_pwm <= HOME_FAN_CAP_PWM
            ]
            assert compliant, f"{model} has no home-mode-compliant profile"


# ===========================================================================
# Config schema
# ===========================================================================


class TestConfig:
    def test_minimal_toml_round_trip(self, tmp_path: Path):
        path = _write_config(
            tmp_path,
            "power_price_kwh = 0.12\nhome_mode = true\nloop_interval_s = 300\n",
        )
        cfg = load_config(path)
        assert cfg.power_price_kwh == 0.12
        assert cfg.home_mode is True
        assert cfg.loop_interval_s == 300

    def test_power_schedule_loaded(self, tmp_path: Path):
        body = (
            "power_price_kwh = 0.10\n"
            "[[power_schedule]]\nhour = 0\nprice = 0.06\n"
            "[[power_schedule]]\nhour = 18\nprice = 0.25\n"
        )
        path = _write_config(tmp_path, body)
        cfg = load_config(path)
        assert len(cfg.power_schedule) == 2
        assert cfg.power_price_for_hour(0) == 0.06
        assert cfg.power_price_for_hour(18) == 0.25
        # Fallback for hours without an entry.
        assert cfg.power_price_for_hour(12) == 0.10

    def test_duplicate_hour_rejected(self, tmp_path: Path):
        body = (
            "power_price_kwh = 0.10\n"
            "[[power_schedule]]\nhour = 5\nprice = 0.06\n"
            "[[power_schedule]]\nhour = 5\nprice = 0.07\n"
        )
        path = _write_config(tmp_path, body)
        with pytest.raises(ValueError, match="duplicate hour"):
            load_config(path)

    def test_per_miner_override(self, tmp_path: Path):
        body = (
            "power_price_kwh = 0.10\n"
            '[per_miner."192.168.1.100"]\n'
            "exclude = true\n"
            "penalty_knob_usd = 0.50\n"
        )
        path = _write_config(tmp_path, body)
        cfg = load_config(path)
        over = cfg.override_for("192.168.1.100")
        assert over.exclude is True
        assert over.penalty_knob_usd == 0.50

    def test_missing_file_raises_helpful(self, tmp_path: Path):
        with pytest.raises(FileNotFoundError, match="autopilot config not found"):
            load_config(tmp_path / "does-not-exist.toml")

    def test_empty_file_rejected_with_helpful_message(self, tmp_path: Path):
        # This is the contract behind `autopilot dry-run --config /dev/null`.
        # /dev/null is readable but empty → ValueError with schema hint.
        path = tmp_path / "empty.toml"
        path.write_text("")
        with pytest.raises(ValueError, match="empty"):
            load_config(path)

    def test_save_round_trip(self, tmp_path: Path):
        cfg = AutopilotConfig(
            power_price_kwh=0.07,
            home_mode=False,
            loop_interval_s=600,
            penalty_knob_usd=0.25,
        )
        path = save_config(cfg, tmp_path / "out.toml")
        assert path.exists()
        reloaded = load_config(path)
        assert reloaded.power_price_kwh == 0.07
        assert reloaded.home_mode is False
        assert reloaded.loop_interval_s == 600
        assert reloaded.penalty_knob_usd == 0.25

    def test_invalid_loop_interval_rejected(self, tmp_path: Path):
        path = _write_config(tmp_path, "power_price_kwh = 0.10\nloop_interval_s = 0\n")
        with pytest.raises(ValueError, match="loop_interval_s"):
            load_config(path)

    def test_example_schema_renders(self):
        # Sanity check the example schema string is parseable.
        assert "power_price_kwh" in EXAMPLE_CONFIG_TOML
        assert "home_mode" in EXAMPLE_CONFIG_TOML


# ===========================================================================
# Pure profit math
# ===========================================================================


class TestProfitMath:
    def test_revenue_minus_power_cost(self):
        p = MinerProfile(
            name="stock",
            hashrate_ths=100.0,
            watts=3250,
            voltage_mv=14000,
            frequency_mhz=550,
            fan_pwm=80,
        )
        score = profile_profit_usd_per_day(
            p, hashprice_usd_per_th_per_day=0.10, power_price_usd_per_kwh=0.10
        )
        assert score.revenue_usd_per_day == pytest.approx(10.0)
        assert score.power_cost_usd_per_day == pytest.approx(7.8, abs=0.01)
        assert score.profit_usd_per_day == pytest.approx(2.2, abs=0.01)

    def test_zero_hashprice_zero_revenue(self):
        p = MinerProfile("silent", 7.0, 720, 8000, 350, 25)
        score = profile_profit_usd_per_day(p, 0.0, 0.10)
        assert score.revenue_usd_per_day == 0.0
        assert score.profit_usd_per_day < 0  # all cost


# ===========================================================================
# Decision evaluator
# ===========================================================================


class TestEvaluateDecision:
    def test_excluded_short_circuits(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=True,
            override=PerMinerOverride(exclude=True),
        )
        assert d.reason == DecisionReason.EXCLUDED.value
        assert d.chosen_profile == "stock"  # unchanged
        assert d.applied is False

    def test_profile_lock_forces_named_profile(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=False,
            override=PerMinerOverride(profile_lock="eco"),
        )
        assert d.reason == DecisionReason.PROFILE_LOCKED.value
        assert d.chosen_profile == "eco"

    def test_profile_lock_unknown_name_records_error(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=False,
            override=PerMinerOverride(profile_lock="bogus"),
        )
        assert d.reason == DecisionReason.PROFILE_LOCKED.value
        assert "unknown profile" in d.apply_error

    def test_home_mode_drops_high_voltage_profiles(self):
        # In home mode, the s19 turbo (15000mV) and stock (14000mV
        # but fan_pwm=80 > 30) are both dropped → only silent (25 fan)
        # and eco (50 fan) candidates survive... wait, eco fan_pwm=50 too.
        # → silent only survives.
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="silent",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=True,
            override=PerMinerOverride(),
        )
        # silent is the only home-mode-compliant profile → held_best.
        assert d.reason == DecisionReason.HELD_BEST.value
        assert d.chosen_profile == "silent"
        # Scores list should ONLY contain home-cap-compliant profiles.
        for score_row in d.scores:
            assert score_row["voltage_mv"] <= HOME_VOLTAGE_CAP_MV
            assert score_row["fan_pwm"] <= HOME_FAN_CAP_PWM

    def test_home_mode_drops_current_profile_forces_switch(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="turbo",  # 15000 mV — caps it out
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=True,
            override=PerMinerOverride(),
        )
        # Current dropped → must switch to whatever survives.
        assert d.reason == DecisionReason.SWITCHED.value
        assert d.chosen_profile == "silent"  # only home-compliant s19 profile

    def test_no_hashprice_holds_current(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.0, source=SOURCE_STALE_CACHE),
            power_price_usd_per_kwh=0.10,
            home_mode=False,
            override=PerMinerOverride(),
        )
        assert d.reason == DecisionReason.NO_HASHPRICE.value
        assert d.chosen_profile == "stock"

    def test_penalty_knob_holds_below_threshold(self):
        # Choose profile candidates where the deltas are tiny.
        # We construct a custom profile set so we can pin the math.
        custom_profiles = [
            MinerProfile(
                "stock",
                hashrate_ths=100.0,
                watts=1000,
                voltage_mv=14000,
                frequency_mhz=500,
                fan_pwm=20,
            ),
            MinerProfile(
                "eco",
                hashrate_ths=100.05,
                watts=1000,
                voltage_mv=14000,
                frequency_mhz=500,
                fan_pwm=20,
            ),
        ]
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=True,  # both candidates fit caps
            override=PerMinerOverride(penalty_knob_usd=DEFAULT_PENALTY_KNOB_USD),
            profiles=custom_profiles,
        )
        # eco's delta is 0.05 hashrate × $0.10 = $0.005/day — well below knob.
        assert d.reason == DecisionReason.HELD_BELOW_PENALTY.value
        assert d.chosen_profile == "stock"
        assert d.profit_delta_usd_per_day > 0  # eco still wins on raw profit

    def test_penalty_knob_allows_switch_above_threshold(self):
        custom_profiles = [
            MinerProfile(
                "stock",
                hashrate_ths=100.0,
                watts=2000,
                voltage_mv=14000,
                frequency_mhz=500,
                fan_pwm=20,
            ),
            MinerProfile(
                "eco",
                hashrate_ths=100.0,
                watts=500,
                voltage_mv=14000,
                frequency_mhz=400,
                fan_pwm=20,
            ),
        ]
        # eco uses 1500W less → saves ~$3.60/day at $0.10/kWh → >> $0.10 knob.
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.10,
            home_mode=True,
            override=PerMinerOverride(penalty_knob_usd=DEFAULT_PENALTY_KNOB_USD),
            profiles=custom_profiles,
        )
        assert d.reason == DecisionReason.SWITCHED.value
        assert d.chosen_profile == "eco"

    def test_decision_records_full_score_table(self):
        d = evaluate_decision(
            ip="1.2.3.4",
            model="s19",
            current_profile_name="stock",
            hashprice=_hp(0.10),
            power_price_usd_per_kwh=0.05,
            home_mode=False,
            override=PerMinerOverride(),
        )
        assert len(d.scores) == 4  # silent / eco / stock / turbo
        for s in d.scores:
            assert "profit_usd_per_day" in s
            assert "revenue_usd_per_day" in s
            assert "power_cost_usd_per_day" in s


# ===========================================================================
# Engine integration
# ===========================================================================


@dataclass
class _FakeHashpriceClient:
    """Test stub for the hashprice fetcher."""

    snapshot: HashpriceSnapshot

    async def fetch(self) -> HashpriceSnapshot:
        return self.snapshot


class TestEngine:
    @pytest.fixture
    def cfg_with_one_miner(self, tmp_path: Path) -> AutopilotConfig:
        cfg = _minimal_config(tmp_path)
        from dcent_toolbox.core.autopilot.config import MinerHint

        cfg.miners = [MinerHint(ip="10.0.0.1", model="s19", firmware="luxos")]
        return cfg

    def test_dry_run_does_not_apply(self, cfg_with_one_miner: AutopilotConfig):
        apply_calls: list[tuple[str, str]] = []

        async def fake_apply(ip: str, name: str) -> bool:
            apply_calls.append((ip, name))
            return True

        engine = AutopilotEngine(
            cfg_with_one_miner,
            hashprice_client=_FakeHashpriceClient(_hp(0.10)),
            apply_profile=fake_apply,
        )
        snap = asyncio.run(engine.run_once(apply=False))
        assert apply_calls == []
        assert len(snap.decisions) == 1
        assert snap.decisions[0].applied is False

    def test_apply_called_on_switch(self, tmp_path: Path):
        cfg = _minimal_config(tmp_path, home_mode=False)
        from dcent_toolbox.core.autopilot.config import MinerHint

        cfg.miners = [MinerHint(ip="10.0.0.2", model="s19", firmware="luxos")]
        # High hashprice → turbo wins by a lot.
        apply_calls: list[tuple[str, str]] = []

        async def fake_apply(ip: str, name: str) -> bool:
            apply_calls.append((ip, name))
            return True

        engine = AutopilotEngine(
            cfg,
            hashprice_client=_FakeHashpriceClient(_hp(1.0)),
            apply_profile=fake_apply,
        )
        snap = asyncio.run(engine.run_once(apply=True))
        # Expect at least one applied switch.
        applied = [d for d in snap.decisions if d.applied]
        assert applied, f"no apply happened; decisions={snap.decisions}"
        assert apply_calls and apply_calls[0][0] == "10.0.0.2"

    def test_decision_log_jsonl_emitted(self, cfg_with_one_miner: AutopilotConfig):
        engine = AutopilotEngine(
            cfg_with_one_miner,
            hashprice_client=_FakeHashpriceClient(_hp(0.10)),
        )
        asyncio.run(engine.run_once(apply=False))
        log_path = Path(cfg_with_one_miner.decision_log)
        assert log_path.exists()
        lines = [ln for ln in log_path.read_text().splitlines() if ln.strip()]
        assert len(lines) >= 1
        row = json.loads(lines[0])
        assert row["ip"] == "10.0.0.1"
        assert "reason" in row
        assert "hashprice_usd_per_th_per_day" in row

    def test_state_file_persisted(self, cfg_with_one_miner: AutopilotConfig):
        engine = AutopilotEngine(
            cfg_with_one_miner,
            hashprice_client=_FakeHashpriceClient(_hp(0.10)),
        )
        asyncio.run(engine.run_once(apply=False))
        state_path = Path(cfg_with_one_miner.state_path)
        assert state_path.exists()
        payload = json.loads(state_path.read_text())
        assert "decisions" in payload and "miners" in payload

    def test_exclusion_honored_at_engine_level(self, tmp_path: Path):
        cfg = _minimal_config(tmp_path)
        from dcent_toolbox.core.autopilot.config import MinerHint

        cfg.miners = [MinerHint(ip="10.0.0.3", model="s19")]
        cfg.per_miner = {"10.0.0.3": PerMinerOverride(exclude=True)}

        apply_calls: list[tuple[str, str]] = []

        async def fake_apply(ip: str, name: str) -> bool:
            apply_calls.append((ip, name))
            return True

        engine = AutopilotEngine(
            cfg,
            hashprice_client=_FakeHashpriceClient(_hp(1.0)),
            apply_profile=fake_apply,
        )
        snap = asyncio.run(engine.run_once(apply=True))
        assert apply_calls == [], "exclude=true must skip apply"
        assert snap.decisions[0].reason == DecisionReason.EXCLUDED.value

    def test_apply_failure_records_reason(self, tmp_path: Path):
        cfg = _minimal_config(tmp_path, home_mode=False)
        from dcent_toolbox.core.autopilot.config import MinerHint

        cfg.miners = [MinerHint(ip="10.0.0.4", model="s19")]

        async def failing_apply(ip: str, name: str) -> bool:
            return False

        engine = AutopilotEngine(
            cfg,
            hashprice_client=_FakeHashpriceClient(_hp(1.0)),
            apply_profile=failing_apply,
        )
        snap = asyncio.run(engine.run_once(apply=True))
        bad = [d for d in snap.decisions if d.reason == DecisionReason.APPLY_FAILED.value]
        assert bad, f"expected apply_failed; got {[d.reason for d in snap.decisions]}"

    def test_apply_raises_records_error(self, tmp_path: Path):
        cfg = _minimal_config(tmp_path, home_mode=False)
        from dcent_toolbox.core.autopilot.config import MinerHint

        cfg.miners = [MinerHint(ip="10.0.0.5", model="s19")]

        async def raising_apply(ip: str, name: str) -> bool:
            raise RuntimeError("ssh closed")

        engine = AutopilotEngine(
            cfg,
            hashprice_client=_FakeHashpriceClient(_hp(1.0)),
            apply_profile=raising_apply,
        )
        snap = asyncio.run(engine.run_once(apply=True))
        bad = [d for d in snap.decisions if d.reason == DecisionReason.APPLY_FAILED.value]
        assert bad
        assert bad[0].apply_error == "ssh closed"

    def test_run_forever_respects_max_ticks(self, cfg_with_one_miner: AutopilotConfig):
        cfg_with_one_miner.loop_interval_s = 1  # tiny so test stays fast
        engine = AutopilotEngine(
            cfg_with_one_miner,
            hashprice_client=_FakeHashpriceClient(_hp(0.10)),
        )

        async def runner():
            return await engine.run_forever(max_ticks=2)

        ticks = asyncio.run(runner())
        assert ticks == 2


# ===========================================================================
# Hashprice client (HTTP mocked)
# ===========================================================================


class _MockResponse:
    def __init__(self, status_code: int, body):
        self.status_code = status_code
        self._body = body

    def json(self) -> Any:
        return self._body

    @property
    def text(self) -> str:
        return str(self._body)


class _MockClient:
    """Replaces httpx.AsyncClient with a route table."""

    def __init__(self, routes: dict[str, _MockResponse]):
        self._routes = routes

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        return None

    async def get(self, url: str, **kwargs):
        for prefix, resp in self._routes.items():
            if url.startswith(prefix):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        return _MockResponse(404, {})


class TestHashprice:
    def test_primary_path_parses_top_level_key(self):
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(
                200, {"hashprice_usd_per_th_per_day": 0.075}
            ),
        }
        client = HashpriceClient(http_client_factory=lambda: _MockClient(routes))
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_HASHRATE_INDEX
        assert snap.usd_per_th_per_day == pytest.approx(0.075)

    def test_primary_path_parses_nested_data(self):
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(
                200, {"data": {"hashprice_usd_per_th_per_day": 0.09}}
            ),
        }
        client = HashpriceClient(http_client_factory=lambda: _MockClient(routes))
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_HASHRATE_INDEX
        assert snap.usd_per_th_per_day == pytest.approx(0.09)

    def test_primary_fail_then_fallback(self):
        # Primary returns 500 → fallback path computes from CoinGecko + mempool.
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(500, {}),
            "https://api.coingecko.com/api/v3/simple/price": _MockResponse(
                200, {"bitcoin": {"usd": 60000.0}}
            ),
            "https://mempool.space/api/v1/mining/hashrate/3d": _MockResponse(
                200,
                {"currentHashrate": 6.0e20},  # ~600 EH/s
            ),
            "https://mempool.space/api/blocks/tip/height": _MockResponse(200, 850000),
            "https://mempool.space/api/v1/blocks/": _MockResponse(
                200,
                [{"extras": {"reward": 312500000}}],  # 3.125 BTC in sats
            ),
        }
        client = HashpriceClient(http_client_factory=lambda: _MockClient(routes))
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_FALLBACK_COINGECKO
        assert snap.usd_per_th_per_day > 0
        assert snap.btc_usd == 60000.0

    def test_fallback_via_current_difficulty(self):
        # mining/hashrate endpoint exposes currentDifficulty (not
        # currentHashrate) → engine derives H/s from difficulty.
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(500, {}),
            "https://api.coingecko.com/api/v3/simple/price": _MockResponse(
                200, {"bitcoin": {"usd": 60000.0}}
            ),
            "https://mempool.space/api/v1/mining/hashrate/3d": _MockResponse(
                200, {"currentDifficulty": 80_000_000_000_000.0}
            ),
            "https://mempool.space/api/blocks/tip/height": _MockResponse(200, 850000),
            "https://mempool.space/api/v1/blocks/": _MockResponse(
                200, [{"extras": {"reward": 312500000}}]
            ),
        }
        client = HashpriceClient(http_client_factory=lambda: _MockClient(routes))
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_FALLBACK_COINGECKO
        assert snap.usd_per_th_per_day > 0
        assert snap.network_hashrate_phs is not None and snap.network_hashrate_phs > 0

    def test_both_paths_fail_returns_stale_zero(self):
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(500, {}),
            "https://api.coingecko.com/api/v3/simple/price": _MockResponse(500, {}),
        }
        client = HashpriceClient(http_client_factory=lambda: _MockClient(routes))
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_STALE_CACHE
        assert snap.usd_per_th_per_day == 0.0
        assert snap.error  # some explanation string

    def test_cached_snapshot_preserved_on_failure(self):
        cached = HashpriceSnapshot(usd_per_th_per_day=0.123, source=SOURCE_HASHRATE_INDEX)
        routes = {
            "https://data.hashrateindex.com/v1/hashprice": _MockResponse(500, {}),
            "https://api.coingecko.com/api/v3/simple/price": _MockResponse(500, {}),
        }
        client = HashpriceClient(
            http_client_factory=lambda: _MockClient(routes),
            cached=cached,
        )
        snap = asyncio.run(client.fetch())
        assert snap.source == SOURCE_STALE_CACHE
        assert snap.usd_per_th_per_day == 0.123


# ===========================================================================
# CLI dry-run + missing-config contract
# ===========================================================================


class TestCli:
    def test_dry_run_missing_config_refuses(self, tmp_path, capsys):
        # The contract: `autopilot dry-run --config /dev/null` (or any
        # missing file) must refuse with a helpful message. /dev/null on
        # POSIX is readable + empty → ValueError("autopilot config ...
        # is empty"). We use a non-existent path to exercise the
        # FileNotFoundError branch; the empty-file case is covered in
        # TestConfig.
        args = argparse.Namespace(
            config=str(tmp_path / "missing.toml"),
            output_format="json",
        )
        autopilot_cmd.run_dry_run(args)
        out = capsys.readouterr().out
        payload = json.loads(out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_CONFIG_MISSING
        assert payload["success"] is False
        assert "autopilot config required" in payload["detail"]

    def test_dry_run_empty_config_refuses_dev_null_style(self, tmp_path, capsys):
        # Exercises the empty-file branch directly. On Windows there's
        # no /dev/null; the test creates an empty file as the moral
        # equivalent.
        path = tmp_path / "empty.toml"
        path.write_text("")
        args = argparse.Namespace(config=str(path), output_format="json")
        autopilot_cmd.run_dry_run(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_CONFIG_MISSING
        assert "is empty" in payload["detail"] or "config required" in payload["detail"]

    def test_dry_run_with_valid_config_emits_envelope(self, tmp_path, capsys, monkeypatch):
        cfg = _minimal_config(tmp_path)
        path = save_config(cfg, tmp_path / "ap.toml")

        # Patch the engine constructor used inside the CLI to inject a
        # fake hashprice client so the test never touches the network.
        from dcent_toolbox.cli.commands import autopilot as mod

        class _PinnedEngine(AutopilotEngine):
            def __init__(self, c):  # noqa: D401
                super().__init__(
                    c,
                    hashprice_client=_FakeHashpriceClient(_hp(0.10)),
                )

        monkeypatch.setattr(mod, "AutopilotEngine", _PinnedEngine)

        args = argparse.Namespace(config=str(path), output_format="json")
        mod.run_dry_run(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == mod.STATE_DRY_RUN_READY
        assert payload["success"] is True
        assert payload["device_contact"] == "none"
        assert "snapshot" in payload

    def test_config_show_no_file_emits_schema(self, tmp_path, capsys):
        args = argparse.Namespace(
            config=str(tmp_path / "nope.toml"),
            output_format="json",
        )
        autopilot_cmd.run_config_show(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_CONFIG_MISSING
        assert "schema" in payload

    def test_config_set_writes_flat_key(self, tmp_path, capsys):
        path = tmp_path / "ap.toml"
        args = argparse.Namespace(
            config=str(path),
            key="power_price_kwh",
            value="0.17",
            output_format="json",
        )
        autopilot_cmd.run_config_set(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_CONFIG_WRITE_ACKNOWLEDGED
        cfg = load_config(path)
        assert cfg.power_price_kwh == 0.17

    def test_config_set_rejects_unsupported_key(self, tmp_path, capsys):
        args = argparse.Namespace(
            config=str(tmp_path / "ap.toml"),
            key="per_miner",
            value="?",
            output_format="json",
        )
        autopilot_cmd.run_config_set(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_FAILED
        assert "key_not_supported" in payload["proof_scope"]

    def test_status_no_state_returns_not_running(self, tmp_path, capsys):
        cfg = _minimal_config(tmp_path)
        path = save_config(cfg, tmp_path / "ap.toml")
        args = argparse.Namespace(config=str(path), output_format="json")
        autopilot_cmd.run_status(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_LOOP_NOT_RUNNING

    def test_stop_no_pidfile_returns_not_running(self, tmp_path, capsys):
        cfg = _minimal_config(tmp_path)
        path = save_config(cfg, tmp_path / "ap.toml")
        args = argparse.Namespace(config=str(path), output_format="json")
        autopilot_cmd.run_stop(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_LOOP_NOT_RUNNING

    def test_start_plan_only(self, tmp_path, capsys):
        cfg = _minimal_config(tmp_path)
        path = save_config(cfg, tmp_path / "ap.toml")
        args = argparse.Namespace(
            config=str(path),
            output_format="json",
            dry_run=True,
            max_ticks=None,
        )
        autopilot_cmd.run_start(args)
        payload = json.loads(capsys.readouterr().out)
        assert payload["proof_ladder_state"] == autopilot_cmd.STATE_DRY_RUN_READY
        assert "plan-only" in payload["detail"]
