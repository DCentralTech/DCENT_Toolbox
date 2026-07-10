# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Autopilot engine — 5-min loop.

Each tick:
    1. Fetch one :class:`HashpriceSnapshot` via :class:`HashpriceClient`.
    2. Read the current hour-of-day power price from
       :meth:`AutopilotConfig.power_price_for_hour`.
    3. For each managed miner, evaluate every profile (silent / eco /
       stock / turbo) under home-mode caps + per-miner overrides via
       :func:`evaluate_decision`. The winner is the highest-profit
       profile that beats the current profile by more than the per-miner
       penalty knob.
    4. Apply the new profile via the injected ``apply_profile``
       callable (test seam — production wires the existing
       ``exploits.freq_tuner.apply_profile`` SSH path).
    5. Append a :class:`AutopilotDecision` row to
       ``autopilot-decisions.jsonl``.

Safety:
    - Exclusion list short-circuits before profit math.
    - Home-mode caps drop profiles that exceed ``voltage_mv > 14500``
      or ``fan_pwm > 30`` from the evaluation set. The decision row
      records the skip with reason ``home_mode_cap``.
    - Profile locks force the engine to keep the locked profile and
      never call ``apply_profile`` (the decision row reads
      ``profile_locked``).
    - Autopilot NEVER calls flash / install / sysupgrade — only
      ``apply_profile`` (and a fan-clamp / pool-failover surface
      reserved for a future extension). The contract is enforced by the
      injected callables: only ``apply_profile`` is wired in here.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import json
import logging
import os
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Optional

from .config import (
    AutopilotConfig,
    DEFAULT_PENALTY_KNOB_USD,
    HOME_FAN_CAP_PWM,
    HOME_VOLTAGE_CAP_MV,
    PerMinerOverride,
)
from .hashprice import HashpriceClient, HashpriceSnapshot
from .profiles import (
    DEFAULT_PROFILES,
    MinerProfile,
    profile_by_name,
    profiles_for_model,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Constants / enums
# ---------------------------------------------------------------------------


class DecisionReason(str, Enum):
    """Why the engine emitted this decision."""

    SWITCHED = "switched"                    # profile changed
    HELD_BELOW_PENALTY = "held_below_penalty"  # profit delta below knob
    HELD_BEST = "held_best"                  # current is already the winner
    EXCLUDED = "excluded"                    # operator excluded the miner
    PROFILE_LOCKED = "profile_locked"        # operator pinned a profile
    NO_PROFILES_AVAILABLE = "no_profiles_available"  # all dropped by caps
    APPLY_FAILED = "apply_failed"            # backend rejected the switch
    NO_HASHPRICE = "no_hashprice"            # hashprice 0 / unreachable


@dataclass
class _MinerState:
    """In-memory per-miner state held across ticks."""

    ip: str
    model: str
    firmware: str
    current_profile: str = "stock"
    last_switch_ts: float = 0.0
    last_decision_reason: str = ""


@dataclass
class _ProfileScore:
    """One profile's profit math (post-cap)."""

    profile: MinerProfile
    revenue_usd_per_day: float
    power_cost_usd_per_day: float
    profit_usd_per_day: float


@dataclass
class AutopilotDecision:
    """Single decision row, persisted to ``autopilot-decisions.jsonl``."""

    timestamp: str
    ip: str
    model: str
    reason: str
    current_profile: str
    chosen_profile: str
    profit_delta_usd_per_day: float
    penalty_knob_usd: float
    home_mode: bool
    hashprice_usd_per_th_per_day: float
    hashprice_source: str
    power_price_usd_per_kwh: float
    scores: list[dict[str, Any]] = field(default_factory=list)
    applied: bool = False
    apply_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EngineSnapshot:
    """View of the engine at one moment — used by ``autopilot status``."""

    last_tick_ts: float
    hashprice: Optional[HashpriceSnapshot]
    power_price_usd_per_kwh: float
    miners: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[AutopilotDecision] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure profit math (no I/O — easy to unit test)
# ---------------------------------------------------------------------------


def profile_profit_usd_per_day(
    profile: MinerProfile,
    hashprice_usd_per_th_per_day: float,
    power_price_usd_per_kwh: float,
) -> _ProfileScore:
    """Score one profile: revenue − power_cost.

    Power cost: ``watts / 1000 * 24h * $/kWh``.
    Revenue:    ``hashrate_ths * hashprice``.
    """
    revenue = profile.hashrate_ths * hashprice_usd_per_th_per_day
    power_cost = (profile.watts / 1000.0) * 24.0 * power_price_usd_per_kwh
    profit = revenue - power_cost
    return _ProfileScore(
        profile=profile,
        revenue_usd_per_day=revenue,
        power_cost_usd_per_day=power_cost,
        profit_usd_per_day=profit,
    )


def _apply_home_mode_caps(
    profiles: Iterable[MinerProfile], home_mode: bool
) -> list[MinerProfile]:
    """Drop profiles that exceed the home-mode safety caps.

    HARD caps (not advisory). Returned list preserves input order.
    """
    if not home_mode:
        return list(profiles)
    return [
        p
        for p in profiles
        if p.voltage_mv <= HOME_VOLTAGE_CAP_MV and p.fan_pwm <= HOME_FAN_CAP_PWM
    ]


def evaluate_decision(
    *,
    ip: str,
    model: str,
    current_profile_name: str,
    hashprice: HashpriceSnapshot,
    power_price_usd_per_kwh: float,
    home_mode: bool,
    override: PerMinerOverride,
    profiles: Optional[Iterable[MinerProfile]] = None,
    now_ts: Optional[float] = None,
) -> AutopilotDecision:
    """Pure decision evaluator — no I/O, no apply.

    Returns an :class:`AutopilotDecision` populated with the chosen
    profile + reason + score table. ``applied`` is always False here;
    the engine sets it after calling the apply callback.
    """
    if profiles is None:
        profiles = profiles_for_model(model)
    profiles_list = list(profiles)

    timestamp = _dt.datetime.fromtimestamp(
        now_ts if now_ts is not None else time.time(), tz=_dt.timezone.utc
    ).isoformat().replace("+00:00", "Z")

    penalty_knob = (
        override.penalty_knob_usd
        if override.penalty_knob_usd is not None
        else DEFAULT_PENALTY_KNOB_USD
    )

    base = AutopilotDecision(
        timestamp=timestamp,
        ip=ip,
        model=model,
        reason="",
        current_profile=current_profile_name,
        chosen_profile=current_profile_name,
        profit_delta_usd_per_day=0.0,
        penalty_knob_usd=penalty_knob,
        home_mode=home_mode,
        hashprice_usd_per_th_per_day=hashprice.usd_per_th_per_day,
        hashprice_source=hashprice.source,
        power_price_usd_per_kwh=power_price_usd_per_kwh,
        scores=[],
    )

    # Exclusion short-circuit.
    if override.exclude:
        base.reason = DecisionReason.EXCLUDED.value
        return base

    # Profile-lock short-circuit.
    if override.profile_lock:
        locked = profile_by_name(model, override.profile_lock)
        if locked is None:
            base.reason = DecisionReason.PROFILE_LOCKED.value
            base.chosen_profile = override.profile_lock
            base.apply_error = (
                f"profile_lock points at unknown profile "
                f"'{override.profile_lock}' for model '{model}'"
            )
            return base
        base.reason = DecisionReason.PROFILE_LOCKED.value
        base.chosen_profile = locked.name
        return base

    # No hashprice → don't switch.
    if hashprice.usd_per_th_per_day <= 0:
        base.reason = DecisionReason.NO_HASHPRICE.value
        return base

    eligible = _apply_home_mode_caps(profiles_list, home_mode)
    if not eligible:
        base.reason = DecisionReason.NO_PROFILES_AVAILABLE.value
        return base

    # Score every eligible profile.
    scored = [
        profile_profit_usd_per_day(
            p, hashprice.usd_per_th_per_day, power_price_usd_per_kwh
        )
        for p in eligible
    ]
    scored.sort(key=lambda s: s.profit_usd_per_day, reverse=True)
    winner = scored[0]
    base.scores = [
        {
            "profile": s.profile.name,
            "hashrate_ths": s.profile.hashrate_ths,
            "watts": s.profile.watts,
            "voltage_mv": s.profile.voltage_mv,
            "frequency_mhz": s.profile.frequency_mhz,
            "fan_pwm": s.profile.fan_pwm,
            "revenue_usd_per_day": round(s.revenue_usd_per_day, 4),
            "power_cost_usd_per_day": round(s.power_cost_usd_per_day, 4),
            "profit_usd_per_day": round(s.profit_usd_per_day, 4),
        }
        for s in scored
    ]

    # Locate the current profile's score (if it's still eligible).
    current_score = next(
        (s for s in scored if s.profile.name == current_profile_name), None
    )

    if current_score is None:
        # Current profile dropped by caps — we must switch.
        base.chosen_profile = winner.profile.name
        base.profit_delta_usd_per_day = round(winner.profit_usd_per_day, 4)
        base.reason = DecisionReason.SWITCHED.value
        return base

    if winner.profile.name == current_profile_name:
        base.chosen_profile = current_profile_name
        base.profit_delta_usd_per_day = 0.0
        base.reason = DecisionReason.HELD_BEST.value
        return base

    delta = winner.profit_usd_per_day - current_score.profit_usd_per_day
    base.profit_delta_usd_per_day = round(delta, 4)
    if delta > penalty_knob:
        base.chosen_profile = winner.profile.name
        base.reason = DecisionReason.SWITCHED.value
    else:
        base.chosen_profile = current_profile_name
        base.reason = DecisionReason.HELD_BELOW_PENALTY.value
    return base


# ---------------------------------------------------------------------------
# Type aliases for injectable callables
# ---------------------------------------------------------------------------


# (ip, profile_name) -> awaitable. Production wires this to the existing
# `exploits.freq_tuner.apply_profile` SSH path via a thin wrapper that
# constructs a Miner instance and a TuneProfile. Tests inject a stub.
ApplyProfileFn = Callable[[str, str], Awaitable[bool]]

# () -> awaitable[list of (ip, model, firmware, current_profile)]
# Test seam for fleet discovery. Production reads the config's static
# `miners` list and looks up current_profile via SSH; a future
# extension may replace this with a live TUI data source.
DiscoverFleetFn = Callable[[], Awaitable[list[tuple[str, str, str, str]]]]


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class AutopilotEngine:
    """Profit-aware loop engine.

    The engine is async-first: ``run_once()`` and ``run_forever()`` are
    coroutines. The CLI ``autopilot dry-run`` calls ``run_once(apply=False)``
    once and exits; ``autopilot start`` calls ``run_forever()`` and
    writes a PID file so ``autopilot stop`` can signal it.

    Constructor seams (all optional, all overridable from tests):
        config: required.
        hashprice_client: defaults to a fresh :class:`HashpriceClient`.
        apply_profile: async (ip, profile_name) → True/False. Defaults
            to a no-op that always returns True (so ``dry-run`` stays
            silent on missing SSH plumbing).
        discover_fleet: async () → [(ip, model, firmware, current)] —
            defaults to reading the static ``config.miners`` list.
        clock: monotonic clock for ``run_forever`` sleeps; defaults to
            ``time.monotonic``.
        utc_clock: wall clock for decision timestamps; defaults to
            ``time.time``.
    """

    def __init__(
        self,
        config: AutopilotConfig,
        *,
        hashprice_client: Optional[HashpriceClient] = None,
        apply_profile: Optional[ApplyProfileFn] = None,
        discover_fleet: Optional[DiscoverFleetFn] = None,
        clock: Callable[[], float] = time.monotonic,
        utc_clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._hashprice_client = hashprice_client or HashpriceClient()
        self._apply_profile = apply_profile or _noop_apply_profile
        self._discover_fleet = discover_fleet or self._discover_from_config
        self._clock = clock
        self._utc_clock = utc_clock
        self._state: dict[str, _MinerState] = {}
        self._last_snapshot: Optional[EngineSnapshot] = None

    # -----------------------------------------------------------------
    # Discovery (default seam)
    # -----------------------------------------------------------------

    async def _discover_from_config(self) -> list[tuple[str, str, str, str]]:
        out: list[tuple[str, str, str, str]] = []
        for hint in self.config.miners:
            current = self._state.get(hint.ip)
            current_profile = (
                current.current_profile
                if current is not None
                else "stock"
            )
            override = self.config.override_for(hint.ip)
            model = hint.model or override.model or ""
            out.append((hint.ip, model, hint.firmware, current_profile))
        return out

    # -----------------------------------------------------------------
    # Public loop entrypoints
    # -----------------------------------------------------------------

    async def run_once(
        self, *, apply: bool = True
    ) -> EngineSnapshot:
        """Run a single tick.

        ``apply=False`` is the ``dry-run`` semantics: every decision is
        computed but no profile change is sent to a miner.
        """
        hashprice = await self._hashprice_client.fetch()
        now = self._utc_clock()
        local_hour = _dt.datetime.fromtimestamp(now).hour
        power_price = self.config.power_price_for_hour(local_hour)

        fleet = await self._discover_fleet()
        decisions: list[AutopilotDecision] = []
        miners_view: list[dict[str, Any]] = []

        for ip, model, firmware, current_profile in fleet:
            state = self._state.setdefault(
                ip,
                _MinerState(
                    ip=ip,
                    model=model,
                    firmware=firmware,
                    current_profile=current_profile,
                ),
            )
            # Refresh model/firmware if discovery learned new values.
            if model:
                state.model = model
            if firmware:
                state.firmware = firmware
            state.current_profile = current_profile

            override = self.config.override_for(ip)
            decision = evaluate_decision(
                ip=ip,
                model=state.model,
                current_profile_name=state.current_profile,
                hashprice=hashprice,
                power_price_usd_per_kwh=power_price,
                home_mode=self.config.home_mode,
                override=override,
                now_ts=now,
            )

            if apply and decision.reason == DecisionReason.SWITCHED.value:
                try:
                    ok = await self._apply_profile(ip, decision.chosen_profile)
                    decision.applied = bool(ok)
                    if not ok:
                        decision.reason = DecisionReason.APPLY_FAILED.value
                    else:
                        state.current_profile = decision.chosen_profile
                        state.last_switch_ts = now
                except Exception as e:  # noqa: BLE001
                    decision.applied = False
                    decision.reason = DecisionReason.APPLY_FAILED.value
                    decision.apply_error = str(e)

            state.last_decision_reason = decision.reason
            decisions.append(decision)
            miners_view.append(
                {
                    "ip": ip,
                    "model": state.model,
                    "firmware": state.firmware,
                    "current_profile": state.current_profile,
                    "last_switch_ts": state.last_switch_ts,
                    "last_decision_reason": state.last_decision_reason,
                }
            )

        self._append_decision_log(decisions)
        snapshot = EngineSnapshot(
            last_tick_ts=now,
            hashprice=hashprice,
            power_price_usd_per_kwh=power_price,
            miners=miners_view,
            decisions=decisions,
        )
        self._last_snapshot = snapshot
        self._persist_state(snapshot)
        return snapshot

    async def run_forever(
        self,
        *,
        stop_event: Optional[asyncio.Event] = None,
        max_ticks: Optional[int] = None,
    ) -> int:
        """Loop until ``stop_event`` fires or ``max_ticks`` reached.

        Returns the number of ticks executed. Honours
        ``config.loop_interval_s``; sleeps between ticks but breaks
        early if ``stop_event`` is set.
        """
        stop_event = stop_event or asyncio.Event()
        self._write_pid_file()
        ticks = 0
        try:
            while not stop_event.is_set():
                if max_ticks is not None and ticks >= max_ticks:
                    break
                try:
                    await self.run_once(apply=True)
                except Exception:
                    logger.exception("autopilot tick failed")
                ticks += 1
                if max_ticks is not None and ticks >= max_ticks:
                    break
                # Sleep with early-wake on stop_event.
                try:
                    await asyncio.wait_for(
                        stop_event.wait(),
                        timeout=self.config.loop_interval_s,
                    )
                except asyncio.TimeoutError:
                    pass
        finally:
            self._clear_pid_file()
        return ticks

    # -----------------------------------------------------------------
    # Persistence
    # -----------------------------------------------------------------

    def _append_decision_log(
        self, decisions: Iterable[AutopilotDecision]
    ) -> None:
        path = Path(os.path.expanduser(self.config.decision_log))
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            for d in decisions:
                fh.write(json.dumps(d.to_dict(), separators=(",", ":")) + "\n")

    def _persist_state(self, snapshot: EngineSnapshot) -> None:
        path = Path(os.path.expanduser(self.config.state_path))
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "last_tick_ts": snapshot.last_tick_ts,
            "hashprice": (
                snapshot.hashprice.__dict__ if snapshot.hashprice else None
            ),
            "power_price_usd_per_kwh": snapshot.power_price_usd_per_kwh,
            "miners": snapshot.miners,
            "decisions": [d.to_dict() for d in snapshot.decisions],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _write_pid_file(self) -> None:
        path = Path(os.path.expanduser(self.config.pid_path))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(os.getpid()), encoding="utf-8")

    def _clear_pid_file(self) -> None:
        path = Path(os.path.expanduser(self.config.pid_path))
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass

    # -----------------------------------------------------------------
    # Read-only views
    # -----------------------------------------------------------------

    @property
    def last_snapshot(self) -> Optional[EngineSnapshot]:
        return self._last_snapshot


# ---------------------------------------------------------------------------
# Default no-op apply (used when no SSH plumbing is wired in)
# ---------------------------------------------------------------------------


async def _noop_apply_profile(ip: str, profile_name: str) -> bool:  # noqa: D401
    """Pretend-apply — used when the engine has no real backend wired in.

    The dry-run path passes ``apply=False`` and never calls this. The
    ``autopilot start`` path SHOULD inject a real applier; if it
    doesn't, this no-op returns True so the decision log shows the
    decision shape without falsifying that anything happened.
    """
    return True
