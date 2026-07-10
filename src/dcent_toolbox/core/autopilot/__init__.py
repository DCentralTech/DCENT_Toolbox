# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent autopilot — profit-aware 5-min loop.

Public surface:

* :class:`AutopilotConfig` — operator-supplied configuration
  (``~/.dcent/autopilot.toml``). Power price (flat or ToU), home-mode
  caps, per-miner overrides.
* :class:`MinerProfile` — single tuning profile snapshot
  ``{name, hashrate_ths, watts, voltage_mv, frequency_mhz, fan_pwm}``.
* :class:`AutopilotEngine` — async engine that runs the 5-min loop.
  Fetches hashprice + power price, evaluates per-miner profit per
  profile, applies safety caps, switches profile if delta exceeds the
  per-miner penalty knob.
* :class:`AutopilotDecision` — single per-miner decision record emitted
  to ``~/.dcent/autopilot-decisions.jsonl``.

Safety contract:

* Autopilot NEVER flashes firmware. Only tune / fan / pool changes.
* Home mode HARD-CAPS ``voltage_mv <= 14500`` and ``fan_pwm <= 30``.
  Profiles that exceed those caps are skipped during evaluation; the
  decision log records the skip with reason ``home_mode_cap``.
* Per-miner exclusion list short-circuits evaluation (no profit math,
  no profile switch).
* The default penalty knob ($0.10/day) prevents profile thrashing.

Local execution only — no cloud tether. The Hashrate Index call uses
the public read-only endpoint; if unreachable, the engine falls back
to CoinGecko BTC price × current network difficulty estimate.
"""

from __future__ import annotations

from .config import (
    AutopilotConfig,
    PerMinerOverride,
    PowerSchedulePoint,
    DEFAULT_CONFIG_PATH,
    DEFAULT_DECISION_LOG_PATH,
    DEFAULT_PENALTY_KNOB_USD,
    DEFAULT_LOOP_INTERVAL_S,
    HOME_VOLTAGE_CAP_MV,
    HOME_FAN_CAP_PWM,
    load_config,
    save_config,
)
from .profiles import (
    MinerProfile,
    DEFAULT_PROFILES,
    profiles_for_model,
    get_model_key,
)
from .hashprice import (
    HashpriceSnapshot,
    HashpriceClient,
)
from .engine import (
    AutopilotEngine,
    AutopilotDecision,
    DecisionReason,
    EngineSnapshot,
    evaluate_decision,
    profile_profit_usd_per_day,
)

__all__ = [
    "AutopilotConfig",
    "PerMinerOverride",
    "PowerSchedulePoint",
    "DEFAULT_CONFIG_PATH",
    "DEFAULT_DECISION_LOG_PATH",
    "DEFAULT_PENALTY_KNOB_USD",
    "DEFAULT_LOOP_INTERVAL_S",
    "HOME_VOLTAGE_CAP_MV",
    "HOME_FAN_CAP_PWM",
    "load_config",
    "save_config",
    "MinerProfile",
    "DEFAULT_PROFILES",
    "profiles_for_model",
    "get_model_key",
    "HashpriceSnapshot",
    "HashpriceClient",
    "AutopilotEngine",
    "AutopilotDecision",
    "DecisionReason",
    "EngineSnapshot",
    "evaluate_decision",
    "profile_profit_usd_per_day",
]
