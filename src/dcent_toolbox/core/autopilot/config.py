# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Autopilot configuration schema and TOML I/O.

Schema (``~/.dcent/autopilot.toml``)::

    # Flat power price (USD per kWh)
    power_price_kwh = 0.10

    # Optional: hour-of-day time-of-use schedule.
    # Each entry MUST cover one hour; gaps fall back to power_price_kwh.
    # Hours are local-time integers 0..23. Off-peak: 0-7. On-peak: 8-22.
    [[power_schedule]]
    hour = 0
    price = 0.06
    # ... 23 more rows ...

    home_mode = true                # hard cap voltage<=14500 + fan<=30
    loop_interval_s = 300           # 5-minute loop
    decision_log = "~/.dcent/autopilot-decisions.jsonl"

    # Optional miner-discovery hints (used by `autopilot start` / `dry-run`
    # when no live TUI data source is available; the live source takes
    # precedence when present).
    [[miners]]
    ip = "192.168.1.100"
    model = "s19jpro"
    firmware = "luxos"

    [per_miner."192.168.1.100"]
    exclude = false
    profile_lock = ""               # e.g. "eco" forces this profile
    penalty_knob_usd = 0.10         # USD/day delta required to switch

The config file is opt-in: ``autopilot start`` / ``dry-run`` REQUIRE
one to exist. ``autopilot config show`` prints the current view and
``autopilot config set`` mutates flat scalar keys.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

# Python 3.11+ ships tomllib; older versions need the tomli backport.
# We don't add tomli to deps — the toolbox already requires Python 3.9,
# so on 3.9/3.10 we parse with a minimal fallback. tomli is optional.
try:  # pragma: no cover - exercised by interpreter version
    import tomllib as _toml_reader  # type: ignore[attr-defined]
    _HAS_TOMLLIB = True
except ImportError:  # pragma: no cover - 3.9/3.10 path
    _HAS_TOMLLIB = False
    try:
        import tomli as _toml_reader  # type: ignore[no-redef]
        _HAS_TOMLLIB = True
    except ImportError:
        _toml_reader = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Defaults / constants
# ---------------------------------------------------------------------------

DEFAULT_CONFIG_PATH = Path("~/.dcent/autopilot.toml").expanduser()
DEFAULT_DECISION_LOG_PATH = Path("~/.dcent/autopilot-decisions.jsonl").expanduser()
DEFAULT_STATE_PATH = Path("~/.dcent/autopilot-state.json").expanduser()
DEFAULT_PID_PATH = Path("~/.dcent/autopilot.pid").expanduser()

# Default cadence is 5 minutes.
DEFAULT_LOOP_INTERVAL_S: int = 300

# Penalty knob default ($0.10 / day) keeps the engine from thrashing
# between adjacent profiles every loop tick when their profit deltas
# are inside the noise floor of the hashprice feed.
DEFAULT_PENALTY_KNOB_USD: float = 0.10

# Home-mode safety caps (HARD; not advisory). Profiles that exceed
# these are removed from the evaluation set before profit math runs;
# the decision log records the skip with reason ``home_mode_cap``.
HOME_VOLTAGE_CAP_MV: int = 14500
HOME_FAN_CAP_PWM: int = 30

DEFAULT_POWER_PRICE_KWH: float = 0.10


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class PowerSchedulePoint:
    """Single hour-of-day power-price entry.

    Hours are 0..23 local time. Multiple entries for the same hour ARE
    rejected at load time — the schema is one row per hour.
    """

    hour: int
    price: float


@dataclass
class PerMinerOverride:
    """Per-miner autopilot override.

    Fields:
        exclude: when True, autopilot evaluates NO profile changes for
            this miner. The decision log still records a daily snapshot
            with reason ``excluded``.
        profile_lock: when non-empty, autopilot enforces this profile
            and refuses to switch. Use for benchmarks / known-good
            calibration baselines.
        penalty_knob_usd: per-miner override of the
            :data:`DEFAULT_PENALTY_KNOB_USD` profit-delta threshold.
        model: optional model hint when a live detector hasn't run yet.
    """

    exclude: bool = False
    profile_lock: str = ""
    penalty_knob_usd: float = DEFAULT_PENALTY_KNOB_USD
    model: str = ""


@dataclass
class MinerHint:
    """Operator-supplied miner record for offline dry-run scoring.

    Production wiring uses the live TUI data source; this static record
    is used when no live source is wired in (e.g. ``autopilot dry-run``
    without a running TUI session).
    """

    ip: str
    model: str = ""
    firmware: str = ""


@dataclass
class AutopilotConfig:
    """Top-level autopilot configuration.

    See module docstring for the TOML schema. ``from_dict`` /
    ``from_toml_path`` are the canonical constructors; the bare
    ``AutopilotConfig()`` constructor yields safe defaults but requires
    callers to populate at least ``power_price_kwh`` or
    ``power_schedule``.
    """

    power_price_kwh: float = DEFAULT_POWER_PRICE_KWH
    power_schedule: list[PowerSchedulePoint] = field(default_factory=list)
    home_mode: bool = True
    loop_interval_s: int = DEFAULT_LOOP_INTERVAL_S
    decision_log: str = str(DEFAULT_DECISION_LOG_PATH)
    state_path: str = str(DEFAULT_STATE_PATH)
    pid_path: str = str(DEFAULT_PID_PATH)
    penalty_knob_usd: float = DEFAULT_PENALTY_KNOB_USD
    miners: list[MinerHint] = field(default_factory=list)
    per_miner: dict[str, PerMinerOverride] = field(default_factory=dict)
    # Optional currency tag for display only — the engine works in USD
    # internally regardless of this label.
    currency: str = "USD"

    # -----------------------------------------------------------------
    # constructors
    # -----------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AutopilotConfig":
        if not isinstance(data, dict):
            raise ValueError("autopilot config root must be a table")

        schedule_raw = data.get("power_schedule") or []
        schedule: list[PowerSchedulePoint] = []
        for row in schedule_raw:
            if not isinstance(row, dict) or "hour" not in row or "price" not in row:
                raise ValueError(
                    "power_schedule rows require integer 'hour' and float 'price'"
                )
            hour = int(row["hour"])
            if hour < 0 or hour > 23:
                raise ValueError(f"power_schedule.hour out of range: {hour}")
            schedule.append(PowerSchedulePoint(hour=hour, price=float(row["price"])))
        # Reject duplicate hours.
        seen_hours = set()
        for p in schedule:
            if p.hour in seen_hours:
                raise ValueError(f"power_schedule has duplicate hour={p.hour}")
            seen_hours.add(p.hour)

        miners_raw = data.get("miners") or []
        miners: list[MinerHint] = []
        for row in miners_raw:
            if not isinstance(row, dict) or "ip" not in row:
                raise ValueError("miners rows require 'ip'")
            miners.append(MinerHint(
                ip=str(row["ip"]),
                model=str(row.get("model", "")),
                firmware=str(row.get("firmware", "")),
            ))

        per_miner_raw = data.get("per_miner") or {}
        if not isinstance(per_miner_raw, dict):
            raise ValueError("per_miner must be a table keyed by IP")
        per_miner: dict[str, PerMinerOverride] = {}
        for ip, entry in per_miner_raw.items():
            if not isinstance(entry, dict):
                raise ValueError(f"per_miner.{ip} must be a table")
            per_miner[str(ip)] = PerMinerOverride(
                exclude=bool(entry.get("exclude", False)),
                profile_lock=str(entry.get("profile_lock", "")),
                penalty_knob_usd=float(
                    entry.get("penalty_knob_usd", DEFAULT_PENALTY_KNOB_USD)
                ),
                model=str(entry.get("model", "")),
            )

        cfg = cls(
            power_price_kwh=float(data.get("power_price_kwh", DEFAULT_POWER_PRICE_KWH)),
            power_schedule=schedule,
            home_mode=bool(data.get("home_mode", True)),
            loop_interval_s=int(data.get("loop_interval_s", DEFAULT_LOOP_INTERVAL_S)),
            decision_log=str(data.get("decision_log", DEFAULT_DECISION_LOG_PATH)),
            state_path=str(data.get("state_path", DEFAULT_STATE_PATH)),
            pid_path=str(data.get("pid_path", DEFAULT_PID_PATH)),
            penalty_knob_usd=float(
                data.get("penalty_knob_usd", DEFAULT_PENALTY_KNOB_USD)
            ),
            miners=miners,
            per_miner=per_miner,
            currency=str(data.get("currency", "USD")),
        )

        if cfg.loop_interval_s <= 0:
            raise ValueError("loop_interval_s must be > 0")
        if cfg.power_price_kwh < 0:
            raise ValueError("power_price_kwh must be >= 0")
        if cfg.penalty_knob_usd < 0:
            raise ValueError("penalty_knob_usd must be >= 0")

        return cfg

    @classmethod
    def from_toml_path(cls, path: str | Path) -> "AutopilotConfig":
        p = Path(os.path.expanduser(str(path)))
        if not p.exists():
            raise FileNotFoundError(
                f"autopilot config not found at {p}. "
                f"Run `dcent autopilot config show` for the expected schema, "
                f"then create the file with at minimum a power_price_kwh value."
            )
        if p.is_dir():
            raise IsADirectoryError(f"autopilot config path is a directory: {p}")
        # Empty / unreadable file: treat as missing-config (helpful error).
        raw = p.read_bytes()
        if not raw.strip():
            raise ValueError(
                f"autopilot config at {p} is empty. "
                f"Run `dcent autopilot config show` to see the schema."
            )
        # The CLI 'dry-run' contract says `--config /dev/null` should
        # refuse with a helpful "missing config" message. /dev/null is
        # readable but empty, so the empty-file branch above catches it.
        if _toml_reader is None:
            raise RuntimeError(
                "TOML parsing requires Python 3.11+ (tomllib) or "
                "`pip install tomli` on older versions. "
                f"Cannot read autopilot config at {p}."
            )
        try:
            data = _toml_reader.loads(raw.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"autopilot config at {p} is not valid TOML: {e}") from e
        return cls.from_dict(data)

    # -----------------------------------------------------------------
    # serialisation
    # -----------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "power_price_kwh": self.power_price_kwh,
            "home_mode": self.home_mode,
            "loop_interval_s": self.loop_interval_s,
            "decision_log": self.decision_log,
            "state_path": self.state_path,
            "pid_path": self.pid_path,
            "penalty_knob_usd": self.penalty_knob_usd,
            "currency": self.currency,
        }
        if self.power_schedule:
            d["power_schedule"] = [
                {"hour": p.hour, "price": p.price} for p in self.power_schedule
            ]
        if self.miners:
            d["miners"] = [asdict(m) for m in self.miners]
        if self.per_miner:
            d["per_miner"] = {ip: asdict(o) for ip, o in self.per_miner.items()}
        return d

    def to_toml(self) -> str:
        """Render the config as a TOML string (write-out helper).

        We hand-roll the writer to avoid pulling in tomli_w — the schema
        is small + flat. Strings are emitted as TOML literal strings
        (single-quoted) so Windows paths with ``\\`` don't need escaping.
        """
        def _lit(s: str) -> str:
            # TOML literal strings: anything except a single quote is
            # allowed verbatim. Fall back to a basic string with escaping
            # when the value contains a single quote.
            if "'" not in s:
                return f"'{s}'"
            return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

        lines: list[str] = []
        lines.append(f"power_price_kwh = {self.power_price_kwh}")
        lines.append(f"home_mode = {'true' if self.home_mode else 'false'}")
        lines.append(f"loop_interval_s = {self.loop_interval_s}")
        lines.append(f"decision_log = {_lit(self.decision_log)}")
        lines.append(f"state_path = {_lit(self.state_path)}")
        lines.append(f"pid_path = {_lit(self.pid_path)}")
        lines.append(f"penalty_knob_usd = {self.penalty_knob_usd}")
        lines.append(f"currency = {_lit(self.currency)}")

        for p in self.power_schedule:
            lines.append("")
            lines.append("[[power_schedule]]")
            lines.append(f"hour = {p.hour}")
            lines.append(f"price = {p.price}")

        for m in self.miners:
            lines.append("")
            lines.append("[[miners]]")
            lines.append(f"ip = {_lit(m.ip)}")
            if m.model:
                lines.append(f"model = {_lit(m.model)}")
            if m.firmware:
                lines.append(f"firmware = {_lit(m.firmware)}")

        for ip, o in self.per_miner.items():
            lines.append("")
            lines.append(f"[per_miner.{_lit(ip)}]")
            lines.append(f"exclude = {'true' if o.exclude else 'false'}")
            if o.profile_lock:
                lines.append(f"profile_lock = {_lit(o.profile_lock)}")
            lines.append(f"penalty_knob_usd = {o.penalty_knob_usd}")
            if o.model:
                lines.append(f"model = {_lit(o.model)}")

        return "\n".join(lines) + "\n"

    # -----------------------------------------------------------------
    # helpers
    # -----------------------------------------------------------------

    def power_price_for_hour(self, hour: int) -> float:
        """Return the power price USD/kWh applicable at ``hour`` (0..23).

        If a :data:`power_schedule` entry exists for ``hour``, use it;
        otherwise fall back to :data:`power_price_kwh`.
        """
        if hour < 0 or hour > 23:
            raise ValueError(f"hour out of range: {hour}")
        for p in self.power_schedule:
            if p.hour == hour:
                return p.price
        return self.power_price_kwh

    def override_for(self, ip: str) -> PerMinerOverride:
        """Return the :class:`PerMinerOverride` for ``ip``, or a default."""
        if ip in self.per_miner:
            return self.per_miner[ip]
        return PerMinerOverride()


# ---------------------------------------------------------------------------
# Convenience wrappers
# ---------------------------------------------------------------------------


def load_config(path: str | Path | None = None) -> AutopilotConfig:
    """Load the autopilot config from ``path`` or the default location.

    Raises :class:`FileNotFoundError` (with a clear pointer to the
    expected schema) when the file is missing or empty. ``--config
    /dev/null`` on the dry-run CLI surfaces this same error, satisfying
    the "should refuse with a helpful missing config message" contract
    (``--config /dev/null`` hits the empty-file rejection branch).
    """
    p = Path(os.path.expanduser(str(path))) if path is not None else DEFAULT_CONFIG_PATH
    return AutopilotConfig.from_toml_path(p)


def save_config(cfg: AutopilotConfig, path: str | Path | None = None) -> Path:
    """Write ``cfg`` to ``path`` (default ``~/.dcent/autopilot.toml``).

    Creates parent directories as needed. Returns the path written.
    """
    p = Path(os.path.expanduser(str(path))) if path is not None else DEFAULT_CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(cfg.to_toml(), encoding="utf-8")
    return p


# Example config shown by `autopilot config show` when no file exists.
EXAMPLE_CONFIG_TOML = """\
# DCENT_Toolbox autopilot — profit-aware 5-min loop
# Save this file at ~/.dcent/autopilot.toml

# --- power price ---
# Flat $/kWh (used when no power_schedule row matches the hour-of-day).
power_price_kwh = 0.10

# Optional: time-of-use schedule. Each row covers one hour (0..23).
# [[power_schedule]]
# hour = 0
# price = 0.06

# --- safety ---
# home_mode hard-caps voltage to 14500 mV and fan PWM to 30. Profiles
# that exceed those caps are skipped during evaluation.
home_mode = true

# --- loop ---
# 300 = 5 minutes (default cadence).
loop_interval_s = 300
decision_log = "~/.dcent/autopilot-decisions.jsonl"
state_path = "~/.dcent/autopilot-state.json"
pid_path = "~/.dcent/autopilot.pid"

# Default per-miner penalty knob (USD/day delta required to switch
# profiles). Override per-miner in [per_miner."<ip>"].
penalty_knob_usd = 0.10
currency = "USD"

# --- miners ---
# Optional static fleet snapshot for offline dry-run scoring.
# The live TUI data source takes precedence when available.
# [[miners]]
# ip = "192.168.1.100"
# model = "s19jpro"
# firmware = "luxos"

# --- per-miner overrides ---
# [per_miner."192.168.1.100"]
# exclude = false
# profile_lock = ""
# penalty_knob_usd = 0.10
"""
