# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Hand-rolled Prometheus text-exposition writer (zero new deps).

The ``dcent serve`` daemon exports fleet telemetry in the Prometheus
text exposition format (version 0.0.4) using only the stdlib. We do NOT
take a hard dependency on ``prometheus_client`` — the contract for W10
is that the BASE ``dcent serve`` needs no extra at all. (A future
``[serve]`` extra could swap in ``prometheus_client`` for richer output,
but the hand-rolled writer here is the canonical, always-available
exporter.)

Format reference: https://prometheus.io/docs/instrumenting/exposition_formats/

Design notes
------------

* One ``# HELP`` + ``# TYPE`` line per metric family, then every sample.
* Label values are escaped per the spec: ``\\`` → ``\\\\``, ``"`` → ``\\"``,
  newline → ``\\n``.
* Float formatting: integers stay integers; ``inf`` / ``-inf`` / ``nan``
  are written as Prometheus sentinels (``+Inf`` / ``-Inf`` / ``NaN``).
* Per-miner gauges carry ``ip`` / ``model`` / ``firmware`` labels so an
  operator can ``sum by (firmware)`` etc. Fleet aggregates are
  label-free single samples.

The writer is pure / state-free: feed it a list of
:class:`MinerSnapshot` and it returns the exposition text. This keeps it
trivially unit-testable (no network, no clock).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Optional

# Metric name prefix — namespaced so a single Prometheus server can scrape
# several exporters without collision.
_NS = "dcent"


@dataclass
class MinerSnapshot:
    """A single miner's telemetry at scrape time.

    This is the serve daemon's in-memory view of one miner, decoupled
    from :class:`dcent_toolbox.core.miner.Miner` so the metrics module
    has no import cycle with the backend/scanner layer and stays
    trivially testable.
    """

    ip: str
    model: str = ""
    firmware: str = ""
    online: bool = False
    hashrate_ghs: float = 0.0
    accepted: int = 0
    rejected: int = 0
    hw_errors: int = 0
    uptime_s: int = 0
    power_w: float = 0.0
    temps: list[float] = field(default_factory=list)
    fan_speeds: list[int] = field(default_factory=list)
    pool_url: str = ""
    last_error: str = ""

    @property
    def temp_max(self) -> float:
        return max((float(t) for t in self.temps), default=0.0)

    @property
    def temp_avg(self) -> float:
        vals = [float(t) for t in self.temps]
        return (sum(vals) / len(vals)) if vals else 0.0


def _escape_label_value(value: str) -> str:
    """Escape a label value per the Prometheus exposition spec."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def _fmt_value(value: float) -> str:
    """Format a numeric sample value the way Prometheus expects."""
    if isinstance(value, bool):
        return "1" if value else "0"
    fval = float(value)
    if math.isnan(fval):
        return "NaN"
    if math.isinf(fval):
        return "+Inf" if fval > 0 else "-Inf"
    # Keep whole numbers integer-looking; otherwise let repr give a tidy float.
    if fval.is_integer():
        return str(int(fval))
    return repr(fval)


def _labels_str(labels: list[tuple[str, str]]) -> str:
    if not labels:
        return ""
    inner = ",".join(
        f'{name}="{_escape_label_value(val)}"' for name, val in labels
    )
    return "{" + inner + "}"


class _Family:
    """Accumulates samples for one metric family then emits HELP/TYPE/body."""

    def __init__(self, name: str, mtype: str, help_text: str) -> None:
        self.name = name
        self.mtype = mtype
        self.help_text = help_text
        self._samples: list[tuple[list[tuple[str, str]], float]] = []

    def add(self, value: float, labels: Optional[list[tuple[str, str]]] = None) -> None:
        self._samples.append((labels or [], value))

    def render(self) -> str:
        # A family with no samples still emits HELP/TYPE so the scrape is
        # self-describing and dashboards don't see a metric vanish.
        lines = [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} {self.mtype}",
        ]
        for labels, value in self._samples:
            lines.append(f"{self.name}{_labels_str(labels)} {_fmt_value(value)}")
        return "\n".join(lines)


# Per-miner gauge/counter family descriptors:
#   (suffix, type, help, snapshot-attribute-or-callable)
_PER_MINER_FAMILIES: list[tuple[str, str, str]] = [
    ("up", "gauge", "1 if the miner answered the last poll, 0 otherwise"),
    ("hashrate_ghs", "gauge", "Reported hashrate in GH/s"),
    ("temperature_celsius_max", "gauge", "Hottest reported sensor in Celsius"),
    ("temperature_celsius_avg", "gauge", "Mean of reported sensors in Celsius"),
    ("power_watts", "gauge", "Reported power draw in watts"),
    ("uptime_seconds", "gauge", "Reported uptime in seconds"),
    ("fan_speed_rpm", "gauge", "Per-fan speed in RPM (extra 'fan' label)"),
    ("shares_accepted_total", "counter", "Accepted shares since miner start"),
    ("shares_rejected_total", "counter", "Rejected shares since miner start"),
    ("hardware_errors_total", "counter", "Hardware errors since miner start"),
]


def render_metrics(
    snapshots: Iterable[MinerSnapshot],
    *,
    scrape_duration_s: Optional[float] = None,
    last_scan_unixtime: Optional[float] = None,
) -> str:
    """Render the full Prometheus exposition text for the fleet.

    Always returns a ``\\n``-terminated string (a Prometheus scrape body
    must end with a newline). Emits per-miner gauges/counters with
    ``ip``/``model``/``firmware`` labels plus label-free fleet aggregates.
    """

    snaps = list(snapshots)

    families: dict[str, _Family] = {
        suffix: _Family(f"{_NS}_miner_{suffix}", mtype, help_text)
        for suffix, mtype, help_text in _PER_MINER_FAMILIES
    }

    for s in snaps:
        base_labels = [
            ("ip", s.ip),
            ("model", s.model or "unknown"),
            ("firmware", s.firmware or "unknown"),
        ]
        families["up"].add(1.0 if s.online else 0.0, base_labels)
        # Only emit live telemetry for miners that answered — emitting a
        # 0 hashrate for an offline host is indistinguishable from a real
        # 0 and would corrupt fleet sums. `up` already marks it down.
        if s.online:
            families["hashrate_ghs"].add(s.hashrate_ghs, base_labels)
            # Only emit temperature when the miner actually reported a
            # sensor. An online miner that answered with NO temps would
            # otherwise publish ``temperature_celsius_max 0`` —
            # indistinguishable from a real 0 C reading (false-healthy;
            # corrupts ``min by(firmware)`` / low-temp alerts). Same
            # honesty rule the offline guard above applies.
            if s.temps:
                families["temperature_celsius_max"].add(s.temp_max, base_labels)
                families["temperature_celsius_avg"].add(s.temp_avg, base_labels)
            families["power_watts"].add(s.power_w, base_labels)
            families["uptime_seconds"].add(s.uptime_s, base_labels)
            families["shares_accepted_total"].add(s.accepted, base_labels)
            families["shares_rejected_total"].add(s.rejected, base_labels)
            families["hardware_errors_total"].add(s.hw_errors, base_labels)
            for idx, rpm in enumerate(s.fan_speeds):
                families["fan_speed_rpm"].add(
                    float(rpm), base_labels + [("fan", str(idx))]
                )

    # ---- Fleet aggregates (label-free) ----
    online = [s for s in snaps if s.online]
    fleet_count = _Family(
        f"{_NS}_fleet_miners_total", "gauge",
        "Total miners known to the serve daemon",
    )
    fleet_count.add(float(len(snaps)))

    fleet_online = _Family(
        f"{_NS}_fleet_miners_online", "gauge",
        "Miners that answered the last poll",
    )
    fleet_online.add(float(len(online)))

    fleet_hash = _Family(
        f"{_NS}_fleet_hashrate_ghs", "gauge",
        "Sum of reported hashrate across online miners, GH/s",
    )
    fleet_hash.add(float(sum(s.hashrate_ghs for s in online)))

    fleet_power = _Family(
        f"{_NS}_fleet_power_watts", "gauge",
        "Sum of reported power draw across online miners, watts",
    )
    fleet_power.add(float(sum(s.power_w for s in online)))

    fleet_accepted = _Family(
        f"{_NS}_fleet_shares_accepted_total", "counter",
        "Sum of accepted shares across online miners",
    )
    fleet_accepted.add(float(sum(s.accepted for s in online)))

    fleet_rejected = _Family(
        f"{_NS}_fleet_shares_rejected_total", "counter",
        "Sum of rejected shares across online miners",
    )
    fleet_rejected.add(float(sum(s.rejected for s in online)))

    ordered: list[_Family] = [
        fleet_count,
        fleet_online,
        fleet_hash,
        fleet_power,
        fleet_accepted,
        fleet_rejected,
    ]

    if scrape_duration_s is not None:
        dur = _Family(
            f"{_NS}_serve_scrape_duration_seconds", "gauge",
            "Wall-clock time the last poll cycle took",
        )
        dur.add(float(scrape_duration_s))
        ordered.append(dur)

    if last_scan_unixtime is not None:
        ts = _Family(
            f"{_NS}_serve_last_scan_unixtime", "gauge",
            "Unix timestamp of the last completed poll cycle",
        )
        ts.add(float(last_scan_unixtime))
        ordered.append(ts)

    # Per-miner families first (in declared order), then fleet aggregates.
    blocks = [families[suffix].render() for suffix, _, _ in _PER_MINER_FAMILIES]
    blocks += [fam.render() for fam in ordered]

    return "\n".join(blocks) + "\n"


# Content-Type a Prometheus scrape expects for the text exposition format.
CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"


__all__ = [
    "CONTENT_TYPE_LATEST",
    "MinerSnapshot",
    "render_metrics",
]
