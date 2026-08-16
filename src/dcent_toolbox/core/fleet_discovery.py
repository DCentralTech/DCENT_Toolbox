# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Neighbour-first fleet discovery. CIDR is optional presence fallback.

Fleet Discover must not start with a 6-port /24 identify. ARP/UDP first;
empty/stale ARP plans a cheap port-80 presence probe, then identify only
responders. A marketing model is not a control board. No ``--yes``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

from dcent_toolbox.core.device_capabilities import (
    build_capability_profile,
    observations_from_mapping,
)
from dcent_toolbox.core.lan_discovery import (
    LanDiscoveryResult,
    discover_without_cidr,
    presence_probe_targets,
)


FLEET_MODE_NEIGHBOURS = "neighbours"
FLEET_MODE_PRESENCE = "presence-then-identify"
DEFAULT_RANGE = ""
NEIGHBOUR_RANGE_TOKENS = frozenset({"", "auto", "neighbors", "neighbours"})


def is_neighbour_first_range(range_spec: str | None) -> bool:
    return (range_spec or "").strip().lower() in NEIGHBOUR_RANGE_TOKENS


@dataclass(frozen=True)
class FleetDiscoveryPlan:
    mode: str
    range_spec: str
    cidr_required: bool
    six_port_cidr: bool
    identify_scope: str
    reason: str
    next_action: str
    execution_allowed: bool = False
    destructive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "range_spec": self.range_spec,
            "cidr_required": False,
            "six_port_cidr": False,
            "identify_scope": self.identify_scope,
            "reason": self.reason,
            "next_action": self.next_action,
            "execution_allowed": False,
            "destructive": False,
        }


@dataclass(frozen=True)
class FleetDiscoveryCandidates:
    plan: FleetDiscoveryPlan
    discovery: LanDiscoveryResult
    ips: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        payload = self.plan.to_dict()
        payload["ips"] = list(self.ips)
        payload["sources"] = list(self.discovery.sources)
        payload["candidate_count"] = len(self.ips)
        return payload


def plan_fleet_discovery(*, range_spec: str | None = None) -> FleetDiscoveryPlan:
    """Offline plan. Never scans. Never writes."""

    raw = (range_spec or "").strip()
    if is_neighbour_first_range(raw):
        return FleetDiscoveryPlan(
            mode=FLEET_MODE_NEIGHBOURS,
            range_spec="",
            cidr_required=False,
            six_port_cidr=False,
            identify_scope="responders_only",
            reason=(
                "Fleet discover is neighbour-first (ARP/UDP). No CIDR is "
                "required. Empty/stale ARP plans a port-80 presence probe, "
                "then identify only responders — not a 6-port /24."
            ),
            next_action="dcent fleet status --json",
        )
    return FleetDiscoveryPlan(
        mode=FLEET_MODE_PRESENCE,
        range_spec=raw,
        cidr_required=False,
        six_port_cidr=False,
        identify_scope="responders_only",
        reason=(
            "An explicit CIDR is a presence-probe fallback, not a 6-port "
            "identify sweep. Identify only responders."
        ),
        next_action="dcent fleet status --json",
    )


def candidate_ips_for_fleet(
    *,
    range_spec: str | None = None,
    arp_text: str | None = None,
    read_arp: bool = True,
    presence_hits: Iterable[str] = (),
) -> FleetDiscoveryCandidates:
    """Resolve IPs to probe. Does not open sockets."""

    plan = plan_fleet_discovery(range_spec=range_spec)
    found = discover_without_cidr(
        arp_text=arp_text,
        read_arp=read_arp,
        presence_hits=presence_hits,
    )
    return FleetDiscoveryCandidates(
        plan=plan,
        discovery=found,
        ips=tuple(found.ips()),
    )


def presence_fallback_targets(range_spec: str | None) -> tuple[str, ...]:
    """IPs for a cheap port-80 probe when ARP is empty."""

    if is_neighbour_first_range(range_spec):
        from dcent_toolbox.utils.network import local_default_cidr

        return tuple(presence_probe_targets(local_default_cidr()))
    return tuple(presence_probe_targets((range_spec or "").strip()))


def enrich_fleet_row(ip: str, model: str = "", firmware: str = "") -> dict[str, Any]:
    """Attach the shared capability profile. Model is not a board."""

    profile = build_capability_profile(
        observations_from_mapping(
            {
                "ip": ip,
                "model": model,
                "firmware": firmware,
            }
        )
    )
    return {
        "ip": ip,
        "model": model,
        "firmware": firmware,
        "capability_status": profile.status,
        "board_target": profile.board_target,
        "customer_writable": profile.customer_writable,
        "execution_allowed": False,
    }
