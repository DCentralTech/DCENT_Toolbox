# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Configuration-driven registry of home/space-heater mining units.

Home units are units that live in a residential environment where fan noise
is a primary UX concern. Any code that enforces home-unit safety policies
(fan ≤30% cap, cut-hash-before-noise) should resolve the identity sets from
here rather than duplicating the values inline.

Privacy note (why this is config-driven, not hardcoded)
-------------------------------------------------------
The shipped package must NOT carry any operator's private lab topology (IPs
or MACs). The **public default is EMPTY**: with no environment configured,
nothing is auto-identified as a home unit, so the ≤30% cap and the exact-unit
fan-write block simply do not fire for a fresh install. An operator opts their
own units in via environment variables:

- ``DCENT_HOME_UNIT_IPS``  — comma-separated home-unit IPs (e.g. ``192.0.2.50``)
- ``DCENT_HOME_UNIT_MACS`` — comma-separated home-unit MACs (case-insensitive).
  A MAC match catches the unit even after a DHCP re-lease to a new IP.
- ``DCENT_XIL25_IP`` / ``DCENT_XIL25_MAC`` — the specific XIL S19j Pro whose
  fan is driven by dcentrald (generic fan writes are refused for it). Whatever
  identity is configured here is also treated as a home unit for the ≤30% cap.

Resolvers (``home_unit_ips()`` / ``home_unit_macs()`` / ``xil25_ip()`` /
``xil25_mac()``) read the environment at call time so a running process (and
tests) can (re)configure without re-importing. The module-level constants
(``HOME_UNIT_IPS`` etc.) are computed once at import for backward-compatible
importers and are EMPTY unless the environment was set before import.

Reference:
"""

from __future__ import annotations

import os

# Environment variable names (single source of truth).
ENV_HOME_UNIT_IPS = "DCENT_HOME_UNIT_IPS"
ENV_HOME_UNIT_MACS = "DCENT_HOME_UNIT_MACS"
ENV_XIL25_IP = "DCENT_XIL25_IP"
ENV_XIL25_MAC = "DCENT_XIL25_MAC"


def _parse_env_list(var_name: str) -> list[str]:
    """Split a comma-separated env var into stripped, non-empty tokens."""
    raw = os.environ.get(var_name, "") or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


def xil25_ip() -> str:
    """The configured exact XIL S19j Pro IP, or ``""`` when unconfigured."""
    return (os.environ.get(ENV_XIL25_IP, "") or "").strip()


def xil25_mac() -> str:
    """The configured exact XIL S19j Pro MAC (lowercased), or ``""``."""
    return (os.environ.get(ENV_XIL25_MAC, "") or "").strip().lower()


def home_unit_ips() -> frozenset[str]:
    """Resolve the configured home-unit IPs from the environment.

    Union of ``DCENT_HOME_UNIT_IPS`` and the exact ``DCENT_XIL25_IP`` (the
    XIL unit is also a home unit). Empty frozenset when nothing is configured
    (the public default). Read at call time.
    """
    ips = set(_parse_env_list(ENV_HOME_UNIT_IPS))
    xip = xil25_ip()
    if xip:
        ips.add(xip)
    return frozenset(ips)


def home_unit_macs() -> frozenset[str]:
    """Resolve the configured home-unit MACs (lowercased) from the environment.

    Union of ``DCENT_HOME_UNIT_MACS`` and the exact ``DCENT_XIL25_MAC``. Empty
    frozenset when nothing is configured (the public default). Read at call
    time. A MAC match catches the unit even after a DHCP IP change.
    """
    macs = {m.lower() for m in _parse_env_list(ENV_HOME_UNIT_MACS)}
    xmac = xil25_mac()
    if xmac:
        macs.add(xmac)
    return frozenset(macs)


# Backward-compatible module-level names for importers. Computed once at
# import; EMPTY in the shipped wheel (no environment set at build/import).
# For live re-reads (runtime env changes, tests) call the resolver functions.
XIL25_IP: str = xil25_ip()
XIL25_MAC: str = xil25_mac()
HOME_UNIT_IPS: frozenset[str] = home_unit_ips()
HOME_UNIT_MACS: frozenset[str] = home_unit_macs()

# Fan ceiling for home/space-heater units. The load-bearing posture is
# "cut hash before noise"; this cap is enforced at the CLI layer so
# automation scripts that shell directly to `dcent` are also gated.
# Override with --force. Rule:
HOME_UNIT_FAN_MAX_PERCENT: int = 30
