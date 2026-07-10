# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical CGMiner / BTMiner reply shape — the single wire contract.

Every CGMiner-family backend (stock Antminer, BraiinsOS, LuxOS, the generic
cgminer fallback, and WhatsMiner's BTMiner bridge) speaks the same JSON-RPC
dialect: a reply is ``{"STATUS": [...], "<SECTION>": [ {...}, ... ], "id": N}``.
Each backend had independently re-derived three things from that shape:

* how to pull the first object of a named section (``SUMMARY``/``DEVS``/``FAN``),
* how to read the device hashrate — GH/s keys (``GHS 5s``) are already GH/s,
  MH/s keys (``MHS 5s`` / ``HS RT``) must be divided by 1000, and
* how to fold ``DEVS`` rows into per-board dicts.

That third-hand duplication is exactly where the BitAxe 1000x unit bug hid: one
backend, one wrong divisor. This module is the ONE place the unit rule lives,
pinned by golden-reply tests (``tests/test_cgminer_shape.py``) and by per-backend
parity tests (``tests/test_cgminer_backend_parity.py``). A new CGMiner-family
backend should route through here rather than re-deriving the contract.

Unit contract (canonical):
    hashrate_ghs = first present-and-NON-ZERO of GHS 5s / GHS av / GHS 1m,
                   else (first present of MHS 5s / MHS av / HS RT / MHS 1m /
                   MHS 15m) / 1000, else 0.0.

A present-but-zero GH/s value (a warming-up miner) falls through to the MH/s
window instead of reporting 0 — this unifies the two idioms the backends used
(key-presence vs. truthiness) into the strictly-more-useful one. GH/s always
wins when non-zero, so the common steady-state reply is unchanged.

Avalon is intentionally NOT routed through :func:`summary_hashrate_ghs`: its
summary path deliberately prefers the averaged window (``MHS av``) and it packs
per-board telemetry into a bracketed ``MM ID`` string rather than ``DEVS`` rows,
so it keeps its bespoke parser.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .base import _int, _num

# Hashrate keys in resolution order. GH/s keys are already GH/s; MH/s keys and
# BTMiner's realtime "HS RT" are MH/s and get divided by 1000. The MH/s order
# preserves WhatsMiner's historical preference exactly.
_GHS_KEYS = ("GHS 5s", "GHS av", "GHS 1m")
_MHS_KEYS = ("MHS 5s", "MHS av", "HS RT", "MHS 1m", "MHS 15m")

_MHS_PER_GHS = 1000.0


def _to_float(value: Any, default: float = 0.0) -> float:
    """Defensive float coercion — a malformed field degrades to ``default``."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def blocks(reply: Dict | None, *keys: str) -> List[dict]:
    """Data objects under the first matching section key.

    Tolerates a dict-or-list body and skips CGMiner ``{"STATUS": ...}`` marker
    rows that some firmwares interleave into a section list. Returns ``[]`` when
    the reply is falsy or no key matches. ``keys`` is tried in order so callers
    can pass firmware spelling variants (e.g. ``"SUMMARY", "summary"``).
    """
    if not reply:
        return []
    for key in keys:
        value = reply.get(key)
        if isinstance(value, list):
            return [i for i in value if isinstance(i, dict) and "STATUS" not in i]
        if isinstance(value, dict):
            return [value]
    return []


def first_block(reply: Dict | None, *keys: str) -> dict:
    """First data object of the first matching section, or ``{}``."""
    found = blocks(reply, *keys)
    return found[0] if found else {}


def summary_hashrate_ghs(summary: Dict | None) -> float:
    """Resolve realtime hashrate in GH/s from a SUMMARY object.

    See the module docstring for the canonical unit contract. Never raises.
    """
    if not isinstance(summary, dict):
        return 0.0
    ghs_present: float | None = None
    for key in _GHS_KEYS:
        if key in summary:
            val = _to_float(summary[key])
            if val:  # present and non-zero → trust the GH/s reading
                return val
            if ghs_present is None:
                ghs_present = val  # remember the present-but-zero GH/s
    for key in _MHS_KEYS:
        if key in summary:
            return _to_float(summary[key]) / _MHS_PER_GHS
    return ghs_present if ghs_present is not None else 0.0


def apply_summary(status: Any, summary: Dict | None) -> None:
    """Fill the SUMMARY fields shared by every CGMiner-family backend.

    Sets ``hashrate_ghs`` (via :func:`summary_hashrate_ghs`), ``accepted``,
    ``rejected``, ``hw_errors`` and ``uptime`` on ``status``. Backend-specific
    extras (power, temps, fans) stay in the caller. No-op on a non-dict summary,
    so a caller can pass :func:`first_block`'s ``{}`` sentinel and leave the
    status at its defaults.
    """
    if not isinstance(summary, dict) or not summary:
        return
    status.hashrate_ghs = summary_hashrate_ghs(summary)
    status.accepted = _int(summary, "Accepted")
    status.rejected = _int(summary, "Rejected")
    status.hw_errors = _int(summary, "Hardware Errors")
    status.uptime = _int(summary, "Elapsed")


def boards_from_devs(reply: Dict | None) -> List[dict]:
    """Fold a DEVS reply into per-board dicts.

    Each board: ``id`` (``ASC`` → ``ID`` → 0), ``hashrate_ghs`` (``MHS 5s`` /
    1000 — DEVS rows report MH/s), ``temp`` (``Temperature`` → ``Temp`` → 0).
    Returns ``[]`` when the reply has no ``DEVS``/``devs`` section.
    """
    result: List[dict] = []
    for dev in blocks(reply, "DEVS", "devs"):
        result.append({
            "id": dev.get("ASC", dev.get("ID", 0)),
            "hashrate_ghs": _num(dev, "MHS 5s") / _MHS_PER_GHS,
            "temp": _num(dev, "Temperature", _num(dev, "Temp")),
        })
    return result
