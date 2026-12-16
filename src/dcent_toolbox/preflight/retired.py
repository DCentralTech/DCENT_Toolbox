# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""MAC-pinned retired-unit registry for `dcent install` preflight.

Some miners are physically broken in ways that no firmware flash can
repair (corrupted hashboard EEPROMs, dsPICs locked into a degraded
firmware revision, voltage telemetry permanently absent, etc.). These
units must NOT be targeted by `dcent install`, autotuner, or live
diagnostics — flashing them wastes time, can accelerate the corruption,
and produces misleading evidence in test reports.

This module is the host-side, MAC-pinned retirement registry. It runs
in `dcent install`'s GATHER_STATE phase BEFORE any I²C probing happens
(see memory rule for
the existing live-probe gate that runs *after* a target-contacting
preflight; the retirement check is intentionally earlier so we never
contact the target at all).

Override path: ``--accept-retired-target`` (lab-only). Documented
recovery is physical (ICSP programmer + replacement dsPIC + EEPROM
re-flash from a verified-good unit). When a unit is electrically
restored, the operator removes its entry from ``RETIRED_MACS``.

This is **not** a generic block-list for "miners we don't like" — every
entry must have:

- An explicit incident reference (date + symptom).
- A reason explaining why the failure is electrical, not software.
- A documented recovery path (even if it's "out of scope this cycle").

See the DCENT_OS firmware repo § "RETIRED UNITS — DO NOT TARGET"
for the operator-facing entry list.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional


PRIVATE_RETIRED_MAC_REGISTRY_ENV = "DCENT_RETIRED_MAC_REGISTRY"


def canonicalize_mac(mac: str) -> str:
    """Lowercase + colon-separated form. Empty input returns empty.

    Accepts inputs like ``AA:BB:CC:DD:EE:FF``, ``aa-bb-cc-dd-ee-ff``,
    or ``aabbccddeeff``. Anything else is returned lowercased + stripped
    so callers can do a simple ``in`` check; we never raise here because
    upstream MAC sources are unreliable (DHCP, ARP, vendor APIs).
    """
    if not mac:
        return ""
    raw = mac.strip().lower().replace("-", ":").replace(" ", "")
    if ":" in raw:
        return raw
    if len(raw) == 12 and all(c in "0123456789abcdef" for c in raw):
        return ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    return raw


def _is_canonical_mac(mac: str) -> bool:
    parts = mac.split(":")
    return len(parts) == 6 and all(
        len(part) == 2 and all(c in "0123456789abcdef" for c in part)
        for part in parts
    )


@dataclass(frozen=True)
class RetirementInfo:
    """Metadata describing why a miner is retired.

    Fields are operator-facing — they appear verbatim in the install
    error message. Be specific.
    """

    mac: str
    label: str
    reason: str
    incident_date: str
    last_seen_ip: str
    recovery_path: str
    docs_anchor: str


# ---------------------------------------------------------------------------
# Tracked registry
# ---------------------------------------------------------------------------
#
# This public source file intentionally carries NO real MAC addresses. The
# real block-list is loaded from a private JSON file named by
# ``DCENT_RETIRED_MAC_REGISTRY``; keep operator-owned MACs out of git.
#
# Keys in this tracked dict are placeholders only. The placeholder entry
# ``__placeholder_74__`` is a sentinel so unit tests can still exercise
# the lookup and the operator-facing the project docs section stays truthful
# ("MAC pinning: <MAC: TBD>").
#
# The lookup is deliberately keyed by MAC, not IP — DHCP leases move,
# but a corrupted hashboard EEPROM is intrinsic to the unit.

_PLACEHOLDER_74_KEY = "__placeholder_74__"

RETIRED_MACS: dict[str, RetirementInfo] = {
    _PLACEHOLDER_74_KEY: RetirementInfo(
        mac=_PLACEHOLDER_74_KEY,
        label="lab unit (S19j Pro am2 Zynq)",
        reason=(
            "Hardware-bricked. hb2 EEPROM corrupted (lab unit hb2 corruption "
            "incident 2026-04-29). dsPIC fw=0x86 lockout returns single-byte "
            "FW echo for any read (see feedback_dspic_fw86_no_telemetry). "
            "APW121215a fw=0x71 PSU has no PMBus voltage/current/power "
            "telemetry (see feedback_apw121215a_no_telemetry). Voltage "
            "feedback is electrically unavailable; no flash can re-open "
            "this electrical envelope without physical ICSP rework on hb2 "
            "dsPIC and EEPROM re-flash."
        ),
        incident_date="2026-04-29",
        last_seen_ip="203.0.113.74",
        recovery_path=(
            "Physical ICSP programmer + replacement dsPIC + EEPROM "
            "re-flash from a verified-good unit. Out of scope for current "
            "release cycle."
        ),
        docs_anchor=(
            "the DCENT_OS firmware repo § RETIRED UNITS — DO NOT TARGET"
        ),
    ),
}


def _private_registry_paths() -> list[Path]:
    raw = os.environ.get(PRIVATE_RETIRED_MAC_REGISTRY_ENV, "")
    return [Path(part).expanduser() for part in raw.split(os.pathsep) if part.strip()]


def _coerce_private_entry(
    source: Path,
    entry: Mapping[str, Any],
    key_mac: str | None = None,
) -> RetirementInfo:
    default = RETIRED_MACS[_PLACEHOLDER_74_KEY]
    mac = canonicalize_mac(str(entry.get("mac") or key_mac or ""))
    if not _is_canonical_mac(mac):
        raise ValueError(
            f"{source}: private retired MAC entry must contain a concrete MAC"
        )

    def field(name: str, fallback: str) -> str:
        value = entry.get(name, fallback)
        text = str(value).strip()
        if not text:
            raise ValueError(f"{source}: private retired MAC {mac} has empty {name}")
        return text

    return RetirementInfo(
        mac=mac,
        label=field("label", default.label),
        reason=field("reason", default.reason),
        incident_date=field("incident_date", default.incident_date),
        last_seen_ip=field("last_seen_ip", default.last_seen_ip),
        recovery_path=field("recovery_path", default.recovery_path),
        docs_anchor=field("docs_anchor", default.docs_anchor),
    )


def _entries_from_private_payload(
    source: Path, payload: Any
) -> list[tuple[str | None, Mapping[str, Any]]]:
    if isinstance(payload, list):
        return [(None, entry) for entry in payload if isinstance(entry, Mapping)]

    if not isinstance(payload, Mapping):
        raise ValueError(f"{source}: private retired registry must be a JSON object or list")

    if "retired_macs" in payload:
        entries = payload["retired_macs"]
        if isinstance(entries, Mapping):
            return [
                (str(mac), entry)
                for mac, entry in entries.items()
                if isinstance(entry, Mapping)
            ]
        if isinstance(entries, list):
            return [(None, entry) for entry in entries if isinstance(entry, Mapping)]
        raise ValueError(f"{source}: retired_macs must be a list or object")

    return [
        (str(mac), entry)
        for mac, entry in payload.items()
        if isinstance(entry, Mapping)
    ]


def load_private_retired_macs() -> dict[str, RetirementInfo]:
    """Load operator-private retired MAC entries.

    The loader is intentionally lazy so tests and shells can set
    ``DCENT_RETIRED_MAC_REGISTRY`` after import. If the env var is set,
    missing or malformed registry files raise ``RuntimeError`` rather
    than silently dropping a retired-unit block.
    """
    loaded: dict[str, RetirementInfo] = {}
    for path in _private_registry_paths():
        if not path.is_file():
            raise RuntimeError(f"private retired MAC registry not found: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            for key_mac, entry in _entries_from_private_payload(path, payload):
                info = _coerce_private_entry(path, entry, key_mac=key_mac)
                loaded[info.mac] = info
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            raise RuntimeError(f"invalid private retired MAC registry {path}: {exc}") from exc
    return loaded


def check_retired(mac: str) -> Optional[RetirementInfo]:
    """Return the retirement info for ``mac`` if retired, else None.

    Empty / unknown MACs return None — we never block on missing
    identity. The fw=0x86 / EEPROM-header generic gate
    (``check_hardware_identity`` in ``core.preflight``) handles that
    case live, after this hook has already cleared the target.

    Lookup is case-insensitive and tolerates ``-`` / ``:`` / unbroken
    hex inputs.
    """
    canon = canonicalize_mac(mac)
    if not canon:
        return None
    return RETIRED_MACS.get(canon) or load_private_retired_macs().get(canon)


def format_block_message(info: RetirementInfo) -> str:
    """Human-readable refusal string for the CLI / JSON envelopes.

    Kept here (not in install.py) so the toolbox-public test surface can
    assert against the exact message without reaching into the CLI
    layer.
    """
    return (
        f"Target MAC {info.mac} is RETIRED ({info.reason}). "
        f"Install refused. See {info.docs_anchor}. "
        "Physical-damage guard (not a maturity tier): override only after the "
        "unit has been repaired and re-verified, with --accept-retired-target."
    )
