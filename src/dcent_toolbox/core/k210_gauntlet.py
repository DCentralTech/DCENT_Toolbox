# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K210 gauntlet manifest snapshot — read-only gate posture for Avalon signposts.

The Canaan Avalon K210 install signposts in
:mod:`dcent_toolbox.core.installer` cite the *current* production-gate
posture of the D-Central K210 gauntlet
(dcentos-avalon/gauntlet/k210_models.json). That manifest is
owned by the dcentos-avalon project and evolves with its evidence campaigns,
so this loader treats it as an optional live input with a pinned fallback:

* ``DCENT_K210_GAUNTLET_MANIFEST`` env var, when set, is the manifest path;
* otherwise the monorepo sibling path is resolved relative to this file
  (dcentos-avalon/gauntlet/k210_models.json);
* when that file is missing or unparseable — a pip/wheel install, a moved
  sibling project, or a mid-edit read — the loader degrades to
  :data:`FALLBACK_K210_GATES`, a pinned copy of the gate order taken from
  the manifest. The route NEVER breaks and NEVER gains authority because the
  snapshot moved: a snapshot only ever *names blockers*.

This module is planning/reporting infrastructure only. It performs no I/O
against miners, admits no install method, and its output grants no contact,
flash, OTA, install, or release authority. The AUP/AES-OTP posture sentences
are PINNED summaries of the manifest's own ``runtime_contract`` boundary and
the contract ``trust_anchor: null`` states — they intentionally do not float
with manifest prose edits; the load-bearing gate list is what stays live.

A safe development snapshot of the manifest lives at
``tests/fixtures/k210_models.json`` (copied once from the gauntlet; tests
point the loader at it explicitly). Nothing here writes to the live
manifest.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

__all__ = [
    "K210_GAUNTLET_MANIFEST_ENV",
    "K210_GAUNTLET_MANIFEST_RELPATH",
    "FALLBACK_K210_GATES",
    "FALLBACK_SCOPE",
    "K210GauntletSnapshot",
    "default_k210_gauntlet_manifest_path",
    "load_k210_gauntlet_snapshot",
    "render_k210_gate_blockers",
]

#: Env var that overrides manifest resolution (used by tests to pin the
#: ``tests/fixtures/k210_models.json`` snapshot).
K210_GAUNTLET_MANIFEST_ENV = "DCENT_K210_GAUNTLET_MANIFEST"

#: Monorepo sibling location of the live gauntlet manifest, relative to the
#: ``projects/`` directory (two levels above this package's ``src/`` root).
K210_GAUNTLET_MANIFEST_RELPATH = str(Path("dcentos-avalon") / "gauntlet" / "k210_models.json")

#: Pinned fallback gate order — verbatim from the gauntlet manifest
#: (schema_version 1, ``production_gates``). Used when the live manifest is
#: missing or unparseable so the K210 signposts stay truthful and stable.
FALLBACK_K210_GATES: tuple[tuple[str, str], ...] = (
    (
        "exact_model_identity",
        "Exact physical model, controller revision, ASIC family, cooling class, "
        "PSU, and hashboard topology are bound to evidence.",
    ),
    (
        "stock_restore",
        "An exact-unit stock backup or exact compatible stock image has been "
        "verified and a restore/readback drill has passed.",
    ),
    (
        "boot_policy",
        "K210 force-decrypt, ISP/JTAG lock, flash geometry, boot address, and "
        "recovery entry are measured on the target revision.",
    ),
    (
        "replacement_firmware",
        "A clean DCENT no_std K210 image builds reproducibly and packages as a "
        "target-bound AUP without restricted vendor code.",
    ),
    (
        "asic_control",
        "ASIC discovery, reset, PLL, work TX, nonce RX, and per-family bounds "
        "are independently implemented and hardware-validated.",
    ),
    (
        "thermal_power_safety",
        "Independent hash-power cut, fan/pump custody, PSU behavior, sensors, "
        "watchdogs, and fail-safe ordering are model-validated.",
    ),
    (
        "rollback_recovery",
        "Interrupted update, bad image, watchdog, brownout, and rollback paths "
        "recover without relying on the candidate firmware.",
    ),
    (
        "bench_mining",
        "First light, pool work, accepted shares, reject/error bounds, "
        "telemetry, configuration persistence, and reboot pass on hardware.",
    ),
    (
        "endurance_faults",
        "Thermal soak, network/pool churn, fan or pump loss, sensor faults, "
        "PSU faults, and long-run stability pass.",
    ),
    (
        "release_authority",
        "Artifact custody, reproducibility, signing, SBOM/license review, "
        "upgrade/restore runbooks, and per-model release approval pass.",
    ),
)

FALLBACK_SCOPE = "canaan-avalon-k210-production-readiness"

# PINNED posture summaries (see module docstring). These restate the
# manifest's own boundaries: the held AUP envelopes are stock packaging
# evidence only, the runtime contract measures no AES-OTP/AES0 boot
# compatibility, and every signing contract has ``trust_anchor: null`` so no
# bundle can be admitted on any wire.
PINNED_AUP_BOOT_TRUST_POSTURE = (
    "AUP envelopes are held for stock packaging evidence only; the K210 "
    "AES-OTP (AES0) boot trust state is unmeasured"
)
PINNED_NO_WIRE_CONTRACT_POSTURE = (
    "no admissible replacement wire contract exists (every gauntlet signing "
    "contract still has trust_anchor null)"
)


@dataclass(frozen=True)
class K210GauntletSnapshot:
    """Immutable view of the gauntlet gate posture (live manifest or pinned)."""

    #: ``"manifest"`` when parsed from the live/supplied manifest file,
    #: ``"fallback"`` when the pinned metadata answered instead.
    source: str
    #: Path consulted (empty for the in-code fallback).
    source_path: str
    #: Manifest ``scope`` string (informational provenance).
    scope: str
    #: Ordered ``(gate_id, description)`` pairs — the production-gate chain.
    gates: tuple[tuple[str, str], ...]
    #: Gate ids explicitly qualified by the manifest (empty today: the
    #: manifest admits no qualified gate — no contract has a trust anchor).
    qualified_gates: tuple[str, ...]

    @property
    def gate_chain(self) -> str:
        return " -> ".join(gate_id for gate_id, _ in self.gates)

    @property
    def total_gates(self) -> int:
        return len(self.gates)

    @property
    def qualified_count(self) -> int:
        return len(self.qualified_gates)


def default_k210_gauntlet_manifest_path() -> Path:
    """Resolve the monorepo sibling manifest path (may not exist)."""
    return Path(__file__).resolve().parents[4] / K210_GAUNTLET_MANIFEST_RELPATH


def _snapshot_from_mapping(data: object, source_path: str) -> K210GauntletSnapshot | None:
    """Validate a parsed manifest mapping into a snapshot, or ``None``."""
    if not isinstance(data, dict):
        return None
    raw_gates = data.get("production_gates")
    if not isinstance(raw_gates, list) or not raw_gates:
        return None
    gates: list[tuple[str, str]] = []
    for entry in raw_gates:
        if not isinstance(entry, dict):
            return None
        gate_id = entry.get("id")
        if not isinstance(gate_id, str) or not gate_id.strip():
            return None
        description = entry.get("description")
        if not isinstance(description, str):
            description = ""
        gates.append((gate_id.strip(), description.strip()))
    qualified_raw = data.get("qualified_gates")
    qualified: tuple[str, ...] = ()
    if isinstance(qualified_raw, list):
        qualified = tuple(str(item).strip() for item in qualified_raw if str(item).strip())
    scope = data.get("scope")
    if not isinstance(scope, str):
        scope = FALLBACK_SCOPE
    return K210GauntletSnapshot(
        source="manifest",
        source_path=source_path,
        scope=scope,
        gates=tuple(gates),
        qualified_gates=qualified,
    )


@lru_cache(maxsize=8)
def _load_cached(path_text: str) -> K210GauntletSnapshot:
    try:
        raw = Path(path_text).read_text(encoding="utf-8")
        snapshot = _snapshot_from_mapping(json.loads(raw), path_text)
        if snapshot is not None:
            return snapshot
    except (OSError, ValueError):
        pass
    return _fallback_snapshot()


def _fallback_snapshot() -> K210GauntletSnapshot:
    return K210GauntletSnapshot(
        source="fallback",
        source_path="",
        scope=FALLBACK_SCOPE,
        gates=FALLBACK_K210_GATES,
        qualified_gates=(),
    )


def load_k210_gauntlet_snapshot(path: str | os.PathLike[str] | None = None) -> K210GauntletSnapshot:
    """Load the gate posture from the manifest, degrading to the pinned fallback.

    Resolution order: explicit ``path`` argument, then
    ``DCENT_K210_GAUNTLET_MANIFEST``, then the monorepo sibling path. A
    missing/unparseable/invalid file yields the pinned fallback snapshot —
    never an exception and never an empty gate list.
    """
    if path is not None:
        return _load_cached(str(Path(path)))
    override = os.environ.get(K210_GAUNTLET_MANIFEST_ENV, "").strip()
    if override:
        return _load_cached(override)
    return _load_cached(str(default_k210_gauntlet_manifest_path()))


def render_k210_gate_blockers(snapshot: K210GauntletSnapshot) -> str:
    """Render the per-gate blocker list for install/support plan notes.

    Honest by construction: every gate that the manifest has not explicitly
    qualified is listed as a blocker with its own description, and the pinned
    AUP/boot-trust + no-wire-contract posture is stated. The text is
    informational only — it names what is missing and grants nothing.
    """
    qualified = set(snapshot.qualified_gates)
    lines = [
        f"K210 gauntlet posture ({snapshot.source} snapshot, scope "
        f"{snapshot.scope}): {snapshot.qualified_count} of "
        f"{snapshot.total_gates} production gates qualified.",
        "Per-gate blockers, in gauntlet order:",
    ]
    for index, (gate_id, description) in enumerate(snapshot.gates, start=1):
        state = "qualified" if gate_id in qualified else "NOT QUALIFIED"
        line = f"{index}. {gate_id}: {state}"
        if description and gate_id not in qualified:
            line += f" — {description}"
        lines.append(line)
    lines.append(
        f"Current posture: {PINNED_AUP_BOOT_TRUST_POSTURE}; "
        f"{PINNED_NO_WIRE_CONTRACT_POSTURE}."
    )
    lines.append(
        "This signpost is planning/reporting only: it grants no contact, "
        "flash, OTA, install, or release authority, and stock Canaan "
        "management backends remain separate from it."
    )
    return "\n".join(lines)
