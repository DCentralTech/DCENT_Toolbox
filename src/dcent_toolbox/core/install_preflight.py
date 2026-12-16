# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent preflight`` — the average-user "am I ready to install?" check.

Doctor (``core/doctor.py``) answers *“what shape is this miner in?”* — but it
needs an IP, it speaks to people who already know what SSH is, and it never
looks at the *operator's computer*. The first-touch question a GitHub arrival
actually has is three-part:

1. Is **my computer** able to run an install? (Python version, OS, SSH
   transport)
2. Is **my miner model** supported — and *how* (installable vs engine-beta
   vs no published route)?
3. Can I even **reach** the miner from here, and does it have the services
   an install needs (SSH vs web-only)?

This module answers all three with plain-language PASS / FIX / WARN / INFO
rows — never a stack trace, never a route-id wall. Every check is pure or
probe-injected so the module is fully unit-testable offline with **no real
network** (tests inject fake port probers and import probers).

Honesty contract (support matrix)
---------------------------------
The three-state support vocabulary is lifted verbatim from the generated
dcentos/docs/SUPPORT_MATRIX_GENERATED.md (source of truth:
``board_desc.rs`` registry). The derivation here reproduces that table
*exactly* from the two generated data files already bundled in the wheel:

* tier NO-PUBLISHED-ROUTE  ⇔ route-catalog ``channel == "unsupported"`` or the
  target is absent from the route catalog;
* tier INSTALLABLE      ⇔ ``channel == "beta"`` **and** the hardware
  enablement matrix marks the row ``public_beta_install``;
* tier ENGINE-BETA      ⇔ ``channel == "beta"`` and not installable.

``tests/test_install_preflight.py`` pins this derivation against the
committed generated matrix whenever the monorepo is co-located, so the
plain-language verdict can never drift from the published table.

Origin-firmware hook
--------------------
:func:`check_origin_firmware` is the small, tested join the install flow
(and docs) can call to answer "my miner runs firmware X today — what does a
DCENT_OS first install look like from there?" It consumes the same generated
rows; it never grants or bypasses any install gate — guidance strings only.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import platform as _platform
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

__all__ = [
    "PreflightStatus",
    "PreflightCheck",
    "InstallPreflightReport",
    "SUPPORT_TIERS",
    "check_python_version",
    "check_operating_system",
    "check_ssh_transport",
    "check_optional_extras",
    "check_model_support",
    "check_origin_firmware",
    "check_network_reachability",
    "load_route_catalog",
    "support_tier_for",
    "run_install_preflight",
]

# Ports an install actually needs, with the plain-language meaning of each.
INSTALL_PORTS: tuple[tuple[int, str], ...] = (
    (22, "SSH — required for every Antminer install"),
    (80, "Web interface — used for detection and unlock uploads"),
    (4028, "CGMiner API — used for read-only status"),
)

SUPPORT_TIERS = ("INSTALLABLE", "ENGINE-BETA", "EXPERIMENTAL", "LAB-PREVIEW", "NO-PUBLISHED-ROUTE")

TIER_PLAIN = {
    "INSTALLABLE": (
        "an implemented product route installs DCENT_OS onto this exact "
        "miner from its current firmware (public beta)"
    ),
    "ENGINE-BETA": (
        "the DCENT_OS mining engine for this miner is on a public beta "
        "channel, but a FIRST install from stock/other firmware is not a "
        "supported product route yet (self-update, lab and SD trial-boot "
        "paths are separate)"
    ),
    "EXPERIMENTAL": "the reviewed catalog records Experimental evidence",
    "LAB-PREVIEW": "the reviewed catalog records Lab preview evidence",
    "NO-PUBLISHED-ROUTE": (
        "the published catalog has no public first-install lane for this miner"
    ),
}

# Origin-firmware labels a user (or a detector) can name, normalized.
_ORIGIN_LABELS = {
    "stock": "stock Bitmain firmware",
    "bitmain": "stock Bitmain firmware",
    "stock-bitmain": "stock Bitmain firmware",
    "braiins": "BraiinsOS",
    "braiinsos": "BraiinsOS",
    "braiinsos+": "BraiinsOS",
    "vnish": "VNish",
    "luxos": "LuxOS",
    "lux": "LuxOS",
    "dcent": "DCENT_OS",
    "dcentos": "DCENT_OS",
    "dcent_os": "DCENT_OS",
}


class PreflightStatus(str, Enum):
    """PASS / FIX guidance statuses (doctor uses PASS/FAIL/BLOCKER — here
    every non-PASS row carries ``guidance`` the user can act on)."""

    PASS = "pass"
    FIX = "fix"        # something must be fixed before an install can work
    WARN = "warn"      # possible, but you should know X first
    INFO = "info"


@dataclass
class PreflightCheck:
    """One row of the preflight report.

    ``summary``   — what we found, in plain language ("what happened").
    ``guidance``  — what to do about it ("what to do next"); empty on PASS.
    ``detail``    — technical detail, kept AFTER the guidance, never instead.
    ``next_command`` — copy-pasteable ``dcent ...`` step (optional).
    """

    name: str
    status: PreflightStatus
    summary: str = ""
    guidance: str = ""
    detail: str = ""
    next_command: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["status"] = self.status.value
        return {k: v for k, v in d.items() if v != "" or k in ("name", "status", "summary")}


@dataclass
class InstallPreflightReport:
    """Envelope for ``dcent preflight`` — always emitted, never raises."""

    target: str = ""
    model: str = ""
    origin: str = ""
    timestamp: str = ""
    support_tier: str = ""
    checks: list[PreflightCheck] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in PreflightStatus}
        for c in self.checks:
            out[c.status.value] += 1
        return out

    @property
    def exit_code(self) -> int:
        """Fail-closed process status: 2 = a FIX row (do not install yet),
        1 = a WARN row, 0 = clean."""
        statuses = {c.status for c in self.checks}
        if PreflightStatus.FIX in statuses:
            return 2
        if PreflightStatus.WARN in statuses:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "dcent-install-preflight/1",
            "target": self.target,
            "model": self.model,
            "origin": self.origin,
            "timestamp": self.timestamp,
            "support_tier": self.support_tier,
            "counts": self.counts,
            "exit_code": self.exit_code,
            "checks": [c.to_dict() for c in self.checks],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ── generated-data loaders ───────────────────────────────────────────────────

_ROUTE_CATALOG_CACHE: Optional[dict[str, dict[str, Any]]] = None

_CHANNEL_PRIORITY: dict[str, int] = {
    "stable": 0,
    "beta": 1,
    "experimental": 2,
    "lab-preview": 3,
    "unsupported": 4,
    "stock-read": 5,
    "management-only": 6,
}

_ROUTE_KIND_PRIORITY: dict[str, int] = {
    "first_install_and_self_update": 0,
    "self_update_only": 1,
    "sd_trial_boot_only": 2,
    "operator_staged": 3,
    "pending_adjudication": 4,
    "stock_read": 5,
}


def _route_row_rank(row: dict[str, Any]) -> tuple[int, int, str]:
    channel = str(row.get("channel") or "")
    route_kind = str(row.get("install_route") or row.get("route_kind") or "")
    return (
        _CHANNEL_PRIORITY.get(channel, 99),
        _ROUTE_KIND_PRIORITY.get(route_kind, 99),
        str(row.get("train_name") or row.get("producer") or ""),
    )


def load_route_catalog(
    path: Optional[Path] = None,
) -> dict[str, dict[str, Any]]:
    """Board-target → primary route row map from the bundled generated catalog.

    Same file ``core/guided_install.py`` joins (``data/install_route_catalog.json``).
    When a board ships multiple media/install routes (e.g. sysupgrade + SD trial
    in WP-60 CHANNELS.json), selects the highest-priority route rather than
    letting list order clobber ``first_install_and_self_update`` with
    ``sd_trial_boot_only``. Returns an empty map on any read/parse problem —
    callers degrade to "unknown tier" rather than crash (preflight never raises).
    """
    global _ROUTE_CATALOG_CACHE
    if path is None and _ROUTE_CATALOG_CACHE is not None:
        return _ROUTE_CATALOG_CACHE
    catalog_path = path or (
        Path(__file__).resolve().parents[1] / "data" / "install_route_catalog.json"
    )
    try:
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
        rows = raw["routes"] if isinstance(raw, dict) else raw
        mapping: dict[str, dict[str, Any]] = {}
        for row in rows:
            bt = str(row["board_target"])
            existing = mapping.get(bt)
            if existing is None or _route_row_rank(row) < _route_row_rank(existing):
                mapping[bt] = row
    except Exception:  # noqa: BLE001 — degrade, never crash
        mapping = {}
    if path is None:
        _ROUTE_CATALOG_CACHE = mapping
    return mapping


def support_tier_for(
    board_target: str,
    matrix_rows: Optional[Sequence[Any]] = None,
    route_rows: Optional[dict[str, dict[str, Any]]] = None,
) -> str:
    """Reproduce the generated SUPPORT_MATRIX three-state tier for a target.

    Derivation (verified row-for-row against the committed
    SUPPORT_MATRIX_GENERATED.md, 40/40 rows, by the drift test):

    * route-catalog channel ``unsupported`` or absent-but-in-matrix →
      NO-PUBLISHED-ROUTE; explicit trial rows retain their evidence class;
    * channel ``beta`` + ``public_beta_install`` → INSTALLABLE;
    * channel ``beta`` otherwise → ENGINE-BETA;
    * target known to NEITHER generated surface → ``""`` — callers render
      an honest "not in the generated support matrix" verdict (never a
      guessed tier for legacy/renamed board keys).
    """
    if not board_target:
        return ""
    routes = route_rows if route_rows is not None else load_route_catalog()
    if matrix_rows is None:
        from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

        try:
            matrix_rows = load_enablement_matrix()
        except Exception:  # noqa: BLE001 — degrade, never crash
            matrix_rows = ()
    em_targets = [
        getattr(row, "board_target", "") for row in matrix_rows or ()
    ]
    known_to_matrix = board_target in em_targets
    route = routes.get(board_target)
    channel = str((route or {}).get("channel") or "")
    if not route and not known_to_matrix:
        return ""  # legacy/renamed key — not in the generated matrix at all
    if channel in ("experimental", "lab-preview"):
        return channel.upper()
    if channel != "beta":
        return "NO-PUBLISHED-ROUTE"
    if known_to_matrix:
        for row in matrix_rows or ():
            if getattr(row, "board_target", "") == board_target:
                return "INSTALLABLE" if row.public_beta_install else "ENGINE-BETA"
    return "ENGINE-BETA"


def _near_matrix_matches(board_target: str, limit: int = 3) -> list[str]:
    """Generated-matrix keys that contain (or are contained in) the query.

    Used only for "did you mean" suggestions on legacy/renamed board keys —
    suggestions, never verdicts.
    """
    from dcent_toolbox.core.dcentos_install_matrix import (
        EnablementMatrixError,
        load_enablement_matrix,
    )

    try:
        rows = load_enablement_matrix()
    except EnablementMatrixError:
        return []
    out = [
        row.board_target
        for row in rows
        if board_target in row.board_target or row.board_target in board_target
    ]
    return out[:limit]


# ── local environment checks (pure / probe-injected, offline) ────────────────


def check_python_version(
    version_info: Optional[Sequence[int]] = None,
) -> PreflightCheck:
    """Python 3.9+ is the documented minimum (matches S9 BraiinsOS Python)."""
    vi = tuple(version_info or sys.version_info[:3])
    ok = vi >= (3, 9, 0)
    pretty = ".".join(str(p) for p in vi[:3])
    if ok:
        return PreflightCheck(
            name="python_version",
            status=PreflightStatus.PASS,
            summary=f"Python {pretty} — meets the 3.9+ requirement.",
        )
    return PreflightCheck(
        name="python_version",
        status=PreflightStatus.FIX,
        summary=f"This computer runs Python {pretty}; DCENT_Toolbox needs 3.9 or newer.",
        guidance=(
            "Install Python 3.9 or newer (python.org, or your package "
            "manager), then re-install the toolbox inside that Python."
        ),
        detail=f"sys.version_info={vi!r}; documented minimum is (3, 9).",
        next_command="python3 --version",
    )


def check_operating_system(system: Optional[str] = None) -> PreflightCheck:
    name = (system or _platform.system() or "").strip()
    if name in ("Windows", "Linux", "Darwin"):
        label = {"Darwin": "macOS"}.get(name, name)
        return PreflightCheck(
            name="operating_system",
            status=PreflightStatus.PASS,
            summary=f"Running on {label} — supported.",
        )
    return PreflightCheck(
        name="operating_system",
        status=PreflightStatus.WARN,
        summary=f"Unrecognized operating system {name!r} — the toolbox is tested on Windows, macOS and Linux.",
        guidance="You can try it, but expect rough edges; a Linux/macOS machine is the safest install host.",
        detail=f"platform.system()={name!r}",
    )


def check_ssh_transport(
    import_probe: Optional[Callable[[str], Any]] = None,
) -> PreflightCheck:
    """paramiko carries the SSH transport installs depend on.

    ``import_probe`` lets tests fake a missing/broken library without
    touching the real environment.
    """
    probe = import_probe or __import__
    try:
        probe("paramiko")
    except Exception:  # noqa: BLE001 — ImportError and any import-time breakage
        return PreflightCheck(
            name="ssh_transport",
            status=PreflightStatus.FIX,
            summary="The SSH library (paramiko) is missing from this Python — installs talk to miners over SSH.",
            guidance=(
                "Re-install the toolbox with its SSH support in the same "
                "Python you run `dcent` from. If you use more than one "
                "Python, run `dcent --version` and `python -m pip show "
                "dcent-toolbox` to see which one you are on."
            ),
            detail="paramiko import failed; transport fallbacks (node ssh_cmd.js, sshpass) cover ad-hoc commands, not the install pipeline.",
            next_command="python -m pip install --upgrade dcent-toolbox",
        )
    return PreflightCheck(
        name="ssh_transport",
        status=PreflightStatus.PASS,
        summary="SSH library (paramiko) present — installs can reach miners.",
    )


def check_optional_extras(
    import_probe: Optional[Callable[[str], Any]] = None,
) -> PreflightCheck:
    """Informational: which optional extras are available on this host."""
    probe = import_probe or __import__
    have_tui = _probe_ok(probe, "textual")
    have_esptool = _probe_ok(probe, "esptool")
    notes = []
    if have_tui:
        notes.append("terminal dashboard available (`dcent tui`)")
    else:
        notes.append("terminal dashboard not installed (pip install dcent-toolbox[tui])")
    if have_esptool:
        notes.append("Bitaxe USB flashing available (`dcent flash --serial`)")
    else:
        notes.append("Bitaxe USB flashing not installed (pip install dcent-toolbox[axe])")
    return PreflightCheck(
        name="optional_extras",
        status=PreflightStatus.INFO,
        summary="Optional extras: " + "; ".join(notes) + ".",
        detail=(
            "Neither extra is required for an Antminer SSH install; the "
            "[axe] extra is required for first-flash of ESP32/Bitaxe over USB."
        ),
    )


def _probe_ok(probe: Callable[[str], Any], module: str) -> bool:
    try:
        probe(module)
        return True
    except Exception:  # noqa: BLE001
        return False


# ── model support (generated matrix join) ────────────────────────────────────


def _resolve_board_targets_for_model(model: str) -> tuple[str, ...]:
    """Map a user-facing model string to candidate board targets.

    Resolution order: exact board-target match (enablement matrix first —
    it owns all 40 generated rows — then the board catalog); otherwise
    best-effort substring match against the board catalog's representative
    models (the same convenience lookup ``board_catalog.lookup_by_model``
    documents as "not the install classifier"); last, substring match
    against enablement-matrix targets. Multiple hits stay AMBIGUOUS — the
    toolbox never guesses between control-board families.
    """
    from dcent_toolbox.core.board_catalog import iter_boards
    from dcent_toolbox.core.dcentos_install_matrix import (
        EnablementMatrixError,
        load_enablement_matrix,
    )

    needle = (model or "").strip().lower()
    if not needle or not any(ch.isalnum() for ch in needle):
        return ()
    try:
        matrix_targets = [row.board_target for row in load_enablement_matrix()]
    except EnablementMatrixError:  # degrade — catalog-only resolution below
        matrix_targets = []
    if needle in matrix_targets:
        return (needle,)
    catalog_targets = [b.board_target for b in iter_boards()]
    if needle in catalog_targets:
        return (needle,)
    hits: list[str] = []
    for descriptor in iter_boards():
        for candidate in descriptor.representative_models:
            c = candidate.lower()
            if needle == c or needle in c or c in needle:
                if descriptor.board_target not in hits:
                    hits.append(descriptor.board_target)
                break
    if not hits:
        hits = [t for t in matrix_targets if needle in t]
    return tuple(hits)


def _experimental_install_guidance(board_target: str, label: str = "") -> str:
    from dcent_toolbox.core.install_methods import canonical_install_policy_target
    from dcent_toolbox.core.installer import iter_install_support_facts, _policy_targets_for_fact

    routes = sorted(fact.route_id for fact in iter_install_support_facts(accept_risk=True)
                    if fact.planner_outcome == "supported" and fact.install_availability == "available"
                    and canonical_install_policy_target(board_target) in _policy_targets_for_fact(fact)
                    and (not label or normalize_origin_firmware(fact.source_firmware) == label))
    if not routes:
        return ""
    return (f"Review the exact route with dcent install --route {routes[0]} --explain-only. "
            "The planner checks the source, hardware and package. Use --accept-risk when prompted.")


def check_model_support(
    model: str,
    matrix_rows: Optional[Sequence[Any]] = None,
    route_rows: Optional[dict[str, dict[str, Any]]] = None,
) -> tuple[PreflightCheck, str]:
    """Answer "is my miner supported, and how?" in plain language.

    Returns ``(check, board_target)`` — the resolved target (first hit, or
    "" when unknown/ambiguous) for downstream checks (origin hook).
    """
    model_clean = (model or "").strip()
    if not model_clean:
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.INFO,
                summary="No model given — skipping the support lookup.",
                guidance=(
                    "Re-run with --model (e.g. --model \"S19j Pro\") or point "
                    "preflight at the miner's IP and it will be identified "
                    "for you."
                ),
            ),
            "",
        )

    targets = _resolve_board_targets_for_model(model_clean)
    if not targets:
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.FIX,
                summary=f"“{model_clean}” is not in the DCENT_OS support matrix.",
                guidance=(
                    "Check the exact model on the miner's label or its web "
                    "interface. If the miner is reachable, run "
                    "`dcent fingerprint <ip>` — it reports the control-board "
                    "target the matrix is keyed on."
                ),
                detail="model string matched no board target in board_catalog.",
            ),
            "",
        )
    if len(targets) > 1:
        pretty = ", ".join(targets[:6]) + ("…" if len(targets) > 6 else "")
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.WARN,
                summary=(
                    f"“{model_clean}” matches several control boards ({pretty}). "
                    "DCENT_OS support differs BY CONTROL BOARD, not just by model."
                ),
                guidance=(
                    "Run `dcent fingerprint <ip>` against the miner to get its "
                    "exact board target, then re-run preflight with --model "
                    "<board-target> (e.g. am1-s9)."
                ),
                detail=f"candidates={list(targets)}",
                next_command="dcent fingerprint <ip>",
            ),
            "",
        )

    board_target = targets[0]
    tier = support_tier_for(board_target, matrix_rows, route_rows)
    if not tier:
        near = _near_matrix_matches(board_target)
        near_hint = (
            f" Current matrix keys that look related: {', '.join(near)}."
            if near
            else ""
        )
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.FIX,
                summary=(
                    f"“{model_clean}” ({board_target}) is not a key in the "
                    "current generated DCENT_OS support matrix."
                ),
                guidance=(
                    "The generated matrix is the honest list of what exists "
                    "today; board names can change between registry "
                    "generations." + near_hint + " Run `dcent fingerprint <ip>` "
                    "to get the miner's exact current board target."
                ),
                detail=f"board_target={board_target!r} absent from generated rows.",
            ),
            board_target,
        )
    if tier in {"EXPERIMENTAL", "LAB-PREVIEW"}:
        return PreflightCheck(name="model_support", status=PreflightStatus.WARN,
            summary=f"{board_target}: {TIER_PLAIN[tier]}.",
            guidance="Review the signed image, actual origin and route-specific risk before confirming installation.",
            detail=f"support tier={tier}."), board_target
    if tier == "INSTALLABLE":
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.PASS,
                summary=(
                    f"{board_target} — {TIER_PLAIN[tier]}."
                ),
                detail="support tier=INSTALLABLE (matrix: public_beta_install=true).",
            ),
            board_target,
        )
    if guidance := _experimental_install_guidance(board_target):
        return (PreflightCheck(name="model_support", status=PreflightStatus.WARN,
                               summary=f"{board_target} has an experimental first install or update route.",
                               guidance=guidance, detail=f"support tier={tier}."), board_target)
    if tier == "ENGINE-BETA":
        return (
            PreflightCheck(
                name="model_support",
                status=PreflightStatus.WARN,
                summary=f"{board_target} — {TIER_PLAIN[tier]}.",
                guidance=(
                    "Watch the releases page for your target's first-install "
                    "route; today the supported first-install target is the "
                    "S9 (am1-s9). SD trial-boot cards exist for many "
                    "engine-beta boards — see the beta tester kit."
                ),
                detail="support tier=ENGINE-BETA (channel=beta, no public first-install route).",
            ),
            board_target,
        )
    return (
        PreflightCheck(
            name="model_support",
            status=PreflightStatus.FIX,
            summary=f"{board_target} — {TIER_PLAIN[tier]}.",
            guidance=(
                "Pick a supported miner (see the support matrix) or use the "
                "toolbox for read-only management of this unit."
            ),
            detail="support tier=NO-PUBLISHED-ROUTE.",
        ),
        board_target,
    )


# ── origin firmware hook ─────────────────────────────────────────────────────


def normalize_origin_firmware(origin: str) -> str:
    """Map any common label to a canonical origin name ("" when unknown)."""
    key = (origin or "").strip().lower().replace("+", "").replace("_", "-")
    if key in ("dcent-os",):
        key = "dcentos"
    return _ORIGIN_LABELS.get(key, "")


def check_origin_firmware(
    board_target: str,
    origin: str,
    matrix_rows: Optional[Sequence[Any]] = None,
    route_rows: Optional[dict[str, dict[str, Any]]] = None,
) -> PreflightCheck:
    """Origin-firmware detection hook: "my miner runs X today — now what?"

    The C9-lane generated matrix drives every verdict: a FIRST install from
    another OS needs a target whose row admits it (public beta install);
    a DCENT_OS origin means self-update instead. Guidance strings only —
    this hook grants no authority and bypasses nothing.
    """
    origin_clean = (origin or "").strip()
    label = normalize_origin_firmware(origin_clean)
    tier = support_tier_for(board_target, matrix_rows, route_rows) if board_target else ""

    if not board_target or not tier:
        return PreflightCheck(
            name="origin_firmware",
            status=PreflightStatus.INFO,
            summary=(
                "Cannot judge the install route from the current firmware "
                "yet — the board target is unknown or not a key in the "
                "current generated support matrix."
            ),
            guidance=(
                "Run `dcent fingerprint <ip>` (or preflight with --model) to "
                "identify the board first; the route depends on the exact "
                "control board."
            ),
            detail=f"board_target={board_target!r} origin={origin_clean!r}",
        )

    if not label:
        return PreflightCheck(
            name="origin_firmware",
            status=PreflightStatus.INFO,
            summary=(
                f"{board_target} is {tier}; current firmware {origin_clean!r} was not recognized."
            ),
            guidance=(
                "Run `dcent detect <ip>` to identify the firmware, then "
                "re-run preflight with --origin <firmware>."
            ),
            detail=f"origin={origin_clean!r} did not normalize to a known label.",
        )

    if label == "DCENT_OS":
        if tier == "INSTALLABLE":
            return PreflightCheck(
                name="origin_firmware",
                status=PreflightStatus.INFO,
                summary="Already running DCENT_OS — use self-update, not first install.",
                guidance="`dcent ota update <ip>` performs the A/B slot self-update; first install is for miners on other firmware.",
                detail=f"tier={tier}; origin=DCENT_OS.",
            )
        return PreflightCheck(
            name="origin_firmware",
            status=PreflightStatus.INFO,
            summary=f"Already running DCENT_OS ({tier.lower()}).",
            guidance="Check the signed update route for this board and running firmware.",
            detail=f"tier={tier}; origin=DCENT_OS.",
        )

    # Non-DCENT origin: first install is the question.
    if tier == "INSTALLABLE":
        extra = ""
        if label == "stock Bitmain firmware":
            extra = (
                " Note: stock Bitmain firmware often ships with SSH disabled; "
                "the install flow will tell you and `dcent unlock <ip> --plan` "
                "enables it."
            )
        return PreflightCheck(
            name="origin_firmware",
            status=PreflightStatus.PASS,
            summary=f"First install from {label} onto {board_target} is a supported public-beta route.{extra}",
            guidance="Continue with `dcent install <ip> --image <model>` — it plans first and only writes with --yes.",
            detail=f"tier=INSTALLABLE; origin={label}.",
        )
    if tier in {"EXPERIMENTAL", "LAB-PREVIEW"}:
        return PreflightCheck(name="origin_firmware", status=PreflightStatus.WARN,
            summary=f"Review the {tier.lower()} route from {label} onto {board_target}.",
            guidance="Use the verified image and the named acknowledgement for its exact install route.",
            detail=f"tier={tier}; origin={label}.")
    if guidance := _experimental_install_guidance(board_target, label):
        return PreflightCheck(name="origin_firmware", status=PreflightStatus.WARN,
                              summary=f"Review the experimental first install from {label} onto {board_target}.",
                              guidance=guidance, detail=f"tier={tier}; origin={label}.")
    if tier == "ENGINE-BETA":
        return PreflightCheck(
            name="origin_firmware",
            status=PreflightStatus.WARN,
            summary=f"First install from {label} onto {board_target} is not a product route yet (engine beta only).",
            guidance=(
                "Today's supported first-install target is the S9 (am1-s9). "
                "Engine-beta boards may offer an SD trial-boot card (boots "
                "DCENT_OS from an SD card without touching the installed "
                "firmware) — see the beta tester kit."
            ),
            detail=f"tier=ENGINE-BETA; origin={label}.",
        )
    return PreflightCheck(
        name="origin_firmware",
        status=PreflightStatus.FIX,
        summary=f"Cannot install onto {board_target} from {label} — {TIER_PLAIN[tier]}.",
        guidance="This unit can still be managed/diagnosed read-only with the toolbox.",
        detail=f"tier=NO-PUBLISHED-ROUTE; origin={label}.",
    )


# ── network reachability (probe-injected — no real network in tests) ────────


async def check_network_reachability(
    target: str,
    port_probe: Optional[Callable[[str, int, float], Any]] = None,
    timeout: float = 2.0,
) -> PreflightCheck:
    """TCP-probe the ports an install needs and translate them plainly.

    ``port_probe`` defaults to ``utils.network.check_port`` (the existing
    preflight architecture's async reachability probe); tests inject a fake.
    """
    if not target:
        return PreflightCheck(
            name="network_reachability",
            status=PreflightStatus.INFO,
            summary="No miner IP given — skipping the reachability check.",
            guidance="Find your miner first: `dcent scan --range <your-subnet>/24` lists everything answering.",
            next_command="dcent scan --range 192.168.1.0/24",
        )
    if port_probe is None:
        from dcent_toolbox.utils.network import check_port

        port_probe = check_port
    try:
        results = await asyncio.gather(
            *(port_probe(target, port, timeout) for port, _meaning in INSTALL_PORTS)
        )
    except Exception as exc:  # noqa: BLE001 — degrade to guidance, never crash
        return PreflightCheck(
            name="network_reachability",
            status=PreflightStatus.WARN,
            summary=f"Could not test the connection to {target}.",
            guidance="Check the IP with `dcent scan` and that the miner is powered and on the same network.",
            detail=f"probe raised {type(exc).__name__}: {exc}",
        )
    open_ports = [
        port for (port, _meaning), answered in zip(INSTALL_PORTS, results) if answered
    ]
    ssh_open = 22 in open_ports
    web_open = 80 in open_ports or 4028 in open_ports

    if ssh_open:
        more = [p for p in open_ports if p != 22]
        return PreflightCheck(
            name="network_reachability",
            status=PreflightStatus.PASS,
            summary=(
                f"{target} answered on port 22 (SSH)"
                + (f" and {', '.join(str(p) for p in more)}" if more else "")
                + " — the services an install needs are reachable."
            ),
            detail=f"open={open_ports} probed={[p for p, _ in INSTALL_PORTS]}",
        )
    if web_open:
        missing = [str(p) for p, _m in INSTALL_PORTS if p not in open_ports]
        return PreflightCheck(
            name="network_reachability",
            status=PreflightStatus.WARN,
            summary=(
                f"{target} answered on its web/API port(s) but NOT on SSH "
                f"(port {', '.join(missing)} closed or filtered)."
            ),
            guidance=(
                "Every Antminer install needs SSH. Stock Bitmain firmware "
                "often ships with SSH disabled — `dcent unlock <ip> --plan` "
                "shows the plan that enables it (web-based, no disassembly)."
            ),
            detail=f"open={open_ports}; ssh_required=True",
            next_command=f"dcent unlock {target} --plan",
        )
    return PreflightCheck(
        name="network_reachability",
        status=PreflightStatus.FIX,
        summary=f"Nothing answered on {target} (tried ports 22, 80, 4028).",
        guidance=(
            "Most often this is the wrong IP or the miner is on a different "
            "subnet. Try `dcent scan --range <subnet>/24` on your own "
            "network range, check the miner is powered (fan spinning), and "
            "confirm your computer is on the same network/VLAN."
        ),
        detail="all probed ports closed/filtered",
        next_command="dcent scan --range 192.168.1.0/24",
    )


# ── orchestrator ─────────────────────────────────────────────────────────────


async def run_install_preflight(
    target: str = "",
    model: str = "",
    origin: str = "",
    *,
    port_probe: Optional[Callable[[str, int, float], Any]] = None,
    import_probe: Optional[Callable[[str], Any]] = None,
    python_version_info: Optional[Sequence[int]] = None,
    platform_system: Optional[str] = None,
    timeout: float = 2.0,
    matrix_rows: Optional[Sequence[Any]] = None,
    route_rows: Optional[dict[str, dict[str, Any]]] = None,
) -> InstallPreflightReport:
    """Run the local + target preflight. Never raises; always returns a report.

    Local checks always run. Target checks run when ``target``/``model``/
    ``origin`` are given — with ``port_probe`` defaulting to the real async
    checker ONLY outside tests (tests always inject fakes).
    """
    checks: list[PreflightCheck] = [
        check_python_version(python_version_info),
        check_operating_system(platform_system),
        check_ssh_transport(import_probe),
        check_optional_extras(import_probe),
    ]
    board_target = ""
    tier = ""
    if model:
        model_check, board_target = check_model_support(model, matrix_rows, route_rows)
        tier = support_tier_for(board_target, matrix_rows, route_rows) if board_target else ""
        checks.append(model_check)
    if origin or board_target:
        checks.append(check_origin_firmware(board_target, origin, matrix_rows, route_rows))
    if target:
        checks.append(await check_network_reachability(target, port_probe, timeout))

    report = InstallPreflightReport(
        target=(target or "").strip(),
        model=(model or "").strip(),
        origin=(origin or "").strip(),
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        support_tier=tier,
        checks=checks,
    )
    return report
