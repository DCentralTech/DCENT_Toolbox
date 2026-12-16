# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""C2 "Homer friendly" guided install — ``dcent install <ip> --image <path|model>``.

Campaign lane C2 (internal development notes). This
module is the pleb-facing front gate of the install flow: it resolves
``--image`` to a local artifact or a known model key, runs an HONEST
compatibility gate, renders a plain-language guided plan, and — only for
admitted pairings with a local image — hands off to the standard install
pipeline (which owns every existing safety gate, ``--dry-run`` posture, and
``--yes`` destructive-execution authority).

Two admission surfaces are JOINED, never re-typed:

  * **Install route catalog** (``data/install_route_catalog.json``) — generated
    by dcentos/scripts/export_install_route_catalog.py from
    ``release_train.py`` TARGETS + the ``board_desc.rs`` release-channel parser.
    Carries the publish postures verbatim:
    ``first_install_and_self_update`` / ``self_update_only`` /
    ``sd_trial_boot_only`` / ``operator_staged`` / ``pending_adjudication``.
  * **Hardware enablement matrix** (``core.dcentos_install_matrix``) — the
    SAME generated matrix that governs every install fact the SUPPORT_MATRIX
    emits. It stays the install authority; the catalog adds route naming.

Publish reality (2026-09-02): NO signed image is published yet — Drop 1 waits
on the capsule lane merge + the production Ed25519 key ceremony. A model-key
image therefore resolves to an honest "image not yet published — beta drop
pending" posture with the pinned filename/digest when one exists. The toolbox
never invents a URL. Local-artifact installs (operator-held capsule/SD image)
are the demonstrable beta-tester route and work end-to-end through the
standard pipeline.

The fund link (workspace HARD RULE) and the C6 donation posture line appear
in every guided-plan render.
"""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from dcent_toolbox.core.dcentos_install_matrix import (
    HardwareEnablementRow,
    load_enablement_matrix,
    policy_for,
)
from dcent_toolbox.core.install_risk import (
    ACCEPT_RISK_FLAG,
    ACK_METHOD_FLAG,
    ACK_METHOD_PROMPT,
    RiskWarning,
    resolve_acknowledgement,
    tier_label,
    warning_for_row,
)

# ── Constants ────────────────────────────────────────────────────────────────

FUND_URL = "https://d-central.tech/fund/"
DONATION_POSTURE = (
    "DCENT_OS is 0% fee by default — no mandatory fee, ever. "
    "Donation is opt-in (1-5%, time-sliced, always visible)."
)
FUND_LINE = f"Support the work: {FUND_URL}"

ROUTE_CATALOG_FILENAME = "install_route_catalog.json"

#: Publish postures, verbatim from release_train.py's module docstring.
ROUTE_TIER_TEXT = {
    "first_install_and_self_update": (
        "first-install capsule and self-update artifact; "
        "release channel and install capability are checked separately"
    ),
    "self_update_only": (
        "enablement-gated self-update artifact "
        "(never a first-install capsule)"
    ),
    "sd_trial_boot_only": (
        "SD boot trial media (zero NAND writes), subject to "
        "the release channel and external-media permission"
    ),
    "operator_staged": (
        "Unsupported preparation lane -> operator-staging/, NEVER published"
    ),
    "pending_adjudication": (
        "lane route not yet adjudicated (blocked_reason on the train row)"
    ),
    "stock_read": (
        "read-only identification and diagnostics on stock firmware "
        "(no DCENT_OS image)"
    ),
}

_ROUTE_PRIORITY: dict[str, int] = {
    "first_install_and_self_update": 0,
    "self_update_only": 1,
    "sd_trial_boot_only": 2,
    "operator_staged": 3,
    "pending_adjudication": 4,
    "stock_read": 5,
}

_CHANNEL_TO_RING: dict[str, str] = {
    "stable": "Stable",
    "beta": "Beta",
    "unsupported": "Unsupported",
    "experimental": "Experimental",
    "lab-preview": "Lab preview",
    "stock-read": "Unsupported",
    "management-only": "Unsupported",
}

CATALOG_CITATION = (
    "install-route catalog generated from "
    "projects/dcentos/scripts/release_train.py (export_install_route_catalog.py)"
)
MATRIX_CITATION = (
    "hardware-enablement matrix generated from "
    "projects/dcentos/docs/architecture/install_matrix.tsv "
    "(dcentos_install_matrix.py load_enablement_matrix)"
)

#: Toolbox classifier labels -> canonical board targets (mirrors
#: installer._POLICY_TARGET_ALIASES; kept local so this module stays
#: importable without the full installer graph).
BOARD_ALIASES = {
    "am2-s19jpro-zynq": "am2-s19j",
    "am1-s9-stock-nand": "am1-s9",
    # Exact controller/product identities already joined by installer policy.
    "amlogic-s21": "am3-s21",
    "amlogic-s21pro": "am3-s21pro",
    "am2-s17": "am2-s17p",
    "amlogic-s19jproplus": "am3-s19jproplus",
}

#: Friendly model keys -> train target names. Presentation only: every
#: installability fact lives in the generated catalog, never here.
MODEL_KEYS = {
    "s9": "s9",
    "am1-s9": "s9",
    "s9i": "s9i",
    "am1-s9i": "s9i",
    "s9j": "s9j",
    "am1-s9j": "s9j",
    "s9se": "s9se",
    "s9-se": "s9se",
    "s9 se": "s9se",
    "am1-s9se": "s9se",
    "s9k": "s9k",
    "am1-s9k": "s9k",
    "s15": "s15",
    "am1-s15": "s15",
    "t15": "t15",
    "am1-t15": "t15",
    "s19j-pro": "am2-s19jpro",
    "s19jpro": "am2-s19jpro",
    "am2-s19j": "am2-s19jpro",
    "am2-s19jpro": "am2-s19jpro",
    "xil": "am2-s19jpro",
    "s17": "s17-s17pro",
    "s17-pro": "s17-s17pro",
    "am2-s17p": "s17-s17pro",
    "s17-plus": "s17plus",
    "am2-s17plus": "s17plus",
    "t17": "t17",
    "am2-t17": "t17",
    "t17-plus": "t17plus",
    "am2-t17plus": "t17plus",
    "s19k-pro": "am3-s19kpro",
    "s19kpro": "am3-s19kpro",
    "am3-s19k": "am3-s19k",
    "s19-pro": "am2-s19pro",
    "am2-s19pro": "am2-s19pro",
    "s19": "am2-s19",
    "am2-s19": "am2-s19",
    "t19": "am2-t19",
    "am2-t19": "am2-t19",
    "s19-hydro": "am2-s19-hydro",
    "am2-s19-hydro": "am2-s19-hydro",
    "s21": "am3-s21",
    "am3-s21": "am3-s21",
    "s21-pro": "am3-s21pro",
    "am3-s21pro": "am3-s21pro",
    "s21-xp": "am3-s21xp",
    "am3-s21xp": "am3-s21xp",
    "s21-hydro": "am2-s21-hydro",
    "am2-s21-hydro": "am2-s21-hydro",
    "s19k": "am3-s19k",
    "s19xp": "am3-s19xp",
    "am3-s19xp": "am3-s19xp",
    "s19jxp": "am3-s19jxp",
    "am3-s19jxp": "am3-s19jxp",
}


class RouteCatalogError(RuntimeError):
    """The bundled install-route catalog is absent or malformed."""


# ── Catalog loading (fail closed) ────────────────────────────────────────────


@dataclass(frozen=True)
class RouteRow:
    """One train target row, parsed and validated from the catalog JSON."""

    train_name: str
    display_name: str
    board_target: str
    canonical_board_target: str
    install_route: str
    admission_ring: str
    channel: str
    artifact_kind: str
    executable_lane: bool
    blocked_reason: str
    train_notes: str
    guide: str


def _catalog_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / ROUTE_CATALOG_FILENAME


def _parse_route_row(raw: object) -> RouteRow:
    if not isinstance(raw, dict):
        raise RouteCatalogError("route catalog row is not an object")

    def _req_str(name: str) -> str:
        val = raw.get(name)
        if not isinstance(val, str):
            raise RouteCatalogError(f"route row field {name!r} must be a string")
        return val

    def _opt_str(name: str, default: str) -> str:
        if name not in raw:
            return default
        val = raw.get(name)
        if not isinstance(val, str):
            raise RouteCatalogError(f"route row field {name!r} must be a string")
        return val

    board_target = _req_str("board_target")
    channel = _req_str("channel")

    # WP-60 CHANNELS.json rows emit ``route_kind`` (and enriched rows emit both
    # ``install_route`` and ``route_kind``). Fail closed if neither is a string.
    if "install_route" in raw:
        route = _req_str("install_route")
    elif "route_kind" in raw:
        route = _req_str("route_kind")
    else:
        raise RouteCatalogError("route row field 'install_route' must be a string")
    if route not in ROUTE_TIER_TEXT:
        raise RouteCatalogError(f"unknown install_route {route!r} in catalog")

    # Enforce strict admission_ring validation whenever present; derive from
    # canonical WP-60 channel only when the optional key is absent.
    channels = {
        "Stable": "stable",
        "Beta": "beta",
        "Unsupported": "unsupported",
        "Experimental": "experimental",
        "Lab preview": "lab-preview",
    }
    if "admission_ring" in raw:
        ring = _req_str("admission_ring")
    elif channel in _CHANNEL_TO_RING:
        ring = _CHANNEL_TO_RING[channel]
    else:
        raise RouteCatalogError(f"unknown channel {channel!r} in catalog")
    if ring not in channels:
        raise RouteCatalogError(f"unknown admission_ring {ring!r} in catalog")
    expected_channels = {channels[ring]}
    if ring == "Unsupported":
        expected_channels |= {"stock-read", "management-only"}
    if channel not in expected_channels:
        raise RouteCatalogError(f"channel does not match admission_ring {ring!r} in catalog")

    train_name = _opt_str("train_name", str(raw.get("producer") or board_target))
    display_name = _opt_str("display_name", train_name)
    canonical_board_target = _opt_str(
        "canonical_board_target", BOARD_ALIASES.get(board_target, board_target)
    )
    default_artifact_kind = (
        "none"
        if route == "stock_read"
        else ("sd_boot_trial" if route == "sd_trial_boot_only" else "sysupgrade")
    )
    artifact_kind = _opt_str("artifact_kind", default_artifact_kind)
    blocked_reason = _opt_str("blocked_reason", "")
    train_notes = _opt_str("train_notes", "")
    guide = _opt_str("guide", "")

    executable = raw.get("executable_lane")
    if not isinstance(executable, bool):
        raise RouteCatalogError("route row field 'executable_lane' must be a boolean")
    return RouteRow(
        train_name=train_name,
        display_name=display_name,
        board_target=board_target,
        canonical_board_target=canonical_board_target,
        install_route=route,
        admission_ring=ring,
        channel=channel,
        artifact_kind=artifact_kind,
        executable_lane=executable,
        blocked_reason=blocked_reason,
        train_notes=train_notes,
        guide=guide,
    )


def load_route_catalog() -> tuple[str, tuple[RouteRow, ...]]:
    """Return ``(publish_state, rows)``; raises :class:`RouteCatalogError` closed."""
    path = _catalog_path()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RouteCatalogError(f"cannot read install-route catalog: {exc}") from exc
    if not isinstance(payload, dict):
        raise RouteCatalogError("install-route catalog is not an object")
    publish_state = payload.get("publish_state")
    if not isinstance(publish_state, str) or not publish_state:
        raise RouteCatalogError("catalog field 'publish_state' missing")
    raw_routes = payload.get("routes")
    if not isinstance(raw_routes, list) or not raw_routes:
        raise RouteCatalogError("catalog field 'routes' missing or empty")
    rows = tuple(_parse_route_row(raw) for raw in raw_routes)
    names = [row.train_name for row in rows]
    if len(set(names)) != len(names):
        raise RouteCatalogError("duplicate train_name in catalog")
    return publish_state, rows


def route_row_for_model(key: str) -> Optional[RouteRow]:
    """Resolve a friendly model key (or raw train/board name) to a catalog row."""
    token = (key or "").strip().lower()
    train_name = MODEL_KEYS.get(token)
    if train_name is None and re.fullmatch(r"[a-z0-9][a-z0-9-]*", token):
        # Raw board-target / train-name spelling (no path separators).
        train_name = token
    if train_name is None:
        return None
    try:
        _, rows = load_route_catalog()
    except RouteCatalogError:
        return None
    for row in rows:
        if row.train_name == train_name:
            return row
    board_matches = [
        row
        for row in rows
        if row.board_target in (token, train_name)
        or row.canonical_board_target in (token, train_name)
    ]
    if board_matches:
        board_matches.sort(
            key=lambda r: (_ROUTE_PRIORITY.get(r.install_route, 99), r.train_name)
        )
        return board_matches[0]
    return None


def route_rows_for_board(board_target: str) -> tuple[RouteRow, ...]:
    """All catalog rows whose (canonical) board target matches, primary route first."""
    token = (board_target or "").strip().lower()
    try:
        _, rows = load_route_catalog()
    except RouteCatalogError:
        return ()
    matches = [
        row
        for row in rows
        if row.board_target == token or row.canonical_board_target == token
    ]
    matches.sort(key=lambda r: (_ROUTE_PRIORITY.get(r.install_route, 99), r.train_name))
    return tuple(matches)


# ── Compatibility gate ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class CompatVerdict:
    """Honest join of the train route and the enablement matrix."""

    model_key: str
    route_row: Optional[RouteRow]
    matrix_row: Optional[HardwareEnablementRow]
    #: install_allowed | self_update_allowed | target_driven |
    #: sd_media_pending_matrix | sd_media_allowed | risk_ack_required |
    #: refused | catalog_error
    state: str
    route_tier_text: str
    reasons: tuple[str, ...] = ()
    citations: tuple[str, ...] = ()
    next_action: str = ""
    #: Maturity-tier warning (operator policy 2026-10-06). Present when the
    #: pairing is admitted only behind an explicit risk acknowledgement:
    #: ``state == "risk_ack_required"`` until acknowledged, then the state
    #: the acknowledgement unlocks.
    risk_warning: Optional[RiskWarning] = None
    #: State the pairing moves to once the risk is acknowledged.
    acknowledged_state: str = ""

    @property
    def allowed(self) -> bool:
        return self.state in (
            "install_allowed",
            "self_update_allowed",
            "target_driven",
            "sd_media_allowed",
        )

    def to_dict(self) -> dict:
        return {
            "model_key": self.model_key,
            "state": self.state,
            "allowed": self.allowed,
            "install_route": self.route_row.install_route if self.route_row else "",
            "admission_ring": self.route_row.admission_ring if self.route_row else "",
            "route_tier_text": self.route_tier_text,
            "board_target": (
                self.route_row.canonical_board_target if self.route_row else ""
            ),
            "matrix": (
                {
                    "install_authorization": self.matrix_row.install_authorization,
                    "public_beta_install": self.matrix_row.public_beta_install,
                    "persistent_update_allowed": self.matrix_row.persistent_update_allowed,
                    "external_media_authorization": (
                        self.matrix_row.external_media_authorization
                    ),
                    "external_media_write_allowed": (
                        self.matrix_row.external_media_write_allowed
                    ),
                }
                if self.matrix_row
                else None
            ),
            "reasons": list(self.reasons),
            "citations": list(self.citations),
            "next_action": self.next_action,
            "risk_warning": self.risk_warning.to_dict() if self.risk_warning else None,
            "risk_acknowledged": bool(self.risk_warning and self.risk_warning.acknowledged),
        }

    def acknowledge_risk(self, method: str) -> "CompatVerdict":
        """Return the verdict with its maturity-tier warning acknowledged."""
        if self.state != "risk_ack_required" or self.risk_warning is None:
            return self
        return replace(
            self,
            state=self.acknowledged_state,
            risk_warning=self.risk_warning.acknowledge(method),
            reasons=self.reasons
            + (
                f"{self.risk_warning.tier_label} risk acknowledged ({method}); the "
                "standard pipeline's integrity, identity and hardware-safety gates "
                "still apply",
            ),
            next_action=self.next_action,
        )


def _risk_gated_verdict(
    *,
    model_key: str,
    route_row: RouteRow,
    matrix_row: HardwareEnablementRow,
    tier_text: str,
    reason: str,
    citations: tuple[str, ...],
    acknowledged_state: str,
    next_action: str,
    surface: str = "install",
    tier: Optional[str] = None,
    accept_risk: bool = False,
) -> CompatVerdict:
    """Warn + acknowledge instead of refusing a maturity-tier pairing."""
    warning = warning_for_row(
        matrix_row,
        surface=surface,
        route_id=route_row.install_route,
        tier=tier,
    )
    if not warning.acknowledgement_required:
        # Defensive: a public-beta/production tier needs no acknowledgement.
        warning = replace(warning, tier="lab_only", acknowledgement_required=True)
    verdict = CompatVerdict(
        model_key=model_key,
        route_row=route_row,
        matrix_row=matrix_row,
        state="risk_ack_required",
        route_tier_text=tier_text,
        reasons=(reason, warning.summary),
        citations=citations,
        next_action=(
            f"review the warning, then re-run with {ACCEPT_RISK_FLAG} to proceed "
            f"(after acknowledgement: {next_action})"
        ),
        risk_warning=warning,
        acknowledged_state=acknowledged_state,
    )
    if accept_risk:
        verdict = verdict.acknowledge_risk(ACK_METHOD_FLAG)
        verdict = replace(verdict, next_action=next_action)
    return verdict


def _matrix_row_for(route_row: RouteRow):
    try:
        rows = load_enablement_matrix()
    except Exception as exc:  # noqa: BLE001 — fail closed on any matrix error
        return None, f"enablement matrix invalid: {exc}"
    policy = policy_for(route_row.canonical_board_target, rows)
    if policy is None:
        policy = policy_for(route_row.board_target, rows)
    if policy is None:
        return (
            None,
            f"board target {route_row.canonical_board_target!r} has no row in the "
            "generated hardware-enablement matrix — no typed install policy, "
            "so no install can be authorized (fail closed)",
        )
    return policy, ""


def compat_verdict(
    model_key: str, source_firmware: str = "", *, accept_risk: bool = False
) -> CompatVerdict:
    """Join train route + enablement matrix into an honest verdict.

    ``source_firmware`` uses the planner vocabulary ("" = unknown,
    "dcentos" = the target already runs DCENT_OS). First install onto a
    self-update-only board is refused for every non-DCENT_OS source (no
    first-install capsule exists for it — a capability gap, not a tier).

    Maturity-tier gaps (operator policy 2026-10-06) return
    ``state="risk_ack_required"`` with a :class:`RiskWarning`; with
    ``accept_risk=True`` the acknowledged verdict carries the state the
    acknowledgement unlocks.
    """
    source = (source_firmware or "").strip().lower()

    row = route_row_for_model(model_key)
    if row is None:
        try:
            load_route_catalog()
        except RouteCatalogError as exc:
            return CompatVerdict(
                model_key=model_key,
                route_row=None,
                matrix_row=None,
                state="catalog_error",
                route_tier_text="",
                reasons=(f"install-route catalog unavailable: {exc}",),
                citations=(CATALOG_CITATION,),
                next_action="reinstall the dcent-toolbox package (bundled data missing)",
            )
        return CompatVerdict(
            model_key=model_key,
            route_row=None,
            matrix_row=None,
            state="refused",
            route_tier_text="",
            reasons=(
                f"unknown model or file {model_key!r} — not a known model key "
                "and not an existing file",
            ),
            citations=(CATALOG_CITATION,),
            next_action="run `dcent install --image list` to see known model keys",
        )

    tier_text = ROUTE_TIER_TEXT.get(row.install_route, row.install_route)
    matrix_row, matrix_error = _matrix_row_for(row)
    citations = (CATALOG_CITATION, MATRIX_CITATION)

    if row.canonical_board_target == "avalon-nano3s" and not row.executable_lane:
        return CompatVerdict(
            model_key=model_key, route_row=row, matrix_row=matrix_row,
            state="refused", route_tier_text=tier_text,
            reasons=("This Nano 3S catalog entry has no executable install route.",),
            citations=citations,
            next_action="Inspect the starting firmware and recovery evidence for this route.",
        )
    if matrix_error:
        return CompatVerdict(
            model_key=model_key,
            route_row=row,
            matrix_row=None,
            state="refused",
            route_tier_text=tier_text,
            reasons=(matrix_error,),
            citations=citations,
            next_action="regenerate the hardware-enablement matrix "
            "(scripts/export_install_matrix.ps1) before installing",
        )
    assert matrix_row is not None  # for the type checker; error path returned

    if row.blocked_reason:
        return CompatVerdict(
            model_key=model_key,
            route_row=row,
            matrix_row=matrix_row,
            state="refused",
            route_tier_text=tier_text,
            reasons=(
                f"release-train lane blocked (route {row.install_route}): "
                f"{row.blocked_reason}",
            ),
            citations=citations,
            next_action="watch the campaign ledger for this lane's adjudication",
        )

    return _channel_verdict(row, matrix_row, model_key, source, tier_text, citations, accept_risk)


def _channel_verdict(row, matrix_row, model_key, source, tier_text, citations, accept_risk):
    verdict = _route_verdict(row, matrix_row, model_key, source, tier_text, citations, accept_risk)
    if row.admission_ring in {"Unsupported", "Experimental", "Lab preview"} and (verdict.allowed or verdict.risk_warning):
        return _risk_gated_verdict(
            model_key=model_key, route_row=row, matrix_row=matrix_row, tier_text=tier_text,
            reason=f"The {row.board_target} {row.install_route} route has {row.admission_ring} release maturity. "
                   + " ".join(verdict.reasons),
            citations=citations, acknowledged_state=verdict.acknowledged_state or verdict.state,
            next_action=verdict.next_action, tier="lab_only", accept_risk=accept_risk,
        )
    return verdict


def _route_verdict(row, matrix_row, model_key, source, tier_text, citations, accept_risk):
    if row.install_route == "first_install_and_self_update":
        if not (matrix_row.install_authorized and matrix_row.public_beta_install):
            return _risk_gated_verdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                tier_text=tier_text,
                reason=(
                    "train route says first_install_and_self_update but the "
                    f"enablement matrix has not promoted {row.canonical_board_target} "
                    "to a public-beta install target "
                    f"(install_authorization={matrix_row.install_authorization}, "
                    f"public_beta_install={str(matrix_row.public_beta_install).lower()})"
                ),
                citations=citations,
                acknowledged_state=(
                    "self_update_allowed" if source == "dcentos" else "install_allowed"
                ),
                next_action="dcent install <ip> --image <local capsule> --accept-risk",
                tier=(
                    matrix_row.install_authorization
                    if matrix_row.install_authorization in ("denied", "lab_only")
                    else "lab_only"
                ),
                accept_risk=accept_risk,
            )
        if source == "dcentos":
            return CompatVerdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                state="self_update_allowed",
                route_tier_text=tier_text,
                reasons=(
                    "public-beta board with a DCENT_OS source: planned as an "
                    "in-place self-update",
                ),
                citations=citations,
                next_action="dcent install <ip> --image <local capsule>",
            )
        return CompatVerdict(
            model_key=model_key,
            route_row=row,
            matrix_row=matrix_row,
            state="install_allowed",
            route_tier_text=tier_text,
            reasons=(
                "public-beta first install admitted by both surfaces "
                f"(ring={row.admission_ring}, "
                f"install_authorization={matrix_row.install_authorization})",
            ),
            citations=citations,
            next_action="dcent install <ip> --image <local capsule>",
        )

    if row.install_route == "self_update_only":
        if (
            source == "dcentos"
            and not matrix_row.persistent_update_allowed
            and matrix_row.artifact_kind == "sysupgrade"
        ):
            return _risk_gated_verdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                tier_text=tier_text,
                reason=(
                    "DCENT_OS source on a self-update-only board whose persistent "
                    "self-update is not yet a public-beta lane "
                    f"(install_authorization={matrix_row.install_authorization}, "
                    f"update_maturity={matrix_row.update_maturity}, "
                    f"persistent_update_allowed=false for {row.canonical_board_target})"
                ),
                citations=citations,
                acknowledged_state="self_update_allowed",
                next_action=(
                    "dcent install <ip> --image <local self-update set> --accept-risk"
                ),
                surface="self_update",
                accept_risk=accept_risk,
            )
        if source == "dcentos" and matrix_row.persistent_update_allowed:
            return CompatVerdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                state="self_update_allowed",
                route_tier_text=tier_text,
                reasons=(
                    "DCENT_OS source on a self-update-only board: persistent "
                    "self-update is admitted "
                    f"(persistent_update_allowed=true for {row.canonical_board_target})",
                ),
                citations=citations,
                next_action="dcent install <ip> --image <local self-update set>",
            )
        reason = (
            "first install onto this board is NOT admitted: the BoardDesc "
            f"install ring for {row.canonical_board_target} is {row.admission_ring} "
            "and the train route is self_update_only — the artifact set for "
            "this board is a DCENT_OS-source self-update, never a "
            "first-install capsule"
        )
        if source != "dcentos":
            reason += (
                "; if this miner already runs DCENT_OS, pass --source dcentos "
                "to plan the self-update route"
            )
        else:
            reason += (
                "; the enablement matrix does not admit persistent updates "
                f"for this board (persistent_update_allowed="
                f"{str(matrix_row.persistent_update_allowed).lower()})"
            )
        return CompatVerdict(
            model_key=model_key,
            route_row=row,
            matrix_row=matrix_row,
            state="refused",
            route_tier_text=tier_text,
            reasons=(reason,),
            citations=citations,
            next_action="wait for this board's first-install adjudication",
        )

    if row.install_route == "sd_trial_boot_only":
        if (
            not matrix_row.external_media_write_allowed
            and matrix_row.external_media_mode != "none"
            and matrix_row.external_media_maturity != "not_implemented"
        ):
            return _risk_gated_verdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                tier_text=tier_text,
                reason=(
                    "the release train plans an SD boot-trial for this board "
                    f"(ring={row.admission_ring}, zero NAND writes) and the media "
                    "lane exists, but the hardware-enablement matrix has not "
                    "admitted it (external_media_authorization="
                    f"{matrix_row.external_media_authorization}, "
                    f"external_media_maturity={matrix_row.external_media_maturity})"
                ),
                citations=citations,
                acknowledged_state="sd_media_allowed",
                next_action="dcent sdcard guide  # then write the trial media",
                surface="external_media",
                accept_risk=accept_risk,
            )
        if (
            matrix_row.external_media_write_allowed
            and matrix_row.external_media_authorization in ("public_beta", "lab_only")
        ):
            return CompatVerdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                state="sd_media_allowed",
                route_tier_text=tier_text,
                reasons=(
                    "SD boot-trial media admitted by the enablement matrix "
                    f"(external_media_authorization="
                    f"{matrix_row.external_media_authorization}); zero NAND "
                    "writes — boot trial only, experimental acknowledgment "
                    "required",
                ),
                citations=citations,
                next_action="dcent sdcard guide  # then write the trial media",
            )
        return CompatVerdict(
            model_key=model_key,
            route_row=row,
            matrix_row=matrix_row,
            state="sd_media_pending_matrix",
            route_tier_text=tier_text,
            reasons=(
                "the release train PLANS an SD boot-trial for this board "
                f"(ring={row.admission_ring}, zero NAND writes) but the "
                "hardware-enablement matrix has not yet admitted external "
                f"media (external_media_authorization="
                f"{matrix_row.external_media_authorization}, "
                f"external_media_write_allowed="
                f"{str(matrix_row.external_media_write_allowed).lower()}) — "
                "the two surfaces disagree, so the guided flow refuses",
            ),
            citations=citations,
            next_action="SD-trial media opens when the matrix adjudication "
            "lands for this release channel",
        )

    if row.install_route in ("operator_staged", "pending_adjudication"):
        if (
            matrix_row.update_mechanism == "none"
            and matrix_row.external_media_mode == "none"
        ):
            # Capability gap, not a maturity tier: the board has no update
            # mechanism and no media lane (package-only / storage layout
            # unconfirmed). An acknowledgement cannot create a writer.
            return CompatVerdict(
                model_key=model_key,
                route_row=row,
                matrix_row=matrix_row,
                state="refused",
                route_tier_text=tier_text,
                reasons=(
                    f"route {row.install_route} has no install mechanism for "
                    f"{row.canonical_board_target} yet: no update mechanism and "
                    "no boot-media lane exist (package-only; storage, rollback "
                    "and recovery contracts unproven) — there is nothing to "
                    "install, so no risk acknowledgement can open it",
                ),
                citations=citations,
                next_action="bench sessions only (BENCH_RUNBOOK_QUEUE.md)",
            )
        # Maturity tier, not a missing writer claim: the standard pipeline's
        # board detection and its capability/identity/safety gates decide
        # what (if anything) can execute once the risk is acknowledged.
        return _risk_gated_verdict(
            model_key=model_key,
            route_row=row,
            matrix_row=matrix_row,
            tier_text=tier_text,
            reason=(
                f"route {row.install_route} is a lab-preparation lane: it is not "
                "published for tester download and has no public-beta validation"
            ),
            citations=citations,
            acknowledged_state="target_driven",
            next_action="dcent install <ip> --image <local image> --accept-risk --dry-run",
            tier=(
                matrix_row.install_authorization
                if matrix_row.install_authorization in ("denied", "lab_only")
                else "lab_only"
            ),
            accept_risk=accept_risk,
        )

    # anything else (unknown route vocabulary)
    return CompatVerdict(
        model_key=model_key,
        route_row=row,
        matrix_row=matrix_row,
        state="refused",
        route_tier_text=tier_text,
        reasons=(
            f"route {row.install_route} is not a recognised install route "
            "vocabulary for this Toolbox version",
        ),
        citations=citations,
        next_action="update dcent-toolbox",
    )


# ── Image resolution ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ImageResolution:
    """What ``--image <spec>`` resolved to, honestly."""

    spec: str
    #: local_capsule | local_sd_media | model_unpublished | unknown
    kind: str
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    pin_match: str = ""  # "" (unpinned) | "pinned_digest_match" | "pinned_digest_mismatch"
    pin_filename: str = ""
    expected_filename: str = ""
    message: str = ""
    next_action: str = ""

    def to_dict(self) -> dict:
        return {
            "spec": self.spec,
            "kind": self.kind,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "pin_match": self.pin_match,
            "pin_filename": self.pin_filename,
            "expected_filename": self.expected_filename,
            "message": self.message,
            "next_action": self.next_action,
        }


_SD_MEDIA_SUFFIXES = (".img", ".dd", ".iso")
_CAPSULE_SUFFIXES = (".tar", ".tar.gz", ".tgz")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_image(spec: str) -> ImageResolution:
    """Resolve ``--image`` spec: existing local file or known model key."""
    token = (spec or "").strip()
    if not token:
        return ImageResolution(
            spec=token,
            kind="unknown",
            message="--image is empty",
            next_action="pass a local file path or a model key "
            "(`dcent install --image list`)",
        )

    path = Path(token)
    if path.is_file():
        size = path.stat().st_size
        lower = path.name.lower()
        # Match the package loader: tar contents take precedence over an SD suffix.
        if lower.endswith(_SD_MEDIA_SUFFIXES) and not tarfile.is_tarfile(path):
            return ImageResolution(
                spec=token,
                kind="local_sd_media",
                path=str(path),
                sha256=_sha256_file(path),
                size_bytes=size,
                message=(
                    "local SD media image — SD boot-trial flow (zero NAND "
                    "writes); the miner is never contacted by the installer"
                ),
                next_action="dcent sdcard validate + guide for this board family",
            )
        sha = _sha256_file(path)
        pin_note = ""
        pin_match = ""
        pin_filename = ""
        try:
            from dcent_toolbox.core.artifact_catalog import pin_by_filename

            pin = pin_by_filename(path.name)
        except Exception:  # noqa: BLE001 — catalog is optional context
            pin = None
        if pin is not None:
            pin_filename = pin.filename
            pin_match = (
                "pinned_digest_match"
                if pin.sha256 == sha
                else "pinned_digest_mismatch"
            )
            pin_note = (
                f"filename matches the committed pin {pin.filename} "
                f"(sha256 {'MATCHES' if pin_match == 'pinned_digest_match' else 'DOES NOT MATCH'} "
                f"the pinned digest {pin.sha256[:16]}…, source: {pin.source})"
            )
        kind = "local_capsule" if lower.endswith(_CAPSULE_SUFFIXES) else "local_file"
        return ImageResolution(
            spec=token,
            kind=kind,
            path=str(path),
            sha256=sha,
            size_bytes=size,
            pin_match=pin_match,
            pin_filename=pin_filename,
            message=(
                f"local file ({size} bytes, sha256 {sha[:16]}…). "
                + (
                    pin_note
                    or "No committed pin for this filename — inspect it first: "
                    "dcent package inspect <path>"
                )
            ),
            next_action="dcent package inspect <path>  # then install with --dry-run",
        )

    row = route_row_for_model(token)
    if row is not None:
        expected = ""
        try:
            from dcent_toolbox.core.artifact_catalog import pinned_package_for

            pin = pinned_package_for(board_target=row.canonical_board_target)
            if pin is None:
                pin = pinned_package_for(board_target=row.board_target)
            if pin is not None:
                expected = pin.filename
        except Exception:  # noqa: BLE001
            pass
        return ImageResolution(
            spec=token,
            kind="model_unpublished",
            expected_filename=expected,
            message=(
                "image not yet published — beta drop pending. No signed "
                "DCENT_OS image is published for any model yet (Drop 1 "
                "waits on the capsule lane merge + the production Ed25519 "
                "key ceremony). The toolbox will not invent a download URL."
            ),
            next_action=(
                "beta-tester route: obtain the named artifact from D-Central, "
                "then `dcent install <ip> --image <path>`"
                if not expected
                else f"beta-tester route: obtain {expected} from D-Central, "
                "then `dcent install <ip> --image <path>`"
            ),
        )

    return ImageResolution(
        spec=token,
        kind="unknown",
        message=(
            f"{token!r} is neither an existing file nor a known model key"
        ),
        next_action="run `dcent install --image list` to see known model keys",
    )


# ── Guided plan ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class GuidedStep:
    number: int
    title: str
    detail: str
    status: str  # ok | ready | todo | warn | blocked

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "title": self.title,
            "detail": self.detail,
            "status": self.status,
        }


@dataclass(frozen=True)
class GuidedInstallPlan:
    """The whole guided flow as data; renderers turn it into lines or JSON."""

    image_spec: str
    ip: str
    source_firmware: str
    compat: CompatVerdict
    image: ImageResolution
    steps: tuple[GuidedStep, ...] = ()
    execute_command: str = ""
    verify_command: str = ""
    fund_line: str = FUND_LINE
    donation_posture: str = DONATION_POSTURE
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "image_spec": self.image_spec,
            "ip": self.ip,
            "source_firmware": self.source_firmware,
            "compat": self.compat.to_dict(),
            "image": self.image.to_dict(),
            "steps": [step.to_dict() for step in self.steps],
            "execute_command": self.execute_command,
            "verify_command": self.verify_command,
            "fund_line": self.fund_line,
            "donation_posture": self.donation_posture,
            "notes": list(self.notes),
        }

    def render_lines(self) -> list[str]:
        route_row = self.compat.route_row
        lines = [
            "DCENT_OS guided install",
            "",
        ]
        if route_row is not None:
            lines += [
                f"Model: {route_row.display_name} ({route_row.train_name})",
                f"Board target: {route_row.canonical_board_target}",
                f"Install route: {route_row.install_route}",
                f"Admission ring: {route_row.admission_ring}",
                f"Route tier (verbatim): {self.compat.route_tier_text}",
                f"Channel: {route_row.channel}",
                "",
            ]
        marks = {"ok": "✓", "ready": "✓", "warn": "!", "todo": "·", "blocked": "✗"}
        for step in self.steps:
            lines.append(
                f" {marks.get(step.status, '·')} {step.number}. {step.title} — {step.detail}"
            )
        if not self.compat.allowed:
            for reason in self.compat.reasons:
                lines += ["", f"Reason: {reason}"]
        for citation in self.compat.citations:
            lines.append(f"Citation: {citation}")
        if self.compat.next_action:
            lines += ["", f"Next: {self.compat.next_action}"]
        if self.execute_command:
            lines += [
                "",
                "Execute (plan first, then confirm):",
                f"  {self.execute_command} --dry-run",
                f"  {self.execute_command} --yes   # destructive step",
            ]
        if self.verify_command:
            lines += ["", f"Verify: {self.verify_command}"]
        for note in self.notes:
            lines += ["", note]
        lines += [
            "",
            self.donation_posture,
            self.fund_line,
        ]
        return lines


def _board_key_for_pin(filename: str) -> str:
    """Board identity for a local artifact from the committed pin catalog."""
    try:
        from dcent_toolbox.core.artifact_catalog import pin_by_filename

        pin = pin_by_filename(Path(filename).name)
    except Exception:  # noqa: BLE001 — pin context is optional
        return ""
    if pin is None or not pin.board_targets:
        return ""
    board = pin.board_targets[0]
    return BOARD_ALIASES.get(board, board)


def compat_verdict_for_image(image: ImageResolution, source_firmware: str = "", *,
                             release_pubkey: Path | None = None, release_version: str = "",
                             accept_risk: bool = False) -> CompatVerdict:
    """Compat verdict for a LOCAL image: pin-driven, else target-driven.

    A local capsule whose filename matches a committed pin carries the pin's
    board identity, so the full catalog x matrix gate applies. A local file
    with no pin has no pre-contact board identity: the honest verdict is
    ``target_driven`` — the standard pipeline's fingerprinting decides at
    preflight (every standard gate stays in force), and the guided gate says
    so instead of pretending to know the pairing.
    """
    if image.kind == "local_sd_media":
        # The sidecar selects a parser only. Exact independent image validation
        # and generated policy remain the authorities for admitting that parser's result.
        from dcent_toolbox.core.bm1391_sd_media import TARGETS, validate_bm1391_image

        sidecar = Path(image.path + ".manifest.json")
        try:
            if sidecar.is_symlink() or not sidecar.is_file() or sidecar.stat().st_size > 1024**2:
                raise ValueError("bounded regular manifest required")
            with sidecar.open("rb") as stream:
                hint = json.loads(stream.read(1024**2 + 1))
            target = hint.get("board_target") if isinstance(hint, dict) else None
        except (OSError, ValueError):
            target = None
        if target in ("am2-t17e", "am2-s17e"):
            verdict = compat_verdict(target, source_firmware, accept_risk=accept_risk)
            try:
                if release_pubkey is None or not release_version:
                    raise ValueError("BM1396 SD verification requires an explicitly trusted release key and expected version")
                from dcent_toolbox.core.bm1396_sd_media import validate_bm1396_image
                media = validate_bm1396_image(Path(image.path), target, version=release_version,
                    channel="beta", pubkey=release_pubkey)
                if media["image_sha256"] != image.sha256:
                    raise ValueError("selected BM1396 image changed during verification")
            except (ValueError, OSError) as error:
                return replace(verdict, state="refused", reasons=(str(error),),
                    next_action=f"dcent sdcard bm1396 inspect --board-target {target} --image IMAGE --pubkey TRUSTED_PEM --version VERSION")
            # Exact media verification does not replace the generated install policy.
            return verdict
        if target in TARGETS:
            verdict = compat_verdict(target, source_firmware, accept_risk=accept_risk)
            if not verdict.allowed:
                return verdict
            try:
                media = validate_bm1391_image(Path(image.path), target)
                if media.get("qualified_full_candidate") is not True:
                    raise ValueError("BM1391 requires qualified_full_candidate=true")
                if media["image_sha256"] != image.sha256:
                    raise ValueError("selected image changed during validation")
            except (OSError, ValueError) as error:
                return replace(verdict, state="refused", reasons=(str(error),),
                               next_action="Select the exact reviewed full BM1391 image and original manifest.")
            return verdict
    if image.kind in ("local_capsule", "local_file"):
        if image.pin_match == "pinned_digest_mismatch":
            return CompatVerdict(
                model_key=image.spec,
                route_row=None,
                matrix_row=None,
                state="refused",
                route_tier_text="",
                reasons=(
                    f"filename matches committed pin {image.pin_filename} but "
                    f"the file's sha256 does NOT match the pinned digest — "
                    "this is not the pinned artifact (note: the 2026-06-17 "
                    "beta pins are the historical set; the current republish "
                    "is pending), refusing the guided hand-off",
                ),
                citations=("core/artifact_catalog.py PINNED_PACKAGES",),
                next_action="dcent package inspect <path>  # verify what you have",
            )
        board_key = _board_key_for_pin(image.path)
        if board_key:
            rows = route_rows_for_board(board_key)
            if rows:
                return compat_verdict(
                    rows[0].train_name, source_firmware, accept_risk=accept_risk
                )
        return CompatVerdict(
            model_key=image.spec,
            route_row=None,
            matrix_row=None,
            state="target_driven",
            route_tier_text="",
            reasons=(
                "local artifact with no committed pin: no pre-contact board "
                "identity, so the guided gate cannot pre-verify the pairing — "
                "the standard pipeline's board detection decides at preflight "
                "(inspect it first: dcent package inspect <path>)",
            ),
            citations=(MATRIX_CITATION,),
            next_action="dcent package inspect <path>  # then --dry-run",
        )
    # SD media / model keys / unknown: the model-key gate applies.
    return compat_verdict(image.spec, source_firmware, accept_risk=accept_risk)


def build_guided_plan(
    image_spec: str,
    *,
    ip: str = "",
    source_firmware: str = "",
    accept_risk: bool = False,
    compat_override: Optional[CompatVerdict] = None,
) -> GuidedInstallPlan:
    """Compose the guided flow. Local-only: contacts nothing, writes nothing.

    ``accept_risk`` acknowledges a maturity-tier warning (``--accept-risk``);
    ``compat_override`` lets the CLI rebuild the plan from a verdict the
    operator acknowledged at the interactive prompt.
    """
    image = resolve_image(image_spec)
    compat = compat_override or compat_verdict_for_image(
        image, source_firmware, accept_risk=accept_risk
    )
    route_row = compat.route_row
    if route_row is not None and route_row.canonical_board_target in {"am1-s15", "am1-t15"}:
        from dcent_toolbox.core.install_ux import sd_card_instructions

        target = route_row.canonical_board_target
        steps = [GuidedStep(1, "Exact SD route", f"{route_row.display_name}: {target}; removable SD boot only.", "ok"),
                 GuidedStep(2, "Media gate", "; ".join(compat.reasons), "ok" if compat.allowed else "blocked")]
        if compat.allowed:
            for number, detail in enumerate(sd_card_instructions(target), 3):
                steps.append(GuidedStep(number, "SD preparation and boot", detail, "todo"))
        return GuidedInstallPlan(image_spec=image_spec, ip=ip, source_firmware=source_firmware,
                                 compat=compat, image=image, steps=tuple(steps), notes=(
                                     "This plan contacts no miner and writes no device. Select the image and SD device in the SD-card wizard.",
                                     "Local qualification binds the full image bytes; physical boot and mining validation remain pending.",
                                     "Use the held reviewed candidate; no release download or release signature is implied.",
                                 ))
    steps: list[GuidedStep] = []

    # 1. Identify
    if route_row is None and compat.state == "target_driven":
        steps.append(
            GuidedStep(
                number=1,
                title="Identify the miner",
                detail=(
                    "board identity is decided at preflight by the standard "
                    "pipeline's fingerprinting (local artifact, no pin)"
                ),
                status="todo",
            )
        )
    elif route_row is None:
        steps.append(
            GuidedStep(
                number=1,
                title="Identify the miner",
                detail="model key not recognized — no route could be selected",
                status="blocked",
            )
        )
    else:
        steps.append(
            GuidedStep(
                number=1,
                title="Identify the miner",
                detail=(
                    f"{route_row.display_name}, board target "
                    f"{route_row.canonical_board_target}, route "
                    f"{route_row.install_route} (ring {route_row.admission_ring})"
                ),
                status="ok",
            )
        )

    # 2. Compatibility gate
    gate_detail = "; ".join(compat.reasons) or "no reasons recorded"
    gate_status = (
        "warn"
        if compat.state in ("target_driven", "risk_ack_required")
        or (compat.risk_warning is not None and compat.risk_warning.acknowledged)
        else ("ok" if compat.allowed else "blocked")
    )
    steps.append(
        GuidedStep(
            number=2,
            title="Compatibility gate",
            detail=gate_detail,
            status=gate_status,
        )
    )

    # 3. Image
    if image.kind == "model_unpublished":
        img_status = "todo"
    elif image.kind in ("local_capsule", "local_sd_media", "local_file"):
        img_status = "ok"
    else:
        img_status = "blocked"
    steps.append(
        GuidedStep(
            number=3,
            title="Firmware image",
            detail=image.message or "no image information",
            status=img_status,
        )
    )

    # 4. Preflight (owned by the standard pipeline; described here)
    preflight_detail = (
        "the standard install pipeline checks reachability, SSH host "
        "identity against your known_hosts (a changed key STOPS the install "
        "and prints both fingerprints), hardware identity gates (dsPIC "
        "fw=0x86 refused, hashboard EEPROM preamble), retired-unit and "
        "evidence-gap refusals"
    )
    steps.append(
        GuidedStep(
            number=4,
            title="Preflight",
            detail=preflight_detail,
            status="todo",
        )
    )

    # 5. Execute / 6. Verify
    execute_command = ""
    verify_command = ""
    notes: list[str] = []
    target_ip = ip or "<ip>"
    if compat.state == "install_allowed" and image.kind in (
        "local_capsule",
        "local_file",
    ):
        execute_command = f"dcent install {target_ip} -f {image.path}"
        verify_command = f"dcent verify {target_ip} && dcent doctor {target_ip}"
        steps.append(
            GuidedStep(
                number=5,
                title="Execute",
                detail=(
                    "guided flow hands off to the standard install pipeline "
                    "with the resolved local image (every existing gate "
                    "stays in force)"
                ),
                status="ready",
            )
        )
    elif compat.state == "self_update_allowed" and image.kind in (
        "local_capsule",
        "local_file",
    ):
        execute_command = f"dcent install {target_ip} -f {image.path} --source dcentos"
        verify_command = f"dcent verify {target_ip} && dcent doctor {target_ip}"
        steps.append(
            GuidedStep(
                number=5,
                title="Execute (self-update)",
                detail=(
                    "DCENT_OS-source self-update through the standard "
                    "pipeline with the resolved local image"
                ),
                status="ready",
            )
        )
    elif compat.state == "target_driven" and image.kind in (
        "local_capsule",
        "local_file",
    ):
        execute_command = f"dcent install {target_ip} -f {image.path}"
        verify_command = f"dcent verify {target_ip} && dcent doctor {target_ip}"
        steps.append(
            GuidedStep(
                number=5,
                title="Execute",
                detail=(
                    "guided gate defers to the standard pipeline: its "
                    "fingerprinting detects the board and its gates decide "
                    "the pairing with the resolved local image"
                ),
                status="ready",
            )
        )
    elif compat.state == "sd_media_allowed" or (
        compat.state == "sd_media_pending_matrix" and image.kind == "local_sd_media"
    ):
        steps.append(
            GuidedStep(
                number=5,
                title="SD boot-trial media",
                detail=(
                    "no miner contact: prepare the SD media locally "
                    "(dcent sdcard), insert it, and boot the miner from SD — "
                    "zero NAND writes; see `dcent sdcard guide`"
                ),
                status="todo",
            )
        )
        notes.append(
            "SD boot trial: the firmware runs from the card; nothing on the "
            "miner's NAND changes. Remove the card to return to the "
            "installed firmware."
        )
    elif compat.state == "risk_ack_required":
        warning = compat.risk_warning
        steps.append(
            GuidedStep(
                number=5,
                title="Acknowledge risk",
                detail=(
                    f"{warning.tier_label if warning else 'Preview'} tier — review the "
                    f"warning, then re-run with {ACCEPT_RISK_FLAG} (or answer 'yes' "
                    "at the prompt) to continue"
                ),
                status="todo",
            )
        )
    elif compat.allowed and image.kind in ("model_unpublished", "unknown"):
        steps.append(
            GuidedStep(
                number=5,
                title="Execute",
                detail=(
                    "pairing admitted, waiting on the firmware image — "
                    "obtain the named artifact (beta-tester route), then "
                    "re-run with --image <path>"
                ),
                status="todo",
            )
        )
    else:
        reason_head = compat.reasons[0] if compat.reasons else "pairing refused"
        steps.append(
            GuidedStep(
                number=5,
                title="Execute",
                detail=f"blocked — {reason_head}",
                status="blocked",
            )
        )

    if compat.allowed or compat.state == "sd_media_pending_matrix":
        steps.append(
            GuidedStep(
                number=6,
                title="Verify",
                detail=(
                    "post-install verification uses the proof ladder: "
                    "management_reachable_only is NOT install proof — check "
                    "the version/board fields, then mining health "
                    "(dcent verify / dcent doctor / dcent verify-mining)"
                ),
                status="todo",
            )
        )
        verify_command = verify_command or f"dcent verify {target_ip}"

    if (source_firmware.strip().lower() != "dcentos" and route_row
            and route_row.canonical_board_target in {
                "am3-s21", "am3-s21pro", "am3-s19k", "am3-s19jpro-aml", "am3-s19jproplus",
            } and image.kind != "local_sd_media"):
        from dcent_toolbox.core.installer import amlogic_recovery_steps
        notes.extend(step.replace("<ip>", target_ip) for step in amlogic_recovery_steps())

    if compat.risk_warning is not None:
        notes.extend(compat.risk_warning.render_lines())
        if compat.risk_warning.acknowledged and execute_command:
            # Carry the acknowledgement into the standard pipeline so its own
            # planner-level maturity gate does not stop the same install again.
            execute_command += f" {ACCEPT_RISK_FLAG}"

    if image.kind == "model_unpublished":
        notes.append(
            "Auto-fetch is designed but deliberately not live: when Drop 1 "
            "publishes signed images, this flow will fetch only the "
            "catalog-pinned HTTPS URL and verify the Ed25519 signature "
            "before install. Today it refuses instead of guessing."
        )

    return GuidedInstallPlan(
        image_spec=image_spec,
        ip=ip,
        source_firmware=source_firmware,
        compat=compat,
        image=image,
        steps=tuple(steps),
        execute_command=execute_command,
        verify_command=verify_command,
        notes=tuple(notes),
    )


# ── Guide route-table rendering (single source for docs + tests) ─────────────

_ROUTE_TABLE_MARKER_START = "<!-- dcent:route-table:start -->"
_ROUTE_TABLE_MARKER_END = "<!-- dcent:route-table:end -->"


def _cell(text: str) -> str:
    """Make text safe for a markdown table cell."""
    return (text or "").replace("|", "\\|").replace("\n", " ")


#: Preferred friendly key per train target (used by table rendering + listing).
FRIENDLY_KEY_BY_TRAIN: dict[str, str] = {
    "s9": "s9",
    "am2-s19jpro": "s19j-pro",
    "am3-s19kpro": "s19k-pro",
    "am3-s19xp": "s19xp",
    "am3-s19jxp": "s19jxp",
    "am2-s19pro": "s19-pro",
    "s17-s17pro": "s17",
    "s17plus": "s17-plus",
    "t17": "t17",
    "t17plus": "t17-plus",
}


def render_route_table_md(train_names: tuple[str, ...]) -> str:
    """Render the honest per-model route table for the quickstart guides.

    Generated from the SAME catalog + matrix the compat gate reads, so the
    guides cannot drift from the admission data. The guide drift test
    regenerates this block and asserts byte equality.
    """
    try:
        _, rows = load_route_catalog()
    except RouteCatalogError as exc:
        return f"_route catalog unavailable: {exc}_"
    by_name = {row.train_name: row for row in rows}
    lines = [
        "| Model | Board target | Train route | Ring | Install tier | Ext. media tier | Honest state |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in train_names:
        row = by_name.get(name)
        if row is None:
            lines.append(f"| {name} | — | (not in train) | — | — | — | unknown |")
            continue
        matrix_row, _err = _matrix_row_for(row)
        if matrix_row is None:
            install_col = "no row (fail closed)"
            media_col = "no row"
        else:
            install_col = tier_label(matrix_row.install_authorization)
            if matrix_row.public_beta_install:
                install_col += " + first install"
            if matrix_row.persistent_update_allowed:
                install_col += " + persistent update"
            media_col = (
                tier_label(matrix_row.external_media_authorization)
                if matrix_row.external_media_mode != "none"
                else "none"
            )
        verdict = compat_verdict(FRIENDLY_KEY_BY_TRAIN.get(name, name))
        state_text = {
            "install_allowed": "install admitted (beta)",
            "self_update_allowed": "self-update only (DCENT_OS source)",
            "sd_media_allowed": "SD boot-trial media admitted",
            "sd_media_pending_matrix": "SD trial planned; matrix admission pending",
            "catalog_error": "catalog error",
        }.get(verdict.state)
        if verdict.state == "risk_ack_required" and verdict.risk_warning is not None:
            unlocked = {
                "install_allowed": "install",
                "self_update_allowed": "self-update (DCENT_OS source)",
                "sd_media_allowed": "SD boot-trial media",
                "target_driven": "standard-pipeline install",
            }.get(verdict.acknowledged_state, "install")
            state_text = (
                f"{verdict.risk_warning.tier_label}: {unlocked} with warning + "
                "--accept-risk"
            )
        if state_text is None:
            reason = verdict.reasons[0] if verdict.reasons else "see compatibility gate"
            first_sentence = reason.split(". ")[0].rstrip(".")
            if len(first_sentence) > 110:
                cut = first_sentence[:110].rsplit(" ", 1)[0]
                first_sentence = cut + "…"
            state_text = "refused — " + first_sentence
        lines.append(
            f"| {_cell(row.display_name)} | {_cell(row.canonical_board_target)} | "
            f"{_cell(row.install_route)} | {_cell(row.admission_ring)} | "
            f"{_cell(install_col)} | {_cell(media_col)} | {_cell(state_text)} |"
        )
    return "\n".join(lines)


def route_table_markers() -> tuple[str, str]:
    return _ROUTE_TABLE_MARKER_START, _ROUTE_TABLE_MARKER_END


def known_models_listing() -> str:
    """The `--image list` payload: known model keys with honest route states."""
    try:
        _, rows = load_route_catalog()
    except RouteCatalogError as exc:
        return f"install-route catalog unavailable: {exc}"
    out: list[str] = [
        "Known model keys for --image (route states are live from the "
        "catalog + enablement matrix):",
    ]
    for row in sorted(rows, key=lambda r: FRIENDLY_KEY_BY_TRAIN.get(r.train_name, r.train_name)):
        key = FRIENDLY_KEY_BY_TRAIN.get(row.train_name, row.train_name)
        verdict = compat_verdict(key)
        out.append(
            f"{key:12s} {row.display_name:44s} route={row.install_route:30s} "
            f"state={verdict.state}"
        )
    out.append(
        "\nNo model has a published signed image yet — Drop 1 pending the "
        "key ceremony. Use `--image <local file>` for a beta-tester install."
    )
    return "\n".join(out)


def inject_route_table(guide_text: str, train_names: tuple[str, ...]) -> str:
    """Replace the marked route-table block in a guide with a fresh render."""
    table = render_route_table_md(train_names)
    pattern = re.compile(
        re.escape(_ROUTE_TABLE_MARKER_START)
        + r".*?"
        + re.escape(_ROUTE_TABLE_MARKER_END),
        re.S,
    )
    block = f"{_ROUTE_TABLE_MARKER_START}\n{table}\n{_ROUTE_TABLE_MARKER_END}"
    if pattern.search(guide_text):
        return pattern.sub(block, guide_text, count=1)
    return guide_text + "\n\n" + block + "\n"


# ── CLI entry (called from cli/commands/install.py) ─────────────────────────


def _guided_prompt_allowed(args) -> bool:
    """Prompt only for a real interactive, non-dry-run terminal session."""
    from dcent_toolbox.core.install_risk import stdin_is_interactive

    if getattr(args, "dry_run", False):
        return False
    return stdin_is_interactive()


def handle_image_flag(
    args,
    console,
    fmt: str,
    image_spec: str,
) -> bool:
    """Handle ``--image``. Returns True when the flow is fully handled here.

    Returns False ONLY for the fall-through case: local capsule + admitted
    install/self-update pairing — the caller then continues into the standard
    pipeline with ``args.firmware`` set to the resolved local path (every
    standard gate, --dry-run posture and --yes authority remains in force).
    """
    spec = image_spec.strip()
    if spec.lower() == "list":
        text = known_models_listing()
        if fmt == "json":
            print(json.dumps({"models": text.splitlines()}, indent=2))
        else:
            console.print(text)
        return True

    source = ""
    raw_source = getattr(args, "source", "auto")
    if isinstance(raw_source, str) and raw_source not in ("", "auto"):
        source = raw_source
    ip = ""
    targets = getattr(args, "targets", None) or []
    if isinstance(targets, (list, tuple)) and targets:
        ip = str(targets[0])

    accept_risk = bool(getattr(args, "accept_risk", False))
    plan = build_guided_plan(spec, ip=ip, source_firmware=source, accept_risk=accept_risk)

    # Warn + acknowledge (operator policy 2026-10-06). Machine-readable output
    # never prompts; a table session on a TTY may acknowledge interactively.
    if plan.compat.state == "risk_ack_required" and fmt not in ("json", "csv"):
        acknowledged = resolve_acknowledgement(
            plan.compat.risk_warning,
            accept_risk=False,
            interactive=_guided_prompt_allowed(args),
            prompt=getattr(console, "input", None),
            emit=lambda line: console.print(line),
        )
        if acknowledged.acknowledged:
            plan = build_guided_plan(
                spec,
                ip=ip,
                source_firmware=source,
                compat_override=plan.compat.acknowledge_risk(ACK_METHOD_PROMPT),
            )
            setattr(args, "accept_risk", True)

    fall_through = (
        plan.compat.state in ("install_allowed", "self_update_allowed", "target_driven")
        and plan.image.kind in ("local_capsule", "local_file")
        and plan.image.path
    )

    if fmt == "json":
        payload = plan.to_dict()
        payload["fall_through_to_standard_pipeline"] = fall_through
        payload["risk_warning"] = payload["compat"]["risk_warning"]
        payload["risk_acknowledged"] = payload["compat"]["risk_acknowledged"]
        print(json.dumps(payload, indent=2))
    else:
        for line in plan.render_lines():
            console.print(line)
        if fall_through:
            console.print(
                "\n[dim]Continuing into the standard install pipeline with the "
                "resolved local image — its plan, gates and --yes authority "
                "apply from here.[/dim]"
            )

    if fall_through:
        # Hand the resolved local image to the battle-tested pipeline.
        setattr(args, "firmware", plan.image.path)
        setattr(args, "image", None)
        return False
    return True
