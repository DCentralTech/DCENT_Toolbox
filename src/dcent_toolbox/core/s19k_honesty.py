# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S19k Pro P0 honesty UX contract (Lead-locked 2026-08-11;
Lead GO 2026-08-12 Track1 → tryable_beta).

The August 29 and September 1 Track-1 trials each recorded one pool ACK.
Each trial captured the same accepted share on both UARTs. The path
attributed to the submission differed between trials. See
``S19K_TRACK1_POOL_EVIDENCE`` for the exact fixture scope.

Single source of truth for customer-facing dual-track labels and locked
flags on doctor / install / assess surfaces. The stock persistent route is
an evidence-gap signpost with no install method; this module MUST NOT render
it as ``stock_go`` or customer-supported.

Tracks (additive — does not rename existing route ids):
  Track1 Braiins SSH tmp trial  → ``braiinsos-amlogic-s19k-runtime``
                                  alias ``braiins-ssh-tmp``
                                  ``route_status=tryable_beta``
                                  (Lead GO 2026-08-12; was lab_tmp)
  Track2 Stock Bitmain first    → ``amlogic-s19k-stock-rootfs_window_lab``
                                  alias ``stock-bitmain-first-install``
                                  ``route_status=planner`` (never stock_go)

Locked flags (both tracks today):
  customer_writable=false
  flash_allowed=false
  mining_claimed=false

Board family coarse vocabulary for doctor footer branching:
  aml | cv | xil | unknown

Identity (never teach ``dcentrald.toml [platform]``):
  /etc/dcentos/board_target  +  package target am3-s19k

BHB SKU honesty (un-fuse dangerous BHB56xx / S19k=S21 language):
  S19k Pro = BM1366 NoPic
  Evidence profiles: held lab unit = 3x BHB56902 at 1/2/3;
                     live lab unit = 2x BHB56903 at 2/3
  A board-name token alone is never physical identity authority.
  Refuse: BHB68603 (and other BHB686*)
  S21 routes remain separate (BM1368 / BM1370) — do not merge.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence


__all__ = [
    "ROUTE_STATUS_PLANNER",
    "ROUTE_STATUS_LAB_TMP",
    "ROUTE_STATUS_TRYABLE_BETA",
    "ROUTE_STATUS_STOCK_GO",
    "TRACK1_ALIAS",
    "TRACK1_CANONICAL_ROUTE",
    "S19K_TRACK1_POOL_EVIDENCE",
    "TRACK2_ALIAS",
    "TRACK2_CANONICAL_ROUTE",
    "S19K_ROUTE_ALIASES",
    "S19K_BOARD_TARGETS",
    "S19K_OS_CONTRACT",
    "S19K_PACKAGE_TARGET",
    "S19K_ASIC",
    "BHB56_S19K_ALLOWLIST",
    "BHB56_REFUSE_PREFIXES",
    "BHB68603_REFUSE",
    "HELP_DOC_RELPATH",
    "HOST_HELPER_SCRIPT",
    "LAB_ONLY_BANNER",
    "IDENTITY_GUIDANCE",
    "S19kHonestyFlags",
    "is_s19k_board_target",
    "is_s19k_model_token",
    "coarse_board_family",
    "resolve_s19k_route_alias",
    "canonical_s19k_route_id",
    "classify_bhb56_sku",
    "s19k_honesty_flags",
    "s19k_track_for_firmware",
    "s19k_customer_facing_label",
    "s19k_homer_overlay",
    "s19k_doctor_footer_lines",
    "s19k_help_doc_hint",
    "merge_honesty_into_dict",
    "S19kAmlDcentosInstallPlan",
    "plan_s19k_aml_dcentos_install",
    "resolve_s19k_track1_helper",
    "inspect_s19k_track1_helper",
]


# ── route_status vocabulary (Lead-locked) ───────────────────────────────────
ROUTE_STATUS_PLANNER = "planner"
ROUTE_STATUS_LAB_TMP = "lab_tmp"
ROUTE_STATUS_TRYABLE_BETA = "tryable_beta"
ROUTE_STATUS_STOCK_GO = "stock_go"

TRACK1_ALIAS = "braiins-ssh-tmp"
TRACK1_CANONICAL_ROUTE = "braiinsos-amlogic-s19k-runtime"
S19K_TRACK1_POOL_EVIDENCE = (
    "On the two-board BHB56903 S19k Pro fixture, DCENT_OS attributed one "
    "pool-accepted share to ttyS1 in the 2026-08-29 trial and one to ttyS2 "
    "in the separate 2026-09-01 trial. Both UARTs captured the valid share "
    "frame for the same acknowledgment within each trial. Both /tmp trials "
    "ended with checked SafeOff."
)
TRACK2_ALIAS = "stock-bitmain-first-install"
TRACK2_CANONICAL_ROUTE = "amlogic-s19k-stock-rootfs_window_lab"

# Additive aliases only — never rename the canonical route ids.
S19K_ROUTE_ALIASES: dict[str, str] = {
    TRACK1_ALIAS: TRACK1_CANONICAL_ROUTE,
    TRACK2_ALIAS: TRACK2_CANONICAL_ROUTE,
}

S19K_BOARD_TARGETS: frozenset[str] = frozenset(
    {
        "amlogic-s19k",
        "am3-s19k",
        "am3-s19kpro",
        "am3-aml-s19kpro",
        "cv1835-s19kpro",
    }
)

S19K_PACKAGE_TARGET = "am3-s19k"
S19K_ASIC = "BM1366"  # NoPic — NOT S21's BM1368 / BM1370

# Exact hashboard / control-board SKU allowlist for S19k Pro (BM1366 NoPic).
# Do NOT treat the umbrella "BHB56xx" string as proof that S19k == S21.
BHB56_S19K_ALLOWLIST: frozenset[str] = frozenset({"BHB56902", "BHB56903"})

# Refuse prefixes / exact SKUs that must never be silently accepted as S19k.
BHB56_REFUSE_PREFIXES: tuple[str, ...] = ("BHB686",)
BHB68603_REFUSE = "BHB68603"

HELP_DOC_RELPATH = "internal development notes"
HOST_HELPER_SCRIPT = "scripts/dcentrald_s19k_tmp_deploy.sh"

LAB_ONLY_BANNER = "Lab tryable beta — not customer install / not stock"

IDENTITY_GUIDANCE = (
    "Track1 captures a fresh process-independent live identity tuple under "
    "dcentos.s19k-braiins-live-identity/v2. The dcentrald.toml [platform] "
    "board_target and package target are policy inputs, not physical identity. Never stamp or rewrite "
    "/etc/dcentos identity for a /tmp trial."
)


@dataclass(frozen=True)
class S19kHonestyFlags:
    """Locked customer-facing flags for S19k Pro install surfaces."""

    customer_writable: bool
    flash_allowed: bool
    route_status: str
    mining_claimed: bool
    board_family: str  # aml | cv | xil | unknown
    track: str  # "track1_braiins" | "track2_stock" | "unknown"
    track_label: str
    canonical_route_id: str
    route_alias: str
    asic: str
    package_target: str
    customer_facing_label: str
    planner_outcome_note: str
    identity_guidance: str
    help_doc: str
    host_helper_next_steps: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "customer_writable": self.customer_writable,
            "flash_allowed": self.flash_allowed,
            "route_status": self.route_status,
            "mining_claimed": self.mining_claimed,
            "board_family": self.board_family,
            "track": self.track,
            "track_label": self.track_label,
            "canonical_route_id": self.canonical_route_id,
            "route_alias": self.route_alias,
            "asic": self.asic,
            "package_target": self.package_target,
            "customer_facing_label": self.customer_facing_label,
            "planner_outcome_note": self.planner_outcome_note,
            "identity_guidance": self.identity_guidance,
            "help_doc": self.help_doc,
            "host_helper_next_steps": list(self.host_helper_next_steps),
        }


def is_s19k_board_target(board_target: str) -> bool:
    """True when ``board_target`` is an S19k Pro install/diagnostic target."""

    t = (board_target or "").strip().lower()
    if t in S19K_BOARD_TARGETS:
        return True
    # Soft match for package / matrix ids that embed s19k.
    return "s19k" in t and "s19j" not in t


def is_s19k_model_token(model: str) -> bool:
    """True for marketing / model strings that mean S19k Pro."""

    m = (model or "").strip().lower().replace(" ", "").replace("_", "").replace("-", "")
    return "s19k" in m and "s19j" not in m


def coarse_board_family(
    board_family: str = "",
    board_target: str = "",
    *,
    control_board: str = "",
) -> str:
    """Map internal family labels to Lead vocabulary: aml | cv | xil | unknown."""

    hay = " ".join(
        [
            (board_family or "").lower(),
            (board_target or "").lower(),
            (control_board or "").lower(),
        ]
    )
    if any(tok in hay for tok in ("cv1835", "cvitek", "cv-")):
        return "cv"
    if any(tok in hay for tok in ("zynq", "xilinx", "am1-", "am2-", "xil")):
        return "xil"
    if any(tok in hay for tok in ("amlogic", "am3-aml", "am3-s19k", "aml", "a113", "bhb56")):
        return "aml"
    if "beaglebone" in hay or "am3-bb" in hay:
        # Not an S19k native control board; keep unknown for S19k footer branching.
        return "unknown"
    return "unknown"


def resolve_s19k_route_alias(route_id: str) -> str:
    """Map additive S19k aliases to canonical route ids; pass-through otherwise."""

    rid = (route_id or "").strip()
    if not rid:
        return rid
    return S19K_ROUTE_ALIASES.get(rid, rid)


def canonical_s19k_route_id(route_id: str) -> str:
    """Alias for :func:`resolve_s19k_route_alias` (readability at call sites)."""

    return resolve_s19k_route_alias(route_id)


def classify_bhb56_sku(sku: str) -> dict[str, Any]:
    """Allowlist / refuse gate for BHB56xx-family SKU strings.

    Returns a small decision dict. Empty / umbrella ``BHB56xx`` is *not*
    treated as positive S19k identity — operators must present an allowlisted
    BHB5690x SKU. ``BHB68603`` (and any ``BHB686*``) is refused. S21 SKUs are
    out of scope here (callers keep S21 routes separate).
    """

    raw = (sku or "").strip().upper()
    if not raw:
        return {
            "sku": raw,
            "allowed": False,
            "refused": False,
            "reason": "empty SKU — positive BHB5690x identity required for S19k",
            "asic_claim": "",
        }
    # Exact refuse first.
    if raw == BHB68603_REFUSE or raw.startswith("BHB686"):
        return {
            "sku": raw,
            "allowed": False,
            "refused": True,
            "reason": (
                f"{raw} refused for S19k Pro path (BHB686* is not BM1366 NoPic "
                "S19k). Do not fuse with S21 / BHB56xx umbrella language."
            ),
            "asic_claim": "",
        }
    if raw in BHB56_S19K_ALLOWLIST:
        return {
            "sku": raw,
            "allowed": True,
            "refused": False,
            "reason": (
                f"{raw} occurs in one exact S19k evidence profile; SKU-only "
                "is not identity authority and the complete count/address/EEPROM "
                "profile is still required"
            ),
            "asic_claim": S19K_ASIC,
            "identity_authority": False,
        }
    if raw in {"BHB56XX", "BHB56"} or raw.startswith("BHB56"):
        return {
            "sku": raw,
            "allowed": False,
            "refused": False,
            "reason": (
                f"{raw} is an umbrella token, not positive S19k identity. "
                "Require exact held78 BHB56902 or live88 BHB56903 complete profile; do not equate "
                "S19k with S21."
            ),
            "asic_claim": "",
        }
    return {
        "sku": raw,
        "allowed": False,
        "refused": False,
        "reason": f"{raw} is not in the S19k BHB5690x allowlist",
        "asic_claim": "",
    }


def s19k_track_for_firmware(firmware: str = "", route_id: str = "") -> str:
    """Return ``track1_braiins`` / ``track2_stock`` / ``unknown``."""

    rid = resolve_s19k_route_alias(route_id)
    if rid == TRACK1_CANONICAL_ROUTE or TRACK1_ALIAS in (route_id or ""):
        return "track1_braiins"
    if rid == TRACK2_CANONICAL_ROUTE or TRACK2_ALIAS in (route_id or ""):
        return "track2_stock"
    fw = (firmware or "").strip().lower()
    if fw in {"braiinsos", "braiins", "bos", "bos+"}:
        return "track1_braiins"
    if fw in {"stock", "bitmain", "stock-bitmain"}:
        return "track2_stock"
    return "unknown"


def s19k_customer_facing_label(
    *,
    track: str,
    planner_outcome: str = "",
) -> str:
    """Customer-facing label that never reads as stock_go / customer-supported.

    Even when the planner fact says ``planner_outcome="supported"`` for the
    stock rootfs-window lab adapter, customer copy stays lab/planner.
    """

    if track == "track1_braiins":
        return f"{LAB_ONLY_BANNER} · Track1 Braiins SSH tmp (tryable_beta)"
    if track == "track2_stock":
        # Explicit: planner_outcome=supported MUST NOT surface as stock_go.
        note = ""
        if (planner_outcome or "").strip().lower() == "supported":
            note = " · planner_outcome=supported is LAB/planner only (never stock_go)"
        return f"{LAB_ONLY_BANNER} · Track2 Stock Bitmain first-install (planner){note}"
    return f"{LAB_ONLY_BANNER} · S19k Pro dual-track (not customer-ready)"


def _host_helper_next_steps() -> tuple[str, ...]:
    return (
        f"Lab Track1 helper (tryable_beta): {HOST_HELPER_SCRIPT}",
        "Lab tryable beta — not customer install / not stock.",
        "Use host-key SSH (no password dry-run ready path).",
        "Prefer scp -O for OpenSSH compatibility with older dropbear/armhf.",
        "Userspace is armhf; stage dcentrald runtime under /tmp only.",
        "Do not claim mining / admit hashrate — mining_claimed=false.",
        IDENTITY_GUIDANCE,
    )


def s19k_honesty_flags(
    *,
    board_family: str = "",
    board_target: str = "",
    firmware: str = "",
    route_id: str = "",
    planner_outcome: str = "",
    control_board: str = "",
) -> S19kHonestyFlags:
    """Build the locked honesty envelope for doctor/install/assess."""

    coarse = coarse_board_family(
        board_family, board_target, control_board=control_board
    )
    track = s19k_track_for_firmware(firmware, route_id)
    if track == "track1_braiins":
        route_status = ROUTE_STATUS_TRYABLE_BETA
        canonical = TRACK1_CANONICAL_ROUTE
        alias = TRACK1_ALIAS
        track_label = "Track1 · Braiins SSH tmp (lab tryable beta)"
        helper_steps = _host_helper_next_steps()
    elif track == "track2_stock":
        route_status = ROUTE_STATUS_PLANNER  # never stock_go today
        canonical = TRACK2_CANONICAL_ROUTE
        alias = TRACK2_ALIAS
        track_label = "Track2 · Stock Bitmain first-install (planner)"
        helper_steps = (
            "Stock Track2 is planner-only today — flash_allowed=false.",
            "Requires root SSH, restore-verified backup, and lab authorization.",
            "planner_outcome=supported on this route is NOT customer stock_go.",
            IDENTITY_GUIDANCE,
        )
    else:
        route_status = ROUTE_STATUS_PLANNER
        canonical = ""
        alias = ""
        track_label = "S19k Pro · track not yet selected"
        helper_steps = (
            "Detect firmware (Braiins → Track1 tryable_beta; Stock → Track2 planner).",
            IDENTITY_GUIDANCE,
        )

    return S19kHonestyFlags(
        customer_writable=False,
        flash_allowed=False,
        route_status=route_status,
        mining_claimed=False,
        board_family=coarse,
        track=track,
        track_label=track_label,
        canonical_route_id=canonical,
        route_alias=alias,
        asic=S19K_ASIC,
        package_target=S19K_PACKAGE_TARGET,
        customer_facing_label=s19k_customer_facing_label(
            track=track, planner_outcome=planner_outcome
        ),
        planner_outcome_note=(
            "Customer-facing route_status never becomes stock_go for S19k today, "
            "even if planner_outcome reads 'supported' on the stock lab adapter."
        ),
        identity_guidance=IDENTITY_GUIDANCE,
        help_doc=HELP_DOC_RELPATH,
        host_helper_next_steps=helper_steps,
    )


def s19k_homer_overlay(
    board_target: str,
    *,
    firmware: str = "",
    network_reachable: bool = True,
) -> dict[str, Any]:
    """Plain-language Homer overlay for ``dcent install --simple``.

    Must not render as blank "unsupported". Always surfaces lab-only banner,
    locked gates, and dual-track labels.
    """

    flags = s19k_honesty_flags(
        board_target=board_target,
        firmware=firmware or "",
    )
    gates = (
        f"customer_writable={str(flags.customer_writable).lower()}",
        f"flash_allowed={str(flags.flash_allowed).lower()}",
        f"route_status={flags.route_status}",
        f"mining_claimed={str(flags.mining_claimed).lower()}",
        f"board_family={flags.board_family}",
        f"asic={flags.asic} NoPic",
    )
    tracks = (
        f"Track1 ({TRACK1_ALIAS} → {TRACK1_CANONICAL_ROUTE}): "
        f"route_status={ROUTE_STATUS_TRYABLE_BETA}",
        f"Track2 ({TRACK2_ALIAS} → {TRACK2_CANONICAL_ROUTE}): route_status=planner "
        "(never stock_go)",
    )
    if flags.canonical_route_id:
        next_action = (
            f"dcent install <miner-ip> --route {flags.canonical_route_id} --plan"
        )
    else:
        next_action = (
            "Identify firmware (Braiins → Track1 /tmp, stock → Track2 planner). "
            "Do not invent a write."
        )
    return {
        "banner": LAB_ONLY_BANNER,
        "headline": (
            f"Found: Antminer S19k Pro · {flags.board_family or 'aml'} control board. "
            f"{LAB_ONLY_BANNER}."
        ),
        "recommended_method_display": flags.track_label,
        "recommended_confidence": LAB_ONLY_BANNER,
        "gates": gates,
        "tracks": tracks,
        "risk_warning": (
            f"{LAB_ONLY_BANNER}. Persistent flash is not customer-authorized "
            "(flash_allowed=false). Password dry-run is never 'ready' on this "
            "lane. Do not claim mining."
        ),
        "rollback_note": (
            "Keep a restore-verified Amlogic backup and physical recovery plan. "
            "Track1 stages under /tmp only."
        ),
        "next_action": next_action,
        "identity_guidance": IDENTITY_GUIDANCE,
        "honesty": flags.to_dict(),
        # Homer step 9 must NOT say "You are mining" for S19k.
        "terminal_step_title": "Lab stop — not mining-claimed",
        "terminal_step_detail": (
            "Stop here. mining_claimed=false until a separate admit path is "
            "Lead-authorized. This is inspection / lab staging only."
        ),
    }


def s19k_doctor_footer_lines(
    *,
    target_ip: str,
    board_family: str = "",
    board_target: str = "",
    firmware: str = "",
    control_board: str = "",
) -> list[str]:
    """Ordered doctor footer lines: board_family FIRST, then track advice.

    Branches AML vs CV vs XIL. Braiins → Track1 helper. Never password
    dry-run ready. Never mining admit.
    """

    flags = s19k_honesty_flags(
        board_family=board_family,
        board_target=board_target,
        firmware=firmware,
        control_board=control_board,
    )
    lines: list[str] = [
        f"# S19k honesty: board_family={flags.board_family} "
        f"(customer_writable=false flash_allowed=false "
        f"route_status={flags.route_status} mining_claimed=false)",
        f"# {flags.customer_facing_label}",
    ]

    if flags.board_family == "aml":
        lines.append(
            "# AML branch: Amlogic A113D / BM1366 NoPic — not S21 BM1368."
        )
    elif flags.board_family == "cv":
        lines.append(
            "# CV branch: CVitek CV1835 S19k Pro evidence lane — "
            "not an Amlogic flash path."
        )
    elif flags.board_family == "xil":
        lines.append(
            "# XIL branch: this unit does not match the AML S19k Pro lane; "
            "do not apply amlogic-s19k routes."
        )
    else:
        lines.append(
            "# board_family=unknown — collect exact control-board evidence "
            "before any install advice."
        )

    fw = (firmware or "").strip().lower()
    if fw in {"braiinsos", "braiins", "bos", "bos+"} or flags.track == "track1_braiins":
        lines.append(
            f"# Track1 helper (lab tryable beta / tryable_beta): {HOST_HELPER_SCRIPT} "
            f"(alias {TRACK1_ALIAS} → {TRACK1_CANONICAL_ROUTE})"
        )
        lines.append(
            "# Not customer install / not stock. flash_allowed=false; mining_claimed=false."
        )
        lines.append(
            "# Never password dry-run ready; use host-key SSH + scp -O + armhf /tmp stage."
        )
    elif fw in {"stock", "bitmain"} or flags.track == "track2_stock":
        lines.append(
            f"# Track2 planner only: `dcent install --route {TRACK2_ALIAS} "
            f"--explain-only` (never stock_go)"
        )
    else:
        lines.append(
            f"dcent install --list-routes --explain {target_ip}"
        )

    lines.append(f"# Identity: {IDENTITY_GUIDANCE}")
    doc = s19k_help_doc_hint()
    if doc:
        lines.append(f"# Help: {doc}")
    # Explicit non-actions
    lines.append("# Do NOT: dcent password (dry-run ready) · mining admit · dcentrald.toml [platform]")
    return lines


def s19k_help_doc_hint(repo_root: Optional[Path] = None) -> str:
    """Return the help doc path when present, else empty string."""

    rel = HELP_DOC_RELPATH
    if repo_root is None:
        # Best-effort: walk up from this file toward a checkout root.
        here = Path(__file__).resolve()
        for parent in here.parents:
            candidate = parent / rel
            if candidate.exists():
                return rel
        return rel  # still advertise the canonical relative path
    candidate = Path(repo_root) / rel
    return rel if candidate.exists() else rel


def merge_honesty_into_dict(
    payload: Mapping[str, Any] | dict[str, Any],
    flags: S19kHonestyFlags,
) -> dict[str, Any]:
    """Additive merge of honesty flags into a JSON-ish payload."""

    out = dict(payload)
    out["s19k_honesty"] = flags.to_dict()
    # Flat locked flags for automation that expects top-level keys.
    out.setdefault("customer_writable", flags.customer_writable)
    out.setdefault("flash_allowed", flags.flash_allowed)
    out.setdefault("route_status", flags.route_status)
    out.setdefault("mining_claimed", flags.mining_claimed)
    return out


_AML_S19K_TARGETS = frozenset(
    {"amlogic-s19k", "am3-s19k", "am3-s19kpro", "am3-aml-s19kpro"}
)

# DCENT_OS gauntlet contract the Toolbox session must honor on a live S19k.
# Do not SSH/flash 203.0.113.88 from this module. FLASH stays locked.
S19K_OS_CONTRACT: dict[str, Any] = {
    "package_target": "am3-s19k",
    "config_board_target_aliases": ("am3-s19k", "am3-s19kpro", "am3-aml-s19kpro"),
    "live_identity_schema": "dcentos.s19k-braiins-live-identity/v2",
    "clear_for_flash": False,
    "rootfs_offset": "0x05100000",
    "rootfs_mtd": "/dev/mtd5",
    "gpio437_safe_off": 1,
    "gpio437_on": 0,
    "firstboot_is_not_recover_to_stock": True,
    "runtime_receipt_schema": "dcentos.s19k-tmp-runtime/v5",
    "persistent_identity_mutation": False,
    "track1_helper": HOST_HELPER_SCRIPT,
    "operator_reported_host": "203.0.113.88",
    "live_contact": "read-only unless operator authorizes the exact action",
}

_HELPER_REQUIRED_SNIPPETS = (
    "schema=dcentos.s19k-tmp-deploy/v12",
    "persistent_mutation=false",
    "runtime_lock=board-global-atomic-mkdir+v6-artifact-bound-owner+typed-pending-retention",
    "work_proof_success=accepted-share-per-required-logical-uart+checked-terminal-safeoff",
    "StrictHostKeyChecking=yes",
    "/tmp",
    "am3-s19k",
)
_HELPER_FORBIDDEN_SNIPPETS = (
    "flash_erase",
    "nandwrite",
    "nanddump",
    "--yes",
    "https://github.com/",
)


def resolve_s19k_track1_helper(
    search_roots: Sequence[Path] | None = None,
) -> Path | None:
    """Locate the Track1 host helper. Toolbox tree first, then sibling dcentos."""

    here = Path(__file__).resolve()
    defaults = [
        here.parents[3] / HOST_HELPER_SCRIPT,  # .../dcent-toolbox/scripts/
        here.parents[4] / "dcentos" / HOST_HELPER_SCRIPT,
    ]
    extra = [Path(root) / HOST_HELPER_SCRIPT for root in (search_roots or ())]
    for candidate in extra + defaults:
        if candidate.is_file():
            return candidate
    return None


def inspect_s19k_track1_helper(
    path: Path | None = None,
    *,
    search_roots: Sequence[Path] | None = None,
) -> dict[str, Any]:
    """Static-read the Track1 helper. No miner contact, no execution.

    Proves the shipped script is /tmp-only and honesty-locked. Filename
    presence is not Ed25519 and does not authorize flash.
    """

    resolved = path or resolve_s19k_track1_helper(search_roots)
    payload: dict[str, Any] = {
        "relative": HOST_HELPER_SCRIPT,
        "path": str(resolved) if resolved else "",
        "present": bool(resolved and resolved.is_file()),
        "sha256": "",
        "static_ok": False,
        "blockers": [],
        "execution_allowed": False,
    }
    if not payload["present"]:
        payload["blockers"].append("track1-helper-missing")
        return payload
    text = Path(resolved).read_text(encoding="utf-8", errors="replace")
    payload["sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    missing = [snip for snip in _HELPER_REQUIRED_SNIPPETS if snip not in text]
    forbidden = [snip for snip in _HELPER_FORBIDDEN_SNIPPETS if snip in text]
    if missing:
        payload["blockers"].append("helper-missing:" + ",".join(missing))
    if forbidden:
        payload["blockers"].append("helper-forbidden:" + ",".join(forbidden))
    payload["static_ok"] = not payload["blockers"]
    return payload


@dataclass(frozen=True)
class S19kAmlDcentosInstallPlan:
    """One plan-only DCENT_OS install transaction for S19k Pro Amlogic."""

    status: str
    board_target: str
    package_target: str
    asic: str
    track: str
    route_id: str
    route_alias: str
    expected_filenames: tuple[str, ...]
    plan_command: str
    host_helper: str
    prepare_strategy: str
    write_block: str
    customer_writable: bool
    flash_allowed: bool
    execution_allowed: bool
    not_s21: bool
    not_cv1835: bool
    reason: str
    honesty: dict[str, Any]
    helper: dict[str, Any]
    os_contract: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "board_target": self.board_target,
            "package_target": self.package_target,
            "asic": self.asic,
            "track": self.track,
            "route_id": self.route_id,
            "route_alias": self.route_alias,
            "expected_filenames": list(self.expected_filenames),
            "plan_command": self.plan_command,
            "host_helper": self.host_helper,
            "prepare_strategy": self.prepare_strategy,
            "write_block": self.write_block,
            "customer_writable": False,
            "flash_allowed": False,
            "execution_allowed": False,
            "not_s21": self.not_s21,
            "not_cv1835": self.not_cv1835,
            "reason": self.reason,
            "honesty": dict(self.honesty),
            "helper": dict(self.helper),
            "os_contract": dict(self.os_contract),
        }


def _empty_s19k_aml_plan(
    *,
    status: str,
    reason: str,
    board_target: str = "",
    track: str = "unknown",
) -> S19kAmlDcentosInstallPlan:
    return S19kAmlDcentosInstallPlan(
        status=status,
        board_target=board_target,
        package_target="",
        asic=S19K_ASIC,
        track=track,
        route_id="",
        route_alias="",
        expected_filenames=(),
        plan_command="",
        host_helper="",
        prepare_strategy="",
        write_block=reason,
        customer_writable=False,
        flash_allowed=False,
        execution_allowed=False,
        not_s21="s21" not in (board_target or "").lower(),
        not_cv1835="cv1835" not in (board_target or "").lower(),
        reason=reason,
        honesty={},
        helper={},
        os_contract=dict(S19K_OS_CONTRACT),
    )


def plan_s19k_aml_dcentos_install(
    obs: Any = None,
    *,
    profile: Any = None,
) -> S19kAmlDcentosInstallPlan:
    """Named DCENT_OS install plan for S19k Pro AML. Never authorizes a write.

    Unique ``amlogic-s19k`` (aliases ``am3-s19k`` / ``am3-aml-s19kpro``) is
    the only AML target. CVitek S19k and S21 are refused. Stock is Track2
    planner; BraiinsOS is Track1 tryable ``/tmp``. Filename match is not
    Ed25519. No HTTPS URL is invented.
    """

    from dcent_toolbox.core.device_capabilities import (
        DeviceObservation,
        build_capability_profile,
    )

    if profile is None:
        if obs is None:
            return _empty_s19k_aml_plan(
                status="incomplete",
                reason="S19k AML install needs observations or a capability profile.",
            )
        profile = build_capability_profile(obs)
    if obs is None:
        obs = DeviceObservation()

    target = str(getattr(profile, "board_target", "") or "")
    family = str(getattr(profile, "board_family", "") or "")
    model = str(getattr(profile, "model", "") or getattr(obs, "model", "") or "")
    firmware = str(getattr(obs, "firmware", "") or getattr(profile, "firmware", "") or "")
    ip = str(getattr(obs, "ip", "") or "").strip() or "<miner-ip>"
    coarse = coarse_board_family(family, target)

    if target == "amlogic-s21" or (
        is_s19k_model_token(model) is False and "s21" in target
    ):
        return _empty_s19k_aml_plan(
            status="refused",
            reason="S21 is not S19k Pro AML (BM1366 NoPic).",
            board_target=target,
        )
    if coarse == "cv" or "cv1835" in target:
        return _empty_s19k_aml_plan(
            status="refused",
            reason="cv1835-s19kpro is not the Amlogic A113D S19k install target.",
            board_target=target,
        )
    if target not in _AML_S19K_TARGETS:
        if is_s19k_model_token(model) or is_s19k_board_target(target):
            return _empty_s19k_aml_plan(
                status="incomplete",
                reason="S19k model is not a unique Amlogic control board.",
                board_target="",
            )
        return _empty_s19k_aml_plan(
            status="incomplete",
            reason="Not an S19k Pro Amlogic install target.",
            board_target=target,
        )

    flags = s19k_honesty_flags(
        board_family=family or "amlogic",
        board_target="amlogic-s19k",
        firmware=firmware,
    )
    from dcent_toolbox.core.artifact_locator import expected_filenames_for_board

    names = expected_filenames_for_board("amlogic-s19k")
    from dcent_toolbox.core.prepare_access import plan_access_preparation

    prepare = plan_access_preparation(obs, profile=profile)
    from dcent_toolbox.core.stock_s19_first_install import (
        first_install_write_block,
        plan_stock_s19_first_install,
    )

    first_install = plan_stock_s19_first_install(obs, profile=profile)
    write_block = first_install_write_block(
        first_install.to_dict(),
        capability=profile.to_dict() if hasattr(profile, "to_dict") else {},
        board_target="amlogic-s19k",
    ) or ""
    plan_cmd = ""
    if flags.canonical_route_id:
        plan_cmd = f"dcent install {ip} --route {flags.canonical_route_id} --plan"
    helper = HOST_HELPER_SCRIPT if flags.track == "track1_braiins" else ""
    status = flags.route_status if flags.canonical_route_id else "planner"
    reason = (
        f"{LAB_ONLY_BANNER}. Named DCENT_OS route {flags.canonical_route_id} "
        f"for package {S19K_PACKAGE_TARGET}. execution_allowed=false."
    )
    return S19kAmlDcentosInstallPlan(
        status=status,
        board_target="amlogic-s19k",
        package_target=S19K_PACKAGE_TARGET,
        asic=S19K_ASIC,
        track=flags.track,
        route_id=flags.canonical_route_id,
        route_alias=flags.route_alias,
        expected_filenames=names,
        plan_command=plan_cmd,
        host_helper=helper,
        prepare_strategy=str(prepare.strategy or ""),
        write_block=write_block,
        customer_writable=False,
        flash_allowed=False,
        execution_allowed=False,
        not_s21=True,
        not_cv1835=True,
        reason=reason,
        honesty=flags.to_dict(),
        helper=inspect_s19k_track1_helper() if flags.track == "track1_braiins" else {},
        os_contract=dict(S19K_OS_CONTRACT),
    )
