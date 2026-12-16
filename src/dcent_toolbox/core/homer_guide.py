# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent install --guide`` — the Homer-friendly guided installer.

The wave-9 "easiest to install" lane. A non-technical person ("Homer") must be
able to install DCENT_OS reading ONLY the prompts this flow prints — no manual,
no unexplained technical term. This module is the guided state machine:

    DETECT -> PICK -> PREFLIGHT -> BACKUP -> CONFIRM -> POST-INSTALL CARD

Design contract
---------------
* **Pure core, injected I/O.** Every fact (what miner was found, what the
  before-we-start checks said) and every action (asking a question) arrives
  through an injected callable, so the whole flow is unit-testable offline
  with zero device contact. The CLI driver supplies the real seams.
* **Composes, never duplicates.** The guide re-uses the existing identify
  machinery (``core.identify_miner`` / live ``detect`` projection), the honest
  compatibility join (``core.guided_install`` route catalog x enablement
  matrix), the plain-language preflight rows (``core.install_preflight``), and
  the backup modules (``dcent backup``). It adds translation + narration, not
  new install logic and not one new admission fact (no C1 flips).
* **Execution stays with the standard pipeline.** When (and only when) the
  user confirms an admitted pairing with a local firmware file, the guide
  hands off by the same fall-through pattern as ``--image``: the standard
  ``dcent install`` pipeline keeps every gate, the ``--dry-run`` posture and
  the ``--yes`` destructive authority.
* **Dry-run is the default posture.** Without a confirmed choice the flow
  renders the full walkthrough (``dry_run_ready``) and touches nothing.
  ``--yes`` is the scripted-operator confirmation.
* **Public-facing renders carry the fund line** (workspace HARD RULE) and the
  0%-fee donation posture, same as every other guided surface.

Honesty sources (joined, never re-typed): ``data/install_route_catalog.json``
(30 routes; publish state surfaced verbatim) x ``data/hardware_enablement_matrix.json``
(69 rows; ``public_beta_install`` only on ``am1-s9``, mirroring
``board_desc.rs`` where only ``am1-s9`` has ``first_install_supported=true``).

Wave-13 omniboard extension (INSTALL SUPREMACY): every detected board also
gets its control-board CLASS identity and one honestly-classified row per
install rail (network / removable media / recovery) — see
:mod:`dcent_toolbox.core.omniboard_rails`, which derives every classification
from the generated enablement matrix and the generated control-board atlas
export (``data/control_board_atlas.json``, from ``control_board_desc.rs``;
``boot_rail`` is a reserved seam for the parallel bootloader-atlas lane).
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence

from dcent_toolbox.core.guided_install import (
    FUND_LINE,
    DONATION_POSTURE,
    RouteRow,
    compat_verdict,
    load_route_catalog,
    route_rows_for_board,
)
from dcent_toolbox.core.omniboard_rails import (
    OmniboardPlan,
    omniboard_plan_for,
    render_omniboard_lines,
)

__all__ = [
    "GUIDE_STATES",
    "BADGE_CERTIFIED",
    "BADGE_UPGRADE",
    "BADGE_SD_TRIAL",
    "BADGE_EXPERIMENTAL",
    "BADGE_NOT_YET",
    "BADGE_PLAIN",
    "GuideDetection",
    "GuideRoute",
    "GuidePreflightItem",
    "GuidePreflight",
    "BackupCard",
    "ConfirmCard",
    "PostInstallCard",
    "GuidePlan",
    "NO_MINER_CAUSES",
    "no_miner_refusal",
    "no_target_detection",
    "homer_short_label",
    "guide_detect_from_observation",
    "guide_pick",
    "translate_preflight",
    "build_backup_card",
    "build_confirm_card",
    "build_post_install_card",
    "build_guide_plan",
    "build_dry_run_plan",
    "run_guide",
    "render_guide_plan_lines",
]

# ── state + badge vocabulary ─────────────────────────────────────────────────

GUIDE_STATES = (
    "DETECT",
    "PICK",
    "PREFLIGHT",
    "BACKUP",
    "CONFIRM",
    "POST-INSTALL",
)

BADGE_CERTIFIED = "certified"
BADGE_UPGRADE = "upgrade_path"
BADGE_SD_TRIAL = "sd_trial"
BADGE_EXPERIMENTAL = "experimental"  # admitted behind an explicit risk OK
BADGE_NOT_YET = "not_yet_supported"

BADGE_PLAIN = {
    BADGE_CERTIFIED: "Certified",
    BADGE_UPGRADE: "Upgrade path",
    BADGE_SD_TRIAL: "Try from SD (nothing installed)",
    BADGE_EXPERIMENTAL: "Experimental (needs your OK)",
    BADGE_NOT_YET: "Not yet supported",
}

#: Guide outcome states. ``dry_run_ready`` / ``confirmation_required`` are the
#: pinned fail-closed vocabulary; the rest are honest stop states.
OUTCOME_NO_MINER = "no_miner_found"
OUTCOME_UNIDENTIFIED = "unidentified_board"
OUTCOME_NOT_SUPPORTED = "not_supported"
OUTCOME_STOPPED = "stopped_by_user"
OUTCOME_PREFLIGHT_BLOCKED = "preflight_blocked"
OUTCOME_DRY_RUN = "dry_run_ready"
OUTCOME_CONFIRM_REQUIRED = "confirmation_required"
OUTCOME_READY = "ready_to_execute"

#: The typed word that starts the real install (CONFIRM step).
CONFIRM_WORD = "install"

_DOCS_GUIDES_BASE = "docs/guides"

# ── DETECT ───────────────────────────────────────────────────────────────────

#: The 3 most common reasons nothing answers, with the Homer fix for each.
NO_MINER_CAUSES: tuple[tuple[str, str], ...] = (
    (
        "Your computer and the miner may be on different networks.",
        "Put them on the same network. If you are on Wi-Fi and the miner is on "
        "a wired connection, they may still be separated (guest network, VPN, "
        "or a router rule). Turn VPN off, then look for the miner with: "
        "dcent scan",
    ),
    (
        "The miner may still be starting up.",
        "A miner needs up to 2 minutes after power-on before it answers. "
        "Listen for the fans, wait two minutes, then try again.",
    ),
    (
        "Security software on your computer may be blocking the connection.",
        "Allow the 'dcent' app (or connections on ports 22, 80 and 4028) "
        "through your firewall, or ask someone to help with that one step.",
    ),
)

_FIRMWARE_PLAIN = {
    "stock": "the factory Bitmain firmware",
    "braiinsos": "BraiinsOS",
    "vnish": "VNish firmware",
    "luxos": "LuxOS firmware",
    "dcentos": "DCENT_OS (an update, not a first install)",
    "unknown": "firmware we did not recognize",
}


def firmware_plain(firmware: str) -> str:
    return _FIRMWARE_PLAIN.get((firmware or "").strip().lower(), "firmware we did not recognize")


@dataclass(frozen=True)
class GuideDetection:
    """Step 1 result: what miner we found (or why we found nothing)."""

    target: str = ""          # IP when one was used
    board_target: str = ""    # catalog board target ("" when unknown)
    human_label: str = ""     # "Antminer S9 · Xilinx control board"
    firmware: str = ""        # planner vocabulary (stock/braiinsos/…/unknown)
    found: bool = False
    how: str = ""             # live-fingerprint | question-walk | provided
    confidence: str = ""      # question-walk confidence (high/medium/low)
    causes: tuple[tuple[str, str], ...] = ()  # (cause, fix) when not found
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "board_target": self.board_target,
            "human_label": self.human_label,
            "firmware": self.firmware,
            "found": self.found,
            "how": self.how,
            "confidence": self.confidence,
            "note": self.note,
        }


def no_miner_refusal(target: str = "", how: str = "live-fingerprint") -> GuideDetection:
    """The honest 'nothing found' answer: 3 most common causes + fixes."""
    return GuideDetection(
        target=(target or "").strip(),
        found=False,
        how=how,
        causes=NO_MINER_CAUSES,
        note=(
            "When you know the miner's address, start again with: "
            "dcent install --guide <miner-address>"
        ),
    )


def no_target_detection() -> GuideDetection:
    """No address given and no question walk: say THAT, not 'not found'."""
    return GuideDetection(
        found=False,
        how="no-target",
        causes=NO_MINER_CAUSES,
        note=(
            "Start by finding your miner's address: run  dcent scan  "
            "(it lists everything answering on your network), then start "
            "again with: dcent install --guide <miner-address>"
        ),
    )


def guide_detect_from_observation(
    board_target: str,
    *,
    firmware: str = "",
    target: str = "",
    how: str = "live-fingerprint",
    human_label: str = "",
    confidence: str = "",
    note: str = "",
) -> GuideDetection:
    """Project an identified board into the guide's DETECT result.

    ``board_target`` must be a CATALOG target (the identify/detect machinery
    never guesses one); an empty board target is an honest 'found the miner,
    could not name its control board' state, not a failure.
    """
    from dcent_toolbox.core.install_methods import human_board_label

    label = human_label or (human_board_label(board_target) if board_target else "")
    found = True
    det_note = note
    if not board_target:
        det_note = (
            "We reached the miner but could not name its exact control board. "
            "The next steps need that, so we stop here honestly instead of "
            "guessing. Try: dcent fingerprint <miner-address>"
        )
    return GuideDetection(
        target=(target or "").strip(),
        board_target=board_target,
        human_label=label,
        firmware=(firmware or "").strip().lower() or "unknown",
        found=found,
        how=how,
        confidence=confidence,
        note=det_note,
    )


# ── PICK ─────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class GuideRoute:
    """One install route for the detected model, with its honest badge."""

    badge: str
    board_target: str
    title: str
    description: str
    verdict_state: str           # compat-verdict state behind the badge
    selectable: bool
    docs_link: str = ""          # in-repo guide (no invented URLs)
    expected_filename: str = ""  # pinned artifact name when one exists
    risk_lines: tuple[str, ...] = ()
    execute_command: str = ""    # the exact command when confirmed
    publish_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "badge": self.badge,
            "badge_plain": BADGE_PLAIN.get(self.badge, self.badge),
            "board_target": self.board_target,
            "title": self.title,
            "description": self.description,
            "verdict_state": self.verdict_state,
            "selectable": self.selectable,
            "docs_link": self.docs_link,
            "expected_filename": self.expected_filename,
            "risk_lines": list(self.risk_lines),
            "execute_command": self.execute_command,
            "publish_note": self.publish_note,
        }


def _publish_note() -> str:
    """The catalog's publish state, verbatim — never a hand-typed claim."""
    try:
        publish_state, _rows = load_route_catalog()
    except Exception:  # noqa: BLE001 — catalog optional context here
        return ""
    return f"Publish state: {publish_state}"


def _expected_filename(board_target: str) -> str:
    try:
        from dcent_toolbox.core.artifact_catalog import pinned_package_for

        pin = pinned_package_for(board_target=board_target)
        return pin.filename if pin is not None else ""
    except Exception:  # noqa: BLE001 — pin catalog is optional context
        return ""


def _docs_link(route_row: Optional[RouteRow]) -> str:
    guide = (getattr(route_row, "guide", "") or "").strip()
    if guide:
        return f"{_DOCS_GUIDES_BASE}/{guide}"
    return f"{_DOCS_GUIDES_BASE}/README.md"


def _canonical_board(board_target: str) -> str:
    """Canonical catalog board target (classifier aliases applied)."""
    from dcent_toolbox.core.guided_install import BOARD_ALIASES

    board = (board_target or "").strip()
    return BOARD_ALIASES.get(board, board)


def guide_pick(
    board_target: str,
    source_firmware: str = "",
    *,
    target_ip: str = "",
    local_firmware_path: str = "",
) -> tuple[GuideRoute, ...]:
    """List the honest install routes for a detected board.

    Every badge is derived from the joined compat verdict (route catalog x
    enablement matrix). "Not yet supported" routes are listed but not
    selectable and point at the docs instead of proceeding.
    """
    board = _canonical_board(board_target)
    if not board:
        return ()
    source = (source_firmware or "").strip().lower()
    ip = (target_ip or "").strip() or "<miner-address>"
    routes: list[GuideRoute] = []
    publish_note = _publish_note()

    for row in route_rows_for_board(board):
        verdict = compat_verdict(
            row.train_name, source, accept_risk=False
        )
        badge, selectable, title, desc = _badge_for_verdict(
            verdict.state, row, source
        )
        exec_cmd = ""
        if selectable:
            if verdict.state == "self_update_allowed":
                exec_cmd = f"dcent install {ip} --source dcentos"
            elif local_firmware_path:
                exec_cmd = f"dcent install {ip} -f {local_firmware_path}"
            else:
                exec_cmd = f"dcent install {ip} --image {row.train_name}"
        risk: tuple[str, ...] = ()
        if verdict.risk_warning is not None:
            risk = tuple(verdict.risk_warning.render_lines())
        routes.append(
            GuideRoute(
                badge=badge,
                board_target=board,
                title=title,
                description=desc,
                verdict_state=verdict.state,
                selectable=selectable,
                docs_link=_docs_link(row),
                expected_filename=_expected_filename(board),
                risk_lines=risk,
                execute_command=exec_cmd,
                publish_note=publish_note,
            )
        )

    # SD trial option when the generated matrix admits boot media for the board.
    sd_auth = _sd_trial_admitted(board)
    if sd_auth:
        experimental = " (experimental)" if sd_auth == "lab_only" else ""
        routes.append(
            GuideRoute(
                badge=BADGE_SD_TRIAL,
                board_target=board,
                title=f"Try DCENT_OS from an SD card first{experimental}",
                description=(
                    "Write a card, put it in the miner, and DCENT_OS runs from "
                    "the card. Nothing on the miner is changed — power off, "
                    "remove the card, and everything is exactly as before."
                ),
                verdict_state="sd_media_allowed",
                selectable=True,
                docs_link=f"{_DOCS_GUIDES_BASE}/README.md",
                execute_command="dcent sdcard guide",
                publish_note=publish_note,
            )
        )
    return tuple(routes)


def _badge_for_verdict(
    state: str, row: RouteRow, source: str
) -> tuple[str, bool, str, str]:
    """(badge, selectable, title, one-line description) for a compat state."""
    if state == "install_allowed":
        return (
            BADGE_CERTIFIED,
            True,
            "Install DCENT_OS over your network (recommended)",
            "The fully supported route for this miner: we send DCENT_OS to it "
            "over your network, check it, and it restarts into DCENT_OS.",
        )
    if state == "self_update_allowed":
        return (
            BADGE_UPGRADE,
            True,
            "Update the DCENT_OS that is already on it",
            "This miner already runs DCENT_OS, so this is a refresh, not a "
            "first install. Your settings stay.",
        )
    if state == "risk_ack_required":
        return (
            BADGE_EXPERIMENTAL,
            True,
            "Experimental install (only with your explicit OK)",
            "This route works but has not finished public testing. You will "
            "see exactly what that means before anything happens.",
        )
    if state == "target_driven":
        return (
            BADGE_EXPERIMENTAL,
            True,
            "Install with the file you provided",
            "Your firmware file is checked against this exact miner at the "
            "next steps; we only continue if every check passes.",
        )
    if state == "sd_media_allowed":
        return (
            BADGE_SD_TRIAL,
            True,
            "Try DCENT_OS from an SD card first",
            "Runs from the card; nothing on the miner changes. Remove the "
            "card to go back.",
        )
    # refused / sd_media_pending_matrix / catalog_error — honest not-yet.
    if row.install_route == "self_update_only":
        return (
            BADGE_NOT_YET,
            False,
            "First install: not available for this miner yet",
            "The DCENT_OS engine exists for it, but installing it from other "
            "firmware is not a supported route yet. Updates arrive first.",
        )
    return (
        BADGE_NOT_YET,
        False,
        "Not yet supported for this miner",
        "DCENT_OS cannot be installed on this exact miner yet. We will not "
        "pretend otherwise or try anything risky.",
    )


def _sd_trial_admitted(board_target: str) -> str:
    """External-media authorization for the board: "" (none) / public_beta / lab_only."""
    try:
        from dcent_toolbox.core.dcentos_install_matrix import (
            load_enablement_matrix,
            policy_for,
        )

        policy = policy_for(board_target, load_enablement_matrix())
    except Exception:  # noqa: BLE001 — fail closed on any matrix error
        return ""
    if policy is None:
        return ""
    if policy.external_media_write_allowed and policy.external_media_authorization in (
        "public_beta",
        "lab_only",
    ):
        return str(policy.external_media_authorization)
    return ""


# ── PREFLIGHT ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class GuidePreflightItem:
    """One before-we-start check, translated for Homer.

    ``plain`` is the sentence everyone reads; ``technical`` (the row's own
    detail + guidance) is shown only with ``--verbose``.
    """

    name: str
    status: str            # pass / warn / fix / info
    plain: str
    technical: str
    next_command: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "plain": self.plain,
            "technical": self.technical,
            "next_command": self.next_command,
        }


@dataclass(frozen=True)
class LockedCard:
    """The locked-firmware choice card (the most common first-install wall)."""

    headline: str = "Your miner's firmware is locked."
    body: str = (
        "Bitmain ships miners with the service door closed so only the web "
        "page can control them. That door (called SSH) is what the installer "
        "uses. Opening it does not change how the miner mines."
    )
    option_a: str = (
        "Unlock it and continue — about 10 minutes, and reversible (we make "
        "a backup first)"
    )
    option_b: str = "Stop here. Nothing has been changed."
    chosen: str = ""  # "A" | "B" | "" (not asked — dry run)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class GuidePreflight:
    """Step 3 result: translated rows + the locked-firmware card if due."""

    ok: bool                       # no outstanding FIX
    items: tuple[GuidePreflightItem, ...]
    locked_card: Optional[LockedCard] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "items": [item.to_dict() for item in self.items],
            "locked_card": self.locked_card.to_dict() if self.locked_card else None,
        }


_PLAIN_STATUS = {"pass": "OK", "warn": "GOOD TO KNOW", "fix": "NEEDS FIXING", "info": "NOTE"}


def _homer_sentence(name: str, status: str, summary: str, guidance: str) -> str:
    """One Homer sentence for a preflight row.

    The existing rows are already plain-language; this layer trims the
    developer vocabulary (port numbers, board-target keys) into the sentence
    Homer reads, keeping the original as ``technical``.
    """
    if name == "python_version":
        return (
            "This computer can run the installer."
            if status == "pass"
            else "This computer's Python is too old for the installer — "
            "install Python 3.9 or newer and start again."
        )
    if name == "operating_system":
        return summary if status == "pass" else (
            "We could not recognize this computer's system. You can try, but "
            "a Windows, macOS or Linux computer is the safe choice."
        )
    if name == "ssh_transport":
        return (
            "The installer's connection helper is ready."
            if status == "pass"
            else "The installer's connection helper is missing on this "
            "computer — run: pip install dcent-toolbox[ssh]"
        )
    if name == "optional_extras":
        return "Optional extras checked." if status in ("pass", "info") else summary
    if name == "model_support":
        return (
            "Good news — this exact miner has a supported install route."
            if status == "pass"
            else "This miner's support level limits what we can do — see the "
            "route list above for the honest state."
        )
    if name == "origin_firmware":
        return (
            f"It is currently running {firmware_plain(_origin_token(summary))}."
            if status in ("pass", "info")
            else summary
        )
    if name == "network_reachability":
        if status == "pass":
            return "Your miner answered us — the connection is fine."
        if status == "warn":
            return (
                "Your miner answered on its web page, but not on the service "
                "door the installer needs (that is the locked-firmware "
                "situation explained next)."
            )
        return (
            "Your miner did not answer. It may be off, still starting, or on "
            "a different network — see the three common causes in step 1."
        )
    # Unknown future rows: keep the source wording (it is written plain-first).
    return summary or guidance or name


def _origin_token(summary: str) -> str:
    """Best-effort origin token recovery from the row summary (display only)."""
    text = (summary or "").lower()
    for token in ("stock bitmain", "braiinsos", "vnish", "luxos", "dcent_os"):
        if token in text:
            return {
                "stock bitmain": "stock",
                "braiinsos": "braiinsos",
                "vnish": "vnish",
                "luxos": "luxos",
                "dcent_os": "dcentos",
            }[token]
    return "unknown"


def translate_preflight(checks: Sequence[Any]) -> GuidePreflight:
    """Translate ``PreflightCheck`` rows into Homer items (+ locked card).

    The locked card is due when the miner answered on its web/API port but
    not SSH — the classic stock-Bitmain "locked" state. Full technical rows
    ride along behind ``--verbose``.
    """
    items: list[GuidePreflightItem] = []
    locked = False
    ok = True
    for check in checks:
        status = getattr(getattr(check, "status", ""), "value", getattr(check, "status", ""))
        name = str(getattr(check, "name", "") or "")
        summary = str(getattr(check, "summary", "") or "")
        guidance = str(getattr(check, "guidance", "") or "")
        detail = str(getattr(check, "detail", "") or "")
        next_command = str(getattr(check, "next_command", "") or "")
        technical = " | ".join(part for part in (summary, guidance, detail) if part)
        items.append(
            GuidePreflightItem(
                name=name,
                status=str(status),
                plain=_homer_sentence(name, str(status), summary, guidance),
                technical=technical,
                next_command=next_command,
            )
        )
        if str(status) == "fix":
            ok = False
        if name == "network_reachability" and str(status) == "warn" and "SSH" in summary:
            locked = True
    card = LockedCard() if locked else None
    return GuidePreflight(ok=ok, items=tuple(items), locked_card=card)


# ── BACKUP ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class BackupCard:
    """The KEEP THIS card: one backup command + the exact way back."""

    needed: bool
    command: str = ""
    location: str = ""
    restore_command: str = ""
    headline: str = "KEEP THIS CARD — your way back"
    extra: tuple[str, ...] = ()

    def lines(self) -> tuple[str, ...]:
        if not self.needed:
            return (
                "No backup needed for this route:",
                "  trying DCENT_OS from the SD card changes nothing on the",
                "  miner. Remove the card and it is exactly as before.",
            )
        out = [
            self.headline,
            "  Save your miner's current settings:",
            f"      {self.command}",
            f"  The copy lands here: {self.location}",
            "  Put everything back later with:",
            f"      {self.restore_command}",
        ]
        out.extend(f"  {line}" for line in self.extra)
        return tuple(out)

    def to_dict(self) -> dict[str, Any]:
        return {
            "needed": self.needed,
            "command": self.command,
            "location": self.location,
            "restore_command": self.restore_command,
            "headline": self.headline,
            "extra": list(self.extra),
        }


def build_backup_card(target_ip: str, route: GuideRoute) -> BackupCard:
    """One-command backup for the chosen route (existing backup modules)."""
    ip = (target_ip or "").strip() or "<miner-address>"
    if route.badge == BADGE_SD_TRIAL:
        return BackupCard(needed=False)
    return BackupCard(
        needed=True,
        command=f"dcent backup save {ip} --output-dir backups",
        location="backups/ (a folder next to where you run the command)",
        restore_command=f"dcent backup restore {ip} --file backups/<your-backup-file>.json",
        extra=(
            "The installer also makes its own safety copy before it starts.",
        ),
    )


# ── CONFIRM ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ConfirmCard:
    """Step 5: plain-language consequences + the typed go-ahead."""

    summary_lines: tuple[str, ...]
    typed_word: str = CONFIRM_WORD
    typed_ok: bool = False  # False until the word is typed (or --yes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": list(self.summary_lines),
            "typed_word": self.typed_word,
            "typed_ok": self.typed_ok,
        }


def homer_short_label(human_label: str) -> str:
    """Model-only label for Homer copy: ``Antminer S9 · Xilinx control
    board`` -> ``Antminer S9`` (the control-board detail stays in the
    technical fields; the sticker name is what a person reads)."""
    return (human_label or "your miner").split(" · ")[0].strip() or "your miner"


def build_confirm_card(
    detection: GuideDetection, route: GuideRoute, backup: BackupCard
) -> ConfirmCard:
    """What will happen, in one breath, with no jargon."""
    label = homer_short_label(detection.human_label)
    if route.badge == BADGE_SD_TRIAL:
        lines = (
            f"Here is exactly what will happen with {label}:",
            "  1. We prepare an SD card on this computer (you choose the card).",
            "  2. You put the card in the miner and switch it on.",
            "  3. DCENT_OS runs from the card. NOTHING on the miner changes.",
            "To undo it: power off and take the card out. That is the whole undo.",
        )
    elif route.badge == BADGE_UPGRADE:
        lines = (
            f"Here is exactly what will happen with {label}:",
            "  1. We save its current settings (the KEEP THIS card).",
            "  2. We send the new DCENT_OS to it over your network — about "
            "10 minutes, and it restarts once.",
            "  3. Your settings and pools stay as they are.",
            "If anything fails, the miner stays on its current DCENT_OS and "
            "we tell you exactly why.",
        )
    else:
        lines = (
            f"Here is exactly what will happen with {label}:",
            "  1. We save its current settings (the KEEP THIS card).",
            "  2. We send DCENT_OS to it over your network — about 10 "
            "minutes, and it restarts once.",
            "  3. Its web page changes to the DCENT_OS dashboard. Your pools "
            "and settings are kept.",
            "If anything fails, the miner stays on its current firmware and "
            "we tell you exactly why.",
        )
    return ConfirmCard(summary_lines=lines)


# ── POST-INSTALL CARD ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class PostInstallCard:
    """Step 6: what you should see, where to look, and the way back."""

    lines: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"lines": list(self.lines)}


def build_post_install_card(target_ip: str, route: GuideRoute) -> PostInstallCard:
    ip = (target_ip or "").strip() or "<miner-address>"
    if route.badge == BADGE_SD_TRIAL:
        lines = (
            "WHAT YOU SHOULD SEE WITHIN 5 MINUTES",
            f"  1. The miner starts with the card in and shows the DCENT_OS "
            f"dashboard at  http://{ip}",
            "  2. Fans may blow loudly for a minute, then settle down.",
            f"Check it worked:   dcent verify {ip}",
            "GOING BACK:",
            "  Power off, remove the SD card, power on — your original "
            "firmware is untouched.",
        )
    else:
        lines = (
            "WHAT YOU SHOULD SEE WITHIN 5 MINUTES",
            "  1. The miner restarts once and comes back (its address stays "
            "the same).",
            f"  2. Open  http://{ip}  in your browser — the DCENT_OS "
            "dashboard appears (dark screen, one big hashrate number).",
            "  3. Fans may blow loudly for a minute, then settle down.",
            "  4. If the web page still looks old after 5 minutes, do not "
            "retry the install — run the check below and read what it says.",
            f"Check it worked:   dcent verify {ip}",
            "GOING BACK (the honest way back):",
            f"  Put it back on its previous firmware:  dcent install {ip} --revert-to-stock",
            "  Restore the settings copy with the KEEP THIS card command.",
        )
    return PostInstallCard(lines=lines)


# ── the whole plan ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class GuidePlan:
    """The full guided walkthrough as data (renderers turn it into lines)."""

    state_reached: str          # furthest GUIDE_STATES state entered
    outcome: str                # OUTCOME_* vocabulary
    detection: GuideDetection
    routes: tuple[GuideRoute, ...] = ()
    chosen_route: Optional[GuideRoute] = None
    preflight: Optional[GuidePreflight] = None
    backup: Optional[BackupCard] = None
    confirm: Optional[ConfirmCard] = None
    post_install: Optional[PostInstallCard] = None
    verbose_notes: tuple[str, ...] = ()
    fund_line: str = FUND_LINE
    donation_posture: str = DONATION_POSTURE
    #: Wave-13 omniboard view (control-board class + classified rails);
    #: populated whenever the detection carries a catalog board target.
    omniboard: Optional[OmniboardPlan] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "dcent-guide/1",
            "state_reached": self.state_reached,
            "outcome": self.outcome,
            "detection": self.detection.to_dict(),
            "routes": [r.to_dict() for r in self.routes],
            "chosen_route": self.chosen_route.to_dict() if self.chosen_route else None,
            "preflight": self.preflight.to_dict() if self.preflight else None,
            "backup": self.backup.to_dict() if self.backup else None,
            "confirm": self.confirm.to_dict() if self.confirm else None,
            "post_install": self.post_install.to_dict() if self.post_install else None,
            "verbose_notes": list(self.verbose_notes),
            "fund_line": self.fund_line,
            "donation_posture": self.donation_posture,
            "omniboard": self.omniboard.to_dict() if self.omniboard else None,
        }


_STATUS_MARK = {"pass": "[OK]", "warn": "[!]", "fix": "[X]", "info": "[i]"}


def render_guide_plan_lines(plan: GuidePlan, *, verbose: bool = False) -> list[str]:
    """Plain terminal lines for the whole walkthrough (no color markup)."""
    lines: list[str] = ["DCENT_OS guided install", ""]
    d = plan.detection

    # Step 1 — DETECT
    lines.append("STEP 1 — Find your miner")
    if d.found and d.board_target:
        how = "by reading it over your network" if d.how == "live-fingerprint" else (
            "from your answers about the miner"
        )
        lines.append(f"  Found: {homer_short_label(d.human_label)} ({how})")
        lines.append(f"  It is currently running: {firmware_plain(d.firmware)}")
        if verbose:
            lines.append(f"      exact board: {d.human_label} ({d.board_target})")
    elif d.found:
        lines.append(f"  We reached {d.target or 'the miner'} but could not name its control board.")
    elif d.how == "no-target":
        lines.append(
            "  No miner address given yet — find it first with:  dcent scan"
        )
    else:
        lines.append(f"  We could not find a miner{f' at {d.target}' if d.target else ''}.")
    if d.confidence:
        lines.append(f"  Identification confidence: {d.confidence}")
    lines.append("")

    # Step 1B — OMNIBOARD (wave-13): control-board class + classified rails.
    if plan.omniboard is not None:
        lines.append("STEP 1B — Your control board and its rails")
        lines.extend(render_omniboard_lines(plan.omniboard, verbose=verbose))
        lines.append("")

    # Step 2 — PICK
    if plan.routes:
        lines.append("STEP 2 — Your choices for this miner")
        for i, route in enumerate(plan.routes, start=1):
            badge = BADGE_PLAIN.get(route.badge, route.badge)
            marker = "*" if route.selectable else "-"
            lines.append(f"  {marker} {i}) {route.title}")
            lines.append(f"     {badge} — {route.description}")
            if not route.selectable:
                lines.append(f"     Read more: {route.docs_link}")
            elif route.expected_filename and route.badge in (BADGE_CERTIFIED, BADGE_UPGRADE):
                lines.append(f"     Firmware file this route expects: {route.expected_filename}")
        lines.append("")
    elif plan.detection.found and plan.detection.board_target and plan.outcome != OUTCOME_NO_MINER:
        lines.append("STEP 2 — Your choices for this miner")
        lines.append("  None. There is no DCENT_OS route for this exact miner yet.")
        lines.append("")
    if plan.chosen_route is not None:
        lines.append(f"  You chose: {plan.chosen_route.title}")
        lines.append("")

    # Step 3 — PREFLIGHT
    lines.append("STEP 3 — Before-we-start checks")
    if plan.preflight is not None:
        for item in plan.preflight.items:
            mark = _STATUS_MARK.get(item.status, "[?]")
            lines.append(f"  {mark} {item.plain}")
            if verbose and item.technical:
                lines.append(f"      detail: {item.technical}")
            if verbose and item.next_command:
                lines.append(f"      next: {item.next_command}")
        if plan.preflight.locked_card is not None:
            card = plan.preflight.locked_card
            if plan.chosen_route is not None and plan.chosen_route.badge == BADGE_SD_TRIAL:
                lines += [
                    "",
                    "  SSH reachability remains as reported above. This selected SD route",
                    "  does not run the remote SSH-unlock step. Its board-specific SD boot",
                    "  prerequisites and media checks still apply.",
                ]
            else:
                lines += [
                    "",
                    f"  {card.headline}",
                    f"  {card.body}",
                    f"    A) {card.option_a}",
                    f"    B) {card.option_b}",
                ]
                if card.chosen:
                    lines.append(f"  Your choice: {card.chosen.upper()}")
    else:
        lines.append(
            "  Not run in this preview — they run (read-only) when you "
            "start for real, and every finding is explained before anything "
            "happens."
        )
    lines.append("")

    # Step 4 — BACKUP
    if plan.backup is not None:
        lines.append("STEP 4 — Your safety copy")
        lines.extend(f"  {line}" for line in plan.backup.lines())
        lines.append("")

    # Step 5 — CONFIRM
    if plan.confirm is not None:
        lines.append("STEP 5 — The go-ahead")
        lines.extend(f"  {line}" for line in plan.confirm.summary_lines)
        if plan.outcome == OUTCOME_READY:
            lines.append(f"  You typed '{plan.confirm.typed_word}' — here we go.")
        elif plan.outcome == OUTCOME_CONFIRM_REQUIRED:
            lines.append(
                f"  To actually start, type '{plan.confirm.typed_word}' when "
                "asked (interactive) or re-run with --yes (scripted)."
            )
        lines.append("")

    # Step 6 — POST-INSTALL
    if plan.post_install is not None:
        lines.append("STEP 6 — After the install")
        lines.extend(f"  {line}" for line in plan.post_install.lines)
        lines.append("")

    # Outcome + honest stops
    if plan.outcome == OUTCOME_NO_MINER:
        if plan.detection.how == "no-target":
            lines.append("NO MINER ADDRESS YET:")
            lines.append(f"  {plan.detection.note}")
        elif plan.detection.how == "question-walk":
            lines.append(
                "WHY WE STOPPED: your answers did not match any miner in "
                "the DCENT_OS hardware registry."
            )
            if plan.detection.note:
                lines.append(f"  {plan.detection.note}")
        else:
            lines.append("WHY WE STOPPED: no miner answered. The three most common causes:")
            for i, (cause, fix) in enumerate(plan.detection.causes, start=1):
                lines.append(f"  {i}. {cause}")
                lines.append(f"     Fix: {fix}")
            if plan.detection.note:
                lines.append(f"  {plan.detection.note}")
        lines.append("")
    elif plan.outcome == OUTCOME_UNIDENTIFIED:
        lines.append(
            "WHY WE STOPPED: the miner answered, but we could not name its "
            "exact control board — and every install decision depends on it."
        )
        if plan.detection.note:
            lines.append(f"  {plan.detection.note}")
        lines.append("")
    elif plan.outcome == OUTCOME_NOT_SUPPORTED:
        lines.append("WHY WE STOPPED: DCENT_OS cannot be installed on this exact miner yet.")
        route = plan.chosen_route
        docs = route.docs_link if route is not None else f"{_DOCS_GUIDES_BASE}/README.md"
        lines.append(f"  Read what IS possible: {docs}")
        lines.append("  We refuse instead of trying something risky. That is on purpose.")
        lines.append("")
    elif plan.outcome == OUTCOME_STOPPED:
        lines.append("You chose to stop. Nothing has been changed on any device.")
        lines.append("")
    elif plan.outcome == OUTCOME_PREFLIGHT_BLOCKED:
        lines.append(
            "WHY WE STOPPED: one or more NEEDS-FIXING checks above. Fix them, "
            "then start again. Nothing has been changed on any device."
        )
        lines.append("")
    elif plan.outcome == OUTCOME_DRY_RUN:
        lines.append(
            "THIS WAS A PREVIEW (dry run): the full plan above, zero changes. "
            "Nothing on your miner or this computer was changed."
        )
        lines.append("")

    for note in plan.verbose_notes:
        lines.append(f"note: {note}")

    lines += ["", plan.donation_posture, plan.fund_line]
    return lines


# ── dry-run composer ─────────────────────────────────────────────────────────


def _locked_choice_token(value: str) -> str:
    """Accept numeric CLI or labelled injected answers; anything else stops."""
    return "A" if value.strip().upper() in ("1", "A") else "B"


def build_guide_plan(
    detection: GuideDetection,
    *,
    routes: Optional[tuple[GuideRoute, ...]] = None,
    chosen_route: Optional[GuideRoute] = None,
    preflight: Optional[GuidePreflight] = None,
    locked_choice: str = "",
    backup: Optional[BackupCard] = None,
    confirm: Optional[ConfirmCard] = None,
    post_install: Optional[PostInstallCard] = None,
    verbose_notes: Sequence[str] = (),
) -> GuidePlan:
    """Compose a (possibly partial) plan; outcome is derived, never guessed."""
    routes = routes if routes is not None else (
        guide_pick(detection.board_target, detection.firmware) if detection.board_target else ()
    )
    state_reached = "DETECT"
    outcome = OUTCOME_DRY_RUN
    if not detection.found:
        outcome = OUTCOME_NO_MINER
        return GuidePlan(
            state_reached=state_reached,
            outcome=outcome,
            detection=detection,
            routes=(),
            verbose_notes=tuple(verbose_notes),
        )
    if not detection.board_target:
        outcome = OUTCOME_UNIDENTIFIED
        return GuidePlan(
            state_reached=state_reached,
            outcome=outcome,
            detection=detection,
            routes=(),
            verbose_notes=tuple(verbose_notes),
        )
    # Wave-13 omniboard: the control-board class + classified rails for the
    # DETECTED target (None only when the matrix has no row — never guessed).
    omniboard = omniboard_plan_for(detection.board_target)
    if not routes or all(not r.selectable for r in routes):
        outcome = OUTCOME_NOT_SUPPORTED
        chosen = chosen_route or (routes[0] if routes else None)
        return GuidePlan(
            state_reached="PICK",
            outcome=outcome,
            detection=detection,
            routes=routes,
            chosen_route=chosen,
            verbose_notes=tuple(verbose_notes),
            omniboard=omniboard,
        )
    state_reached = "PICK"
    if chosen_route is None:
        return GuidePlan(
            state_reached=state_reached,
            outcome=OUTCOME_DRY_RUN,
            detection=detection,
            routes=routes,
            verbose_notes=tuple(verbose_notes),
            omniboard=omniboard,
        )
    state_reached = "PICK"
    if preflight is not None:
        state_reached = "PREFLIGHT"
        locked = preflight.locked_card
        if locked is not None and locked_choice:
            choice = _locked_choice_token(locked_choice)
            preflight = dataclasses.replace(
                preflight, locked_card=dataclasses.replace(locked, chosen=choice)
            )
            if choice == "B" and chosen_route.badge != BADGE_SD_TRIAL:
                return GuidePlan(
                    state_reached=state_reached,
                    outcome=OUTCOME_STOPPED,
                    detection=detection,
                    routes=routes,
                    chosen_route=chosen_route,
                    preflight=preflight,
                    verbose_notes=tuple(verbose_notes),
                    omniboard=omniboard,
                )
        if not preflight.ok:
            return GuidePlan(
                state_reached=state_reached,
                outcome=OUTCOME_PREFLIGHT_BLOCKED,
                detection=detection,
                routes=routes,
                chosen_route=chosen_route,
                preflight=preflight,
                verbose_notes=tuple(verbose_notes),
                omniboard=omniboard,
            )
    backup = backup if backup is not None else build_backup_card(detection.target, chosen_route)
    state_reached = "BACKUP"
    if confirm is None:
        return GuidePlan(
            state_reached=state_reached,
            outcome=OUTCOME_CONFIRM_REQUIRED,
            detection=detection,
            routes=routes,
            chosen_route=chosen_route,
            preflight=preflight,
            backup=backup,
            verbose_notes=tuple(verbose_notes),
            omniboard=omniboard,
        )
    state_reached = "CONFIRM"
    if not confirm.typed_ok:
        return GuidePlan(
            state_reached=state_reached,
            outcome=OUTCOME_CONFIRM_REQUIRED,
            detection=detection,
            routes=routes,
            chosen_route=chosen_route,
            preflight=preflight,
            backup=backup,
            confirm=confirm,
            verbose_notes=tuple(verbose_notes),
            omniboard=omniboard,
        )
    post_install = post_install if post_install is not None else build_post_install_card(
        detection.target, chosen_route
    )
    return GuidePlan(
        state_reached="POST-INSTALL",
        outcome=OUTCOME_READY,
        detection=detection,
        routes=routes,
        chosen_route=chosen_route,
        preflight=preflight,
        backup=backup,
        confirm=confirm,
        post_install=post_install,
        verbose_notes=tuple(verbose_notes),
        omniboard=omniboard,
    )


# ── interactive state machine ────────────────────────────────────────────────

AskFn = Callable[[str, Sequence[str]], str]


def run_guide(
    ask: AskFn,
    detection: GuideDetection,
    *,
    preflight: Optional[GuidePreflight] = None,
    yes: bool = False,
    routes: Optional[tuple[GuideRoute, ...]] = None,
    route_choice: Optional[int] = None,
    locked_choice: str = "",
    confirm_input: Optional[str] = None,
    verbose_notes: Sequence[str] = (),
) -> GuidePlan:
    """Drive the state machine with an injected ``ask`` (tests script it).

    ``preflight`` arrives pre-computed (the CLI runs the read-only checks and
    passes the translated rows). ``yes`` skips the typed confirmation exactly
    like the ``--yes`` flag; every other choice still goes through ``ask``.
    """
    routes = routes if routes is not None else (
        guide_pick(detection.board_target, detection.firmware, target_ip=detection.target)
        if detection.board_target
        else ()
    )
    if not detection.found or not detection.board_target:
        return build_guide_plan(detection, verbose_notes=verbose_notes)

    selectable = [r for r in routes if r.selectable]
    if not selectable:
        return build_guide_plan(
            detection, routes=routes, verbose_notes=verbose_notes
        )

    if route_choice is None and yes:
        route_choice = 1  # scripted mode: take the recommended route
    if route_choice is None:
        options = [str(i) for i, _r in enumerate(selectable, start=1)]
        answer = ask(
            "Which way do you want to go? (type the number)",
            options,
        )
        try:
            route_choice = int(answer.strip())
        except ValueError:
            route_choice = 1
    route_choice = max(1, min(route_choice, len(selectable)))
    chosen = selectable[route_choice - 1]

    locked = locked_choice
    if (preflight is not None and preflight.locked_card is not None
            and not locked and chosen.badge != BADGE_SD_TRIAL):
        answer = ask(
            "Your miner's firmware is locked. Unlock it and continue "
            "(about 10 minutes, reversible), or stop? (A/B)",
            ["A", "B"],
        )
        locked = _locked_choice_token(answer)

    confirm: Optional[ConfirmCard] = None
    backup = build_backup_card(detection.target, chosen)
    if yes:
        confirm = dataclasses.replace(
            build_confirm_card(detection, chosen, backup), typed_ok=True
        )
    else:
        base = build_confirm_card(detection, chosen, backup)
        typed = (
            confirm_input if confirm_input is not None else ask(
                f"Type '{CONFIRM_WORD}' to begin (anything else stops): ", []
            )
        )
        confirm = dataclasses.replace(base, typed_ok=(typed or "").strip().lower() == CONFIRM_WORD)

    return build_guide_plan(
        detection,
        routes=routes,
        chosen_route=chosen,
        preflight=preflight,
        locked_choice=locked,
        backup=backup,
        confirm=confirm,
        verbose_notes=verbose_notes,
    )


# ── dry-run composer (full plan, zero side effects) ──────────────────────────


def build_dry_run_plan(
    detection: GuideDetection,
    *,
    preflight: Optional[GuidePreflight] = None,
    routes: Optional[tuple[GuideRoute, ...]] = None,
    local_firmware_path: str = "",
    verbose_notes: Sequence[str] = (),
) -> GuidePlan:
    """The full walkthrough — every card, all six steps — with NOTHING asked.

    ``dcent install --guide --dry-run`` posture: the user sees the whole plan
    (including what the confirmation would say and what the post-install card
    promises) without a single question or side effect. Refusals stay
    refusals; a preview never turns a blocked route selectable.
    """
    routes = routes if routes is not None else (
        guide_pick(
            detection.board_target,
            detection.firmware,
            target_ip=detection.target,
            local_firmware_path=local_firmware_path,
        )
        if detection.board_target
        else ()
    )
    if not detection.found or not detection.board_target or not routes or all(
        not r.selectable for r in routes
    ):
        return build_guide_plan(
            detection, routes=routes, preflight=preflight, verbose_notes=verbose_notes
        )
    chosen = next((r for r in routes if r.selectable), routes[0])
    backup = build_backup_card(detection.target, chosen)
    confirm = dataclasses.replace(
        build_confirm_card(detection, chosen, backup), typed_ok=False
    )
    post = build_post_install_card(detection.target, chosen)
    exec_note = ""
    if chosen.badge in (BADGE_CERTIFIED, BADGE_UPGRADE) and not local_firmware_path:
        expected = chosen.expected_filename or "(see the guides)"
        exec_note = (
            "To run it for real you also need the firmware file "
            f"({expected}) next to this command, then: "
            f"dcent install --guide {detection.target or '<miner-address>'} "
            f"-f <that file> --yes"
        )
    notes = list(verbose_notes)
    if exec_note:
        notes.append(exec_note)
    return GuidePlan(
        state_reached="POST-INSTALL",
        outcome=OUTCOME_DRY_RUN,
        detection=detection,
        routes=routes,
        chosen_route=chosen,
        preflight=preflight,
        backup=backup,
        confirm=confirm,
        post_install=post,
        verbose_notes=tuple(notes),
        omniboard=omniboard_plan_for(detection.board_target)
        if detection.board_target
        else None,
    )


# ── CLI entry (called from cli/commands/install.py) ──────────────────────────


def _wrong_model_refusal(
    detection: GuideDetection, pinned_board: str, filename: str
) -> GuidePlan:
    """Wrong-model firmware file: the honest Homer refusal."""
    from dcent_toolbox.core.install_methods import human_board_label

    rows = route_rows_for_board(pinned_board)
    pinned_label = rows[0].display_name if rows else human_board_label(pinned_board)
    note = (
        f"The firmware file you gave ({filename}) is for a {pinned_label}, "
        f"but we found a {homer_short_label(detection.human_label) if detection.human_label else 'a different miner'}. "
        "Using the wrong file can break a miner, so we stop here. Get the "
        "file that matches your miner, then start again."
    )
    return GuidePlan(
        state_reached="PICK",
        outcome=OUTCOME_NOT_SUPPORTED,
        detection=dataclasses.replace(detection, note=note),
        routes=(),
        verbose_notes=(
            f"pinned board_target={pinned_board!r} != detected "
            f"{detection.board_target!r} (committed pin refuses the pairing)",
        ),
    )


def _pinned_board_for_file(path: str) -> str:
    """Catalog board target of a pinned local file, canonicalized ("" = none)."""
    from pathlib import Path

    from dcent_toolbox.core.guided_install import BOARD_ALIASES
    from dcent_toolbox.core.artifact_catalog import pin_by_filename

    try:
        pin = pin_by_filename(Path(path).name)
    except Exception:  # noqa: BLE001 — pin context is optional
        return ""
    if pin is None or not pin.board_targets:
        return ""
    board = pin.board_targets[0]
    return BOARD_ALIASES.get(board, board)


def handle_guide_flag(args, console, fmt: str) -> bool:
    """Handle ``--guide``. Returns True when the flow is fully handled here.

    Returns False ONLY when the user completed CONFIRM for an admitted
    pairing with a LOCAL firmware file: the caller continues into the
    standard install pipeline with ``args.firmware`` set (every standard
    gate, --dry-run posture and --yes authority remains in force).
    """
    from dcent_toolbox.core.install_risk import stdin_is_interactive

    targets = list(getattr(args, "targets", None) or [])
    ip = str(targets[0]).strip() if targets else ""
    verbose = bool(getattr(args, "verbose", False))
    yes = bool(getattr(args, "yes", False))  # argparse SUPPRESS default
    dry_run = bool(getattr(args, "dry_run", False) or getattr(args, "plan", False))
    local_fw = (getattr(args, "firmware", None) or "").strip()
    image_spec = (getattr(args, "image", None) or "").strip()
    if not local_fw and image_spec:
        from pathlib import Path

        if Path(image_spec).is_file():
            local_fw = image_spec
    interactive = (
        fmt == "table"
        and not dry_run
        and stdin_is_interactive()
        and not getattr(args, "quiet", False)
    )

    detection = _cli_detect(ip, interactive=interactive)
    routes = guide_pick(
        detection.board_target,
        detection.firmware,
        target_ip=ip,
        local_firmware_path=local_fw,
    ) if detection.board_target else ()

    # Wrong-model guard: a pinned file for a different board refuses here.
    if local_fw and detection.board_target:
        pinned = _pinned_board_for_file(local_fw)
        if pinned and pinned != _canonical_board(detection.board_target):
            plan = _wrong_model_refusal(detection, pinned, local_fw)
            _emit_plan(console, fmt, plan, verbose=verbose)
            return True

    preflight = None
    if detection.found and (ip or not interactive):
        preflight = _cli_preflight(ip, detection)

    if dry_run or not interactive:
        notes: list[str] = []
        if not dry_run:
            notes.append("Non-interactive session: rendering the plan only.")
            if yes and local_fw:
                notes.append(
                    "--yes will let the standard pipeline execute the "
                    "admitted pairing after this plan."
                )
        plan = build_dry_run_plan(
            detection,
            preflight=preflight,
            routes=routes,
            local_firmware_path=local_fw,
            verbose_notes=notes,
        )
        if (
            not dry_run
            and yes
            and local_fw
            and plan.chosen_route is not None
            and plan.chosen_route.badge in (BADGE_CERTIFIED, BADGE_UPGRADE, BADGE_EXPERIMENTAL)
        ):
            # Scripted --yes: hand the admitted pairing to the standard
            # pipeline — its own --yes authority executes it.
            setattr(args, "firmware", local_fw)
            setattr(args, "image", None)
            return False
        _emit_plan(console, fmt, plan, verbose=verbose)
        return True

    plan = run_guide(
        _cli_ask,
        detection,
        preflight=preflight,
        yes=yes,
        routes=routes,
    )
    if (
        plan.outcome == OUTCOME_READY
        and plan.chosen_route is not None
        and plan.chosen_route.badge in (BADGE_CERTIFIED, BADGE_UPGRADE, BADGE_EXPERIMENTAL)
        and local_fw
    ):
        setattr(args, "firmware", local_fw)
        setattr(args, "image", None)
        _emit_plan(console, fmt, plan, verbose=verbose)
        console.print(
            "\n[dim]Handing your confirmed choice to the standard install "
            "pipeline — its plan, gates and --yes authority apply.[/dim]"
        )
        return False
    _emit_plan(console, fmt, plan, verbose=verbose)
    if (
        plan.outcome == OUTCOME_READY
        and plan.chosen_route is not None
        and plan.chosen_route.badge in (BADGE_CERTIFIED, BADGE_UPGRADE)
        and not local_fw
    ):
        expected = plan.chosen_route.expected_filename or "the guide's named file"
        console.print(
            f"\n[cyan]Next:[/cyan] get the firmware file for this miner "
            f"({expected}) from D-Central, then run: "
            f"dcent install {ip or '<miner-address>'} --guide -f <that file>"
        )
    return True


def _emit_plan(console, fmt: str, plan: GuidePlan, *, verbose: bool) -> None:
    import json as _json

    if fmt in ("json", "csv"):
        print(_json.dumps(plan.to_dict(), indent=2))
        return
    for line in render_guide_plan_lines(plan, verbose=verbose):
        console.print(line)


def _cli_ask(prompt: str, choices: Sequence[str]) -> str:
    """Interactive prompt: numbered menu when choices exist, free text else."""
    from rich.console import Console
    from rich.prompt import Prompt

    console = Console()
    if not choices:
        return (Prompt.ask(f"[bold]{prompt}[/bold]", default="") or "").strip()
    console.print(f"[bold]{prompt}[/bold]")
    for i, label in enumerate(choices, start=1):
        console.print(f"  [cyan]{i}[/cyan]. {label}")
    # An empty or invalid remote-unlock answer must retain the stop choice.
    default = "2" if tuple(choices) == ("A", "B") else "1"
    raw = Prompt.ask("  Answer (number)", default=default, show_default=True)
    raw = (raw or "").strip()
    if raw.isdigit() and 1 <= int(raw) <= len(choices):
        return raw
    return default


def _cli_detect(ip: str, *, interactive: bool) -> GuideDetection:
    """DETECT seam: live read-only fingerprint, or the identify question walk."""
    if ip:
        import asyncio

        from dcent_toolbox.core.detector import detect_firmware
        from dcent_toolbox.core.device_capabilities import observations_from_miner
        from dcent_toolbox.core.miner import Miner

        async def _go():
            return await detect_firmware(Miner(ip=ip))

        try:
            miner = asyncio.run(_go())
        except Exception:  # noqa: BLE001 — any transport failure = not found
            return no_miner_refusal(ip)
        obs = observations_from_miner(miner)
        firmware = getattr(miner, "firmware", None)
        firmware_value = str(getattr(firmware, "value", firmware) or "unknown")
        confirmed = bool(getattr(miner, "confirmed_miner", False))
        known = firmware_value not in ("", "unknown")
        if not (confirmed or known):
            return no_miner_refusal(ip)
        return guide_detect_from_observation(
            obs.board_target,
            firmware=firmware_value,
            target=ip,
            how="live-fingerprint",
        )
    if interactive:
        from dcent_toolbox.core.identify_miner import run_interactive

        console_result = run_interactive(_cli_ask)
        if console_result.candidates:
            top = console_result.candidates[0]
            return guide_detect_from_observation(
                top.board_target,
                firmware="unknown",
                how="question-walk",
                confidence=console_result.confidence,
                note=(
                    "You told us about the miner; the install steps below "
                    "re-verify everything on the real machine before "
                    "anything happens."
                )
                if console_result.confidence != "high"
                else "",
            )
        return GuideDetection(
            found=False,
            how="question-walk",
            causes=NO_MINER_CAUSES,
            note=console_result.conflict,
        )
    return no_target_detection()


def _cli_preflight(ip: str, detection: GuideDetection) -> Optional[GuidePreflight]:
    """Run the read-only before-we-start checks and translate the rows."""
    import asyncio

    from dcent_toolbox.core.install_preflight import run_install_preflight

    try:
        report = asyncio.run(
            run_install_preflight(
                target=ip,
                model=detection.board_target or "",
                origin=detection.firmware or "",
            )
        )
    except Exception:  # noqa: BLE001 — preflight never blocks with a crash
        return None
    return translate_preflight(report.checks)
