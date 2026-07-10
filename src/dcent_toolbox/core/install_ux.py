# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Homer-friendly install narrative — plain language over the honest matrix.

The install pipeline speaks a precise developer vocabulary (``state=blocked``,
``proof_scope=management_reachable_only``, proof ladders). A non-expert ("Homer")
needs the same truth in plain words: *what did we find, what's the best way to
install, is it safe, what happens if it fails, and how do I know it worked.*

This module is the pure, fully-testable translation layer. It reads the single
source of truth (:mod:`dcent_toolbox.core.install_methods`) so the friendly copy
can never claim more than the matrix allows. It renders the one "Install
DCENT_OS" flow as an ordered, plain-language checklist and maps developer states
to sentences a first-time user understands.

No I/O, no device contact — the caller supplies what it observed
(``network_reachable`` / ``signed_artifact_available`` / ``backup_ready``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classifications_for,
    classify,
    human_board_label,
    recommended_method,
)


__all__ = [
    "HomerStep",
    "HomerPlan",
    "build_homer_plan",
    "explain_state",
    "failure_explanation",
    "success_message",
    "sd_card_instructions",
]

# Plain-language rendering of the developer envelope states.
_STATE_PLAIN: dict[str, str] = {
    "blocked": "We stopped before changing anything because a safety check did "
               "not pass. Your miner is untouched.",
    "not_ready": "This miner is not ready to install yet.",
    "dry_run_ready": "This is a preview — nothing on your miner has been changed.",
    "confirmation_required": "Everything checks out. We just need your go-ahead "
                             "to start.",
    "executed": "The install ran.",
    "completed": "Done — the install finished.",
    "failed": "The install did not finish. Your miner should still be on its "
              "previous firmware.",
    "not_started": "The install has not started.",
}

# Plain-language rendering of the developer proof-scope states.
_PROOF_PLAIN: dict[str, str] = {
    "not_target_contacted": "We have not contacted your miner yet.",
    "management_reachable_only": "We could reach your miner but did not change "
                                 "anything on it.",
    "execution_attempted_only": "We started the steps but cannot yet confirm the "
                                "result.",
    "exact_target_lab_only": "This has only been proven in the lab so far.",
    "evidence_gap_target_blocked": "This exact unit is on our do-not-touch list "
                                   "until we can verify it safely.",
}


def explain_state(state: str, proof_scope: str = "") -> str:
    """Turn a developer ``state`` (+ optional proof scope) into plain language."""
    parts = [_STATE_PLAIN.get((state or "").strip(), f"Status: {state}.")]
    ps = _PROOF_PLAIN.get((proof_scope or "").strip())
    if ps:
        parts.append(ps)
    return " ".join(parts)


def failure_explanation(state: str, reason: str = "") -> str:
    """A reassuring, honest failure sentence + what to do next."""
    base = explain_state(state)
    tail = (
        " Keep your recovery SD card / UART cable handy — you can always put "
        "the miner back the way it was."
    )
    if reason:
        return f"{base} ({reason}).{tail}"
    return base + tail


def success_message(human_label: str) -> str:
    """The terminal 'you are mining' state."""
    return (
        f"✅ Your {human_label} is now running DCENT_OS — you are mining. "
        "Open the dashboard to watch your hashrate."
    )


# Short model token for `dcent sdcard guide --model <m>` (single source for the
# per-board jumper position, so we don't duplicate the jumper table here).
_SD_GUIDE_MODEL: dict[str, str] = {
    "am1-s9": "s9",
    "am1-s11": "s11",
    "am1-s15": "s15",
    "am2-s17": "s17",
    "am2-s19": "s19",
    "am2-s19pro": "s19pro",
    "am2-s19jpro-zynq": "s19jpro",
    "am3-bb-s19jpro": "s19jpro",
}


def sd_card_instructions(board_target: str) -> list[str]:
    """Exact, ordered, plain-language SD-card steps for a board.

    The brief's SD requirement: download → write → insert → boot, tied to the
    exact model + control board. Honestly gated by the SD classification — for a
    board where SD is not a shippable path we say so instead of inventing steps.
    """
    label = human_board_label(board_target)
    sd = classify(board_target, InstallMethod.SD_CARD)
    if sd.klass not in (MethodClass.PUBLIC_BETA_SUPPORTED,
                        MethodClass.PUBLIC_BETA_EXPERIMENTAL):
        return [
            f"SD card is not a supported install path for {label} "
            f"({sd.confidence_label.lower()}). {sd.reason}",
        ]

    model = _SD_GUIDE_MODEL.get(board_target, "")
    guide_cmd = (
        f"dcent sdcard guide --model {model}" if model else "dcent sdcard guide"
    )
    experimental = sd.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL
    steps: list[str] = [
        f"1. Download the DCENT_OS public-beta SD image for {label} from the "
        "official DCENT_OS downloads page.",
        "2. Check the download's SHA256 matches the number published next to it "
        "(the installer refuses an image whose signature does not verify).",
        "3. Write the image to an SD card (8 GB+ is plenty) with balenaEtcher or "
        "Rufus — or run: dcent sdcard write <your-sd-device> --image <file.img> "
        "--verify  (it refuses your system disk and reads the card back to check "
        "the write).",
        f"4. Set the SD-boot jumper on your control board. Run `{guide_cmd}` for "
        "the exact jumper and position for this board.",
        "5. Insert the card and power the miner on — it boots DCENT_OS from the "
        "SD card without touching the firmware already on the miner.",
        "6. To go back: power off, remove the card, move the jumper back — your "
        "original firmware is untouched.",
    ]
    if experimental:
        steps.insert(
            0,
            "⚠ SD boot for this board is EXPERIMENTAL (not yet witnessed from a "
            "cold power-on). Keep a recovery path ready before you rely on it.",
        )
    return steps


@dataclass(frozen=True)
class HomerStep:
    """One plain-language row in the single install flow."""

    number: int
    title: str
    detail: str
    status: str  # "ok" | "ready" | "warn" | "todo" | "blocked"

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "title": self.title,
            "detail": self.detail,
            "status": self.status,
        }


@dataclass(frozen=True)
class HomerPlan:
    """The whole 'Install DCENT_OS' flow, in plain language, honestly scoped."""

    board_target: str
    human_label: str
    headline: str
    recommended_method: Optional[str]  # InstallMethod value or None
    recommended_method_display: str
    recommended_confidence: str
    method_options: dict = field(default_factory=dict)
    steps: tuple[HomerStep, ...] = ()
    risk_warning: str = ""
    rollback_note: str = ""
    next_action: str = ""
    #: Exact download→write→insert→boot SD steps, present only when SD card is a
    #: shippable path for this board (empty otherwise).
    sd_instructions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "board_target": self.board_target,
            "human_label": self.human_label,
            "headline": self.headline,
            "recommended_method": self.recommended_method,
            "recommended_method_display": self.recommended_method_display,
            "recommended_confidence": self.recommended_confidence,
            "method_options": self.method_options,
            "steps": [s.to_dict() for s in self.steps],
            "risk_warning": self.risk_warning,
            "rollback_note": self.rollback_note,
            "next_action": self.next_action,
            "sd_instructions": list(self.sd_instructions),
        }

    def render_lines(self) -> list[str]:
        """Render the flow as plain terminal lines (no color markup)."""
        lines = [self.headline, ""]
        if self.recommended_method:
            lines.append(
                f"Recommended: {self.recommended_method_display} "
                f"({self.recommended_confidence})"
            )
        else:
            lines.append(
                "Recommended: none yet — DCENT_OS install is not supported for "
                "this exact miner + control board yet."
            )
        lines.append("")
        for step in self.steps:
            # Non-bracket marks: "[x]" collides with Rich markup parsing.
            mark = {
                "ok": "✓", "ready": "✓", "warn": "!",
                "todo": "·", "blocked": "✗",
            }.get(step.status, "·")
            lines.append(f" {mark} {step.number}. {step.title} — {step.detail}")
        if self.risk_warning:
            lines += ["", f"⚠ {self.risk_warning}"]
        if self.rollback_note:
            lines.append(f"↩ {self.rollback_note}")
        if self.sd_instructions:
            lines += ["", "SD card — exact steps:"]
            lines += [f"   {s}" for s in self.sd_instructions]
        if self.next_action:
            lines += ["", f"Next: {self.next_action}"]
        return lines


def _method_status(klass: MethodClass) -> str:
    if klass is MethodClass.PUBLIC_BETA_SUPPORTED:
        return "ok"
    if klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL:
        return "warn"
    if klass in (MethodClass.DEVELOPER_PREVIEW, MethodClass.DRY_RUN_ONLY):
        return "todo"
    return "blocked"


def build_homer_plan(
    board_target: str,
    *,
    network_reachable: bool = True,
    signed_artifact_available: Optional[bool] = None,
    backup_ready: bool = False,
) -> HomerPlan:
    """Build the one-flow install narrative for a detected board.

    ``signed_artifact_available``/``backup_ready`` are what the caller observed;
    when unknown, pass ``None``/``False`` and the checklist shows a "to do".
    """
    label = human_board_label(board_target)
    options = classifications_for(board_target)
    rec = recommended_method(board_target, network_reachable=network_reachable)
    rec_cls = options[rec] if rec is not None else None

    headline = f"Found: {label}."
    if rec is None:
        headline += " DCENT_OS install is not supported for it yet."

    rec_display = rec.display if rec is not None else "—"
    rec_conf = rec_cls.confidence_label if rec_cls is not None else "Not supported yet"

    # Signed-artifact + backup checklist statuses.
    if signed_artifact_available is True:
        art_status, art_detail = "ok", "A signed firmware image is available."
    elif signed_artifact_available is False:
        art_status, art_detail = "blocked", (
            "No signed firmware image is available for this miner yet."
        )
    else:
        art_status, art_detail = "todo", (
            "We will pick and verify the correct signed image for you."
        )
    backup_status = "ok" if backup_ready else "todo"
    backup_detail = (
        "A full backup + recovery path is ready."
        if backup_ready else
        "Make a full backup and keep a recovery SD card / UART cable ready first."
    )

    # Recommended-method step wording.
    if rec is InstallMethod.NETWORK_OTA:
        method_step = HomerStep(
            3, "Pick the easiest way to install",
            "Install straight over your network from the Toolbox — no cable, no "
            "SD card. This is the recommended path for this miner.",
            _method_status(rec_cls.klass) if rec_cls else "todo")
    elif rec is InstallMethod.SD_CARD:
        method_step = HomerStep(
            3, "Pick the easiest way to install",
            "Use an SD card: we generate the exact image and give you "
            "download / write / insert / boot steps.",
            _method_status(rec_cls.klass) if rec_cls else "todo")
    elif rec is InstallMethod.UART_RESCUE:
        method_step = HomerStep(
            3, "Pick the easiest way to install",
            "Advanced UART rescue with a D-Central USB-to-UART cable. This is a "
            "recovery path — follow the guided steps carefully.",
            "todo")
    else:
        method_step = HomerStep(
            3, "Pick the easiest way to install",
            "No supported install method for this exact miner + control board "
            "yet. The Toolbox can still detect and inspect it.",
            "blocked")

    steps = (
        HomerStep(1, "Find your miner",
                  "The Toolbox scans your network and finds the miner.", "ok"),
        HomerStep(2, "Identify the board",
                  f"We detected: {label}.", "ok"),
        method_step,
        HomerStep(4, "Safety checklist",
                  backup_detail, backup_status),
        HomerStep(5, "Get the right firmware",
                  art_detail, art_status),
        HomerStep(6, "Check the firmware is genuine",
                  "We verify the image signature before anything is written. If "
                  "it does not match, we stop.", "ready"),
        HomerStep(7, "Install",
                  "We write to the spare slot and show progress, so your working "
                  "firmware stays intact until the new one is proven.", "ready"),
        HomerStep(8, "If something goes wrong",
                  "We explain the problem in plain words and how to recover.",
                  "ready"),
        HomerStep(9, "You are mining",
                  "When the miner boots DCENT_OS and starts hashing, you are "
                  "done.", "ready"),
    )

    # Risk + rollback wording keyed to the recommended method's honesty.
    risk = ""
    rollback = (
        "You can always roll back with your recovery SD card or UART cable."
    )
    if rec_cls is not None and rec_cls.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL:
        risk = (
            "This miner is EXPERIMENTAL in the public beta. Only continue if you "
            "have a full backup and a recovery cable — there is no automatic "
            "rollback on some control boards."
        )
    elif rec is None:
        risk = (
            "Do not try to flash this miner yet — we do not have a verified, safe "
            "install path for this exact model + control board."
        )
        rollback = ""

    # Exact SD steps whenever SD is the recommended path (or the network path is
    # unavailable but SD is shippable) — the brief's "generate exact
    # image/download/write/insert/boot instructions" requirement.
    sd_instructions: tuple[str, ...] = ()
    if rec is InstallMethod.SD_CARD:
        sd_instructions = tuple(sd_card_instructions(board_target))

    if rec is InstallMethod.NETWORK_OTA:
        next_action = "Run: dcent install <your-miner-ip>"
    elif rec is InstallMethod.SD_CARD:
        model = _SD_GUIDE_MODEL.get(board_target, "<your-model>")
        next_action = f"Follow the SD steps above (jumper: dcent sdcard guide --model {model})"
    elif rec is InstallMethod.UART_RESCUE:
        next_action = "Run: dcent uart plan --board " + board_target
    else:
        next_action = "Run: dcent detect <your-miner-ip> (inspection only)"

    return HomerPlan(
        board_target=board_target,
        human_label=label,
        headline=headline,
        recommended_method=rec.value if rec is not None else None,
        recommended_method_display=rec_display,
        recommended_confidence=rec_conf,
        method_options={m.value: c.to_dict() for m, c in options.items()},
        steps=steps,
        risk_warning=risk,
        rollback_note=rollback,
        next_action=next_action,
        sd_instructions=sd_instructions,
    )
