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
    native_am1_sd_available,
)


__all__ = [
    "HomerStep",
    "HomerPlan",
    "build_homer_plan",
    "explain_state",
    "failure_explanation",
    "success_message",
    "sd_card_instructions",
    "is_s19k_homer_target",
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
    "am1-s9i": "s9i",
    "am1-s9j": "s9j",
    "am1-s9se": "s9se",
    "am1-s9k": "s9k",
    "am1-s11": "s11",
    "am1-s15": "s15",
    "am1-t15": "t15",
    "am2-s17": "s17",
    "am2-s19": "s19",
    "am2-s19pro": "s19pro",
    "am2-s19jpro-zynq": "s19jpro",
    "am3-bb-s19jpro": "s19jpro",
}


def _native_sd_command(board_target: str, payload: str) -> str:
    return f"dcent sdcard install --board-target {board_target} --payload {payload}"


def sd_card_instructions(board_target: str) -> list[str]:
    """Exact, ordered, plain-language SD-card steps for a board.

    The brief's SD requirement: download → write → insert → boot, tied to the
    exact model + control board. Honestly gated by the SD classification — for a
    board where SD is not a shippable path we say so instead of inventing steps.
    """
    label = human_board_label(board_target)
    sd = classify(board_target, InstallMethod.SD_CARD)
    if board_target in {"am1-s15", "am1-t15"} and native_am1_sd_available(board_target):
        command = _native_sd_command(board_target, "<image.img>")
        return [
            f"1. Select the published signed SD image for {label} and keep its .img.sig beside it.",
            "2. If you are using a locally built candidate, keep its original .manifest.json beside it. "
            "Toolbox requires qualified_full_candidate=true for the reviewed boot, runtime and root image. "
            f"To prepare a separate copy, run `dcent sdcard bm1391 prepare --board-target {board_target} "
            "--image <candidate/dcentos-sd.img> --output <new-directory>`.",
            f"3. Preview the image with `{command} --dry-run`. When verification succeeds, "
            f"write with `{command} --device <sd-device>` or select the image and device in the SD-card wizard. "
            "Both paths revalidate the image before writing.",
            "4. Optional SSH: copy your Ed25519 public key to DCENT_SSH_KEY.pub on FAT before first boot. "
            "Only the public key belongs there; dashboard passwords are separate.",
            "5. Power off and use the SD-labelled boot selection for the exact S15/T15 controller PCB. "
            "Physical selector positions remain unverified; follow that board's silkscreen.",
            "6. Insert the card and boot to the idle dashboard. Complete setup, save a pool and select Start Mining. "
            "Keep the card inserted; cold boot, hashing and cooling still require physical qualification.",
            "7. Updates use dcent sdcard bm1391 update with a clean offline full-card snapshot and its original manifest "
            "to preserve all SD data. Recovery makes a fresh card; remove SD and restore the original boot selection "
            "to return to the installed NAND firmware. See docs/BM1391_SD.md.",
        ]
    if native_am1_sd_available(board_target):
        command = _native_sd_command(board_target, "<image-or-directory>")
        boot_note = (" For S9i and S9j, use a corrected image with FPGA loadb in its boot environment."
                     if board_target in {"am1-s9i", "am1-s9j"} else "")
        steps = [
            f"1. Select the beta SD image and matching .img.sig for {label}, or a complete native image bundle.{boot_note}",
            f"2. Verify the exact target and image locally with `{command} --dry-run`.",
            f"3. After verification, write with `{command} --device <sd-device>` or select the image and device in the "
            "SD-card wizard. Both paths check the image again and verify the write by reading the card back.",
        ]
        if board_target in {"am1-s9se", "am1-s9k"}:
            steps.append("4. Optional SSH: copy your Ed25519 public key to DCENT_SSH_KEY.pub on the card's FAT partition before first boot. "
                         "It is saved on SD data; dashboard passwords are separate.")
        else:
            steps.append("4. Complete dashboard setup after boot; use the image's operator SSH provisioning instructions if needed.")
        steps.extend([
            "5. Power off and select SD boot using the exact control board's boot selector/silkscreen. "
            "C43 selector positions must be checked on that board; the S9 JP4 diagram does not identify them." if board_target in {"am1-s9se", "am1-s9k"}
            else "5. Power off and select SD boot using the exact S9i/S9j controller's boot selector and board guide.",
            "6. Insert the card, power on, complete dashboard setup, save a pool and select Start Mining. Keep the card inserted.",
            "7. To return to the installed firmware, power off, remove the card and restore the original boot selection.",
            "This is an experimental native SD route; physical hashing and cooling qualification remain with the tester.",
        ])
        return steps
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
    from dcent_toolbox.core.current_sd_install import TARGETS as signed_sd_targets
    from dcent_toolbox.core.installer import canonical_external_media_target

    native_target = canonical_external_media_target(board_target)
    if native_target in signed_sd_targets:
        payload = "<image-or-boot-directory>" if native_target == "am1-s9" else "<signed-sd-image.img>"
        local_build = (" For a local build, the installer also accepts the complete DCENT_OS S9 boot directory."
                       if native_target == "am1-s9" else "")
        command = _native_sd_command(native_target, payload)
        media_steps = [
            f"1. Download the signed DCENT_OS public-beta SD image for {label} and keep its .img.sig beside it.{local_build}",
            f"2. For a download, check the published SHA256. Verify the selected payload locally with `{command} --dry-run`.",
            f"3. After verification, select the correct removable SD device and run `{command} --device <sd-device>`. "
            "The installer checks the image again and verifies the write by reading the card back.",
        ]
    else:
        media_steps = [
            f"1. Download or otherwise obtain the named DCENT_OS public-beta SD image for {label}.",
            "2. Obtain the published SHA256 for that exact board image.",
            "3. Select the correct removable SD device and run "
            "`dcent sdcard write <file.img> --device <sd-device> --expected-sha256 <published-sha256>`. "
            "The writer checks the expected digest, refuses the system disk and verifies the card by reading it back.",
        ]
    experimental = sd.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL
    steps: list[str] = [
        *media_steps,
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
    #: P0 S19k honesty overlay (empty for non-S19k boards).
    lab_only_banner: str = ""
    honesty_gates: tuple[str, ...] = ()
    honesty_tracks: tuple[str, ...] = ()
    s19k_honesty: dict = field(default_factory=dict)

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
            "lab_only_banner": self.lab_only_banner,
            "honesty_gates": list(self.honesty_gates),
            "honesty_tracks": list(self.honesty_tracks),
            "s19k_honesty": dict(self.s19k_honesty),
            # Locked top-level flags when S19k honesty is present.
            **(
                {
                    "customer_writable": self.s19k_honesty.get("customer_writable"),
                    "flash_allowed": self.s19k_honesty.get("flash_allowed"),
                    "route_status": self.s19k_honesty.get("route_status"),
                    "mining_claimed": self.s19k_honesty.get("mining_claimed"),
                    "board_family": self.s19k_honesty.get("board_family"),
                }
                if self.s19k_honesty
                else {}
            ),
        }

    def render_lines(self) -> list[str]:
        """Render the flow as plain terminal lines (no color markup)."""
        lines = [self.headline, ""]
        if self.lab_only_banner:
            lines.append(self.lab_only_banner)
            lines.append("")
        if self.honesty_gates:
            lines.append("Gates: " + "; ".join(self.honesty_gates))
        if self.honesty_tracks:
            for t in self.honesty_tracks:
                lines.append(f"  · {t}")
            lines.append("")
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



def is_s19k_homer_target(board_target: str) -> bool:
    """True when Homer must use the S19k lab-only honesty overlay."""
    from dcent_toolbox.core.s19k_honesty import is_s19k_board_target

    return is_s19k_board_target(board_target)


def _homer_stock_first_install_blocked(board_target: str) -> bool:
    """True when Homer must not name a stock first-install capsule."""
    from dcent_toolbox.core.stock_s19_first_install import (
        classify_s19_sku,
        is_stock_first_install_block_sku,
    )

    return is_stock_first_install_block_sku(
        classify_s19_sku(board_target=board_target)
    )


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
    expected_filenames: tuple[str, ...] = (),
    artifact_status: str = "",
    artifact_present: bool = False,
    artifact_inspected: bool = False,
    artifact_inspect_ok: bool = False,
    fetch_status: str = "",
    firmware: str = "",
) -> HomerPlan:
    """Build the one-flow install narrative for a detected board.

    ``signed_artifact_available``/``backup_ready`` are what the caller observed;
    when unknown, pass ``None``/``False`` and the checklist shows a "to do".
    ``expected_filenames`` / ``artifact_status`` come from the plan-only
    locator: Homer must name those files, not defer to a second command.
    """
    label = human_board_label(board_target)
    options = classifications_for(board_target)
    rec = recommended_method(board_target, network_reachable=network_reachable)
    rec_cls = options[rec] if rec is not None else None

    s19k_overlay = None
    if is_s19k_homer_target(board_target):
        from dcent_toolbox.core.s19k_honesty import s19k_homer_overlay

        s19k_overlay = s19k_homer_overlay(
            board_target,
            firmware=firmware,
            network_reachable=network_reachable,
        )

    headline = f"Found: {label}."
    if s19k_overlay is not None:
        headline = s19k_overlay["headline"]
    elif rec is None:
        headline += " DCENT_OS install is not supported for it yet."

    rec_display = rec.display if rec is not None else "—"
    rec_conf = rec_cls.confidence_label if rec_cls is not None else "Not supported yet"
    if s19k_overlay is not None:
        rec_display = s19k_overlay["recommended_method_display"]
        rec_conf = s19k_overlay["recommended_confidence"]

    # Signed-artifact + backup checklist statuses.
    named = ", ".join(expected_filenames[:4])
    loc_status = (artifact_status or "").strip().lower()
    have_file = (
        artifact_present
        or signed_artifact_available is True
        or loc_status == "found"
    )
    fetch_note = ""
    if (fetch_status or "") == "no_verified_url":
        fetch_note = (
            " No verified public URL is published; Toolbox will not invent one."
        )
    elif (fetch_status or "") == "refused":
        fetch_note = " The offered download URL was refused."
    if loc_status == "ambiguous":
        art_status, art_detail = "blocked", (
            "Control board is not unique — refusing to name one signed package."
        )
    elif board_target == "am2-s19":
        art_status, art_detail = "blocked", (
            "Stock base S19 has no customer signed package. "
            "Do not use an S19 Pro, S19j Pro, or XIL3 file."
            + fetch_note
        )
    elif _homer_stock_first_install_blocked(board_target):
        art_status, art_detail = "blocked", (
            "This SKU is not a customer stock first-install path. "
            "T21 is not S19. S21 CVitek / S21 Hydro is not S19. "
            "A sysupgrade filename is not first-install authority."
            + fetch_note
        )
    elif have_file and named:
        art_status, art_detail = "ok", (
            f"Local file matches expected name ({named}). "
            "Filename match is not a signature."
            + fetch_note
        )
    elif have_file:
        art_status, art_detail = "ok", (
            "A local file matches the expected package name. "
            "Filename match is not a signature."
            + fetch_note
        )
    elif named:
        art_status, art_detail = "blocked", (
            f"Need a local signed package named {named}."
            + fetch_note
            + " After you have the file, run `dcent package inspect <path>`."
        )
    elif loc_status in {"missing", "unsupported"} or signed_artifact_available is False:
        art_status, art_detail = "blocked", (
            "No signed DCENT_OS customer package is published for this exact "
            "control board yet."
            + fetch_note
        )
    else:
        art_status, art_detail = "todo", (
            f"Name the expected signed package with `dcent artifact --board {board_target}` "
            "then `dcent package inspect` the local file. Toolbox does not invent a download URL."
            + fetch_note
        )
    if have_file and artifact_inspect_ok:
        verify_status, verify_detail = (
            "ok",
            "Local package inspected and pin-verified. Install stays plan-only.",
        )
        write_status, write_detail = (
            "todo",
            "Package is present and inspected. Next is `dcent install <ip> --plan`. "
            "Nothing is written from this checklist.",
        )
    elif have_file and artifact_inspected:
        verify_status, verify_detail = (
            "blocked",
            "Local file was inspected and is not a pin-verified signed package.",
        )
        write_status, write_detail = (
            "blocked",
            "Install waits until a pin-verified signed package is present. "
            "Nothing is written.",
        )
    elif have_file:
        verify_status, verify_detail = (
            "blocked",
            "File is present but has not passed `dcent package inspect`.",
        )
        write_status, write_detail = (
            "blocked",
            "Install waits until the signed package is inspected. Nothing is written.",
        )
    else:
        verify_status, verify_detail = (
            "blocked",
            "Signature check waits until the named signed package is present and inspected.",
        )
        write_status, write_detail = (
            "blocked",
            "Install waits until the signed package is present and inspected. "
            "Nothing is written.",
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
        HomerStep(6, "Inspect the local package",
                  verify_detail, verify_status),
        HomerStep(7, "Install",
                  write_detail, write_status),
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
        next_action = "Run: dcent install <your-miner-ip> --plan"
    elif rec is InstallMethod.SD_CARD:
        model = _SD_GUIDE_MODEL.get(board_target, "<your-model>")
        next_action = f"Follow the SD steps above (jumper: dcent sdcard guide --model {model})"
    elif rec is InstallMethod.UART_RESCUE:
        next_action = "Run: dcent uart plan --board " + board_target
    else:
        next_action = "Run: dcent detect <your-miner-ip> (inspection only)"

    lab_banner = ""
    honesty_gates: tuple[str, ...] = ()
    honesty_tracks: tuple[str, ...] = ()
    honesty_dict: dict = {}
    if s19k_overlay is not None:
        lab_banner = s19k_overlay["banner"]
        honesty_gates = tuple(s19k_overlay["gates"])
        honesty_tracks = tuple(s19k_overlay["tracks"])
        honesty_dict = dict(s19k_overlay["honesty"])
        risk = s19k_overlay["risk_warning"]
        rollback = s19k_overlay["rollback_note"]
        next_action = s19k_overlay["next_action"]
        # Replace terminal "You are mining" step — never admit mining on S19k P0.
        steps_list = list(steps)
        if steps_list and steps_list[-1].number == 9:
            steps_list[-1] = HomerStep(
                9,
                s19k_overlay["terminal_step_title"],
                s19k_overlay["terminal_step_detail"],
                "warn",
            )
        # Method step: lab dual-track, not blank unsupported.
        steps_list[2] = HomerStep(
            3,
            "Pick the lab track (not customer-ready)",
            (
                f"{lab_banner}. Track1 Braiins SSH tmp (tryable_beta) or Track2 "
                "Stock Bitmain first-install (planner only). "
                "Not customer install / not stock. flash_allowed=false on both tracks today."
            ),
            "warn",
        )
        steps = tuple(steps_list)
        # Keep recommended_method None so we do not imply a shippable OTA,
        # but confidence/display already carry the lab track label.
        rec = None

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
        lab_only_banner=lab_banner,
        honesty_gates=honesty_gates,
        honesty_tracks=honesty_tracks,
        s19k_honesty=honesty_dict,
    )
