# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD-card branch — the terminal, reversible "boot from a card" guidance.

Reached only when the operator picks **SD card** on the Method step. SD boot
is inherently an off-device action (you write a card and set a jumper on the
control board — the Toolbox can't do that over the wire), so this step is a
plain, ordered walkthrough rather than a live pipeline. It exists so a novice
never has to leave the wizard to find out *what to actually do*.

Every line is honest by construction: the exact steps come from
:func:`dcent_toolbox.core.install_ux.sd_card_instructions`, which reads the
single-source install matrix — for a board where SD is not a shippable path it
says so instead of inventing steps. The reversibility promise ("nothing is
written to your miner") is the load-bearing safety fact for this path.
"""

from __future__ import annotations

from typing import Any

from dcent_toolbox.core.amlogic_native_sd import TARGET as CLASSIC_TARGET
from dcent_toolbox.core.flash_readiness import stock_boot_input_preview
from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classify,
    human_board_label,
    native_am1_sd_available,
)
from dcent_toolbox.core.install_ux import sd_card_instructions

# Model token for the per-board jumper guide command (mirrors install_ux).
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
    "am2-s19jpro": "s19jpro",
    "am3-bb-s19jpro": "s19jpro",
}


def _board_target(state: dict[str, Any]) -> str:
    from .method import _board_target as selected_board_target
    return selected_board_target(state)


class SdCardStep:
    STEP_KEY = "sdcard"
    STEP_TITLE = "SD card"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        bt = _board_target(state)
        label = human_board_label(bt) if bt else "your miner"
        sd_cls = classify(bt, InstallMethod.SD_CARD) if bt else None

        lines: list[str] = [
            f"[bold green]SD card options for {label}.[/bold green]",
            "",
        ]
        if preview := stock_boot_input_preview(bt):
            lines.append("[bold]Verify the original stock package on this computer.[/bold]")
            lines.extend(f"  {source}" for source in preview["source_artifacts"])
            lines.extend([
                "", preview["plan_command"], "",
                "After a successful preview, replace --dry-run with --output <new-directory> to export the boot files.",
                "These steps use ordinary files. Physical SD boot and persistent installation require separate qualification.",
            ])
            if bt != "am2-s19a":
                return "\n".join(lines)
            lines.append("The signed S19a SD inspection has console-only evidence.")

        # A local signed-image inspector remains useful even when physical
        # boot qualification is still Developer Preview. Reuse the install
        # planner's exact-target/policy join instead of another model list.
        from dcent_toolbox.core.current_sd_install import TARGETS as signed_sd_targets
        from dcent_toolbox.core.installer import canonical_external_media_target, external_media_inspection_hint
        from dcent_toolbox.core.native_sd_journey import MODELS as local_sd_models

        exact_target = canonical_external_media_target(bt)
        inspection_hint = external_media_inspection_hint(bt.partition("-")[0], bt)
        if inspection_hint:
            lines.extend([
                "[bold]Review your signed SD image on this computer:[/bold]",
                inspection_hint,
                "",
            ])
            if exact_target == CLASSIC_TARGET:
                lines.extend([
                    "For guided card preparation, return to the main screen and press Ctrl+D.",
                    "Choose S19j Pro Classic (Amlogic A113D / BHB42601 PIC) and select the signed native-sd.img.zip.",
                    "Physical stock boot and rollback qualification remain pending.",
                ])
                return "\n".join(lines)
        if exact_target in signed_sd_targets:
            lines.extend([
                "Use 'native-sd-first-boot' in the command palette to prepare pools and network settings for a fresh signed image.",
                "",
            ])
        if exact_target in local_sd_models.values():
            lines.extend([
                "[bold]Prepare or recover SD image files on this computer.[/bold]",
                "Search the command palette for 'native-sd-files'.",
                "For a signed copy that was interrupted, choose a resume action and enter the recorded image SHA-256.",
                "",
            ])

        supported = native_am1_sd_available(bt) or (sd_cls is not None and sd_cls.klass in (
            MethodClass.PUBLIC_BETA_SUPPORTED,
            MethodClass.PUBLIC_BETA_EXPERIMENTAL,
        ))
        if not supported:
            reason = sd_cls.reason if sd_cls is not None else ""
            conf = sd_cls.confidence_label if sd_cls is not None else "Not supported yet"
            lines.append(
                f"[yellow]SD card is {conf.lower()} for this board.[/yellow] "
                f"{reason}"
            )
            lines.append("")
            lines.append(
                "[dim]Press Backspace to pick the Network install method, or "
                "Esc to close.[/dim]"
            )
            return "\n".join(lines)

        lines.append(
            "[bold]Nothing is written to your miner.[/bold] The card boots "
            "DCENT_OS on its own; your existing firmware is left completely "
            "untouched."
        )
        lines.append("")
        lines.append("[bold]Step by step:[/bold]")
        for step in sd_card_instructions(bt):
            lines.append(f"  {step}")

        model = _SD_GUIDE_MODEL.get(bt, "")
        guide_cmd = (
            f"dcent sdcard guide --model {model}" if model
            else "dcent sdcard guide"
        )
        lines.append("")
        lines.append("[bold]Handy commands:[/bold]")
        lines.append(
            f"  • [bold]{guide_cmd}[/bold] — the boot procedure and known selector details for this control board."
        )
        lines.append("")
        lines.append(
            "[bold green]To undo at any time:[/bold green] power off, remove "
            "the card, restore the original boot selection — you are exactly where you "
            "started."
        )
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        # Terminal, informational step — Enter closes the wizard. No device is
        # ever contacted from here.
        return True

    @staticmethod
    def hint() -> str:
        return (
            "Enter to finish · Backspace to choose a different method · "
            "Esc to close."
        )


__all__ = ["SdCardStep"]
