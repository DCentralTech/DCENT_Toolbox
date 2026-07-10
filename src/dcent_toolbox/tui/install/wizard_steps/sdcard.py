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

from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classify,
    human_board_label,
)
from dcent_toolbox.core.install_ux import sd_card_instructions

# Model token for the per-board jumper guide command (mirrors install_ux).
_SD_GUIDE_MODEL: dict[str, str] = {
    "am1-s9": "s9",
    "am1-s11": "s11",
    "am1-s15": "s15",
    "am2-s17": "s17",
    "am2-s19": "s19",
    "am2-s19pro": "s19pro",
    "am2-s19jpro-zynq": "s19jpro",
    "am2-s19jpro": "s19jpro",
    "am3-bb-s19jpro": "s19jpro",
}


def _board_target(state: dict[str, Any]) -> str:
    targets: list[str] = state.get("targets") or []
    if not targets:
        return ""
    ctx = (state.get("contexts") or {}).get(targets[0]) or {}
    return str(ctx.get("family") or "")


class SdCardStep:
    STEP_KEY = "sdcard"
    STEP_TITLE = "SD card"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        bt = _board_target(state)
        label = human_board_label(bt) if bt else "your miner"
        sd_cls = classify(bt, InstallMethod.SD_CARD) if bt else None

        lines: list[str] = [
            f"[bold green]SD card — the easiest, fully reversible way to run "
            f"DCENT_OS on your {label}.[/bold green]",
            "",
        ]

        supported = sd_cls is not None and sd_cls.klass in (
            MethodClass.PUBLIC_BETA_SUPPORTED,
            MethodClass.PUBLIC_BETA_EXPERIMENTAL,
        )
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
            f"  • [bold]{guide_cmd}[/bold] — the exact jumper + position for "
            "this control board."
        )
        lines.append(
            "  • [bold]dcent sdcard write <your-sd-device> --image "
            "<file.img> --verify[/bold] — write the card safely (it refuses "
            "your system disk and reads the card back to check the write)."
        )
        lines.append(
            "  • Prefer a GUI? balenaEtcher or Rufus write the image just as "
            "well."
        )
        lines.append("")
        lines.append(
            "[bold green]To undo at any time:[/bold green] power off, remove "
            "the card, move the jumper back — you are exactly where you "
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
