# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Terminal USB-OTG recovery guidance for exact Amlogic targets.

The wizard never drives the physical recovery transport. It presents the
exact model-bound dry-run command and leaves the destructive live-burn gate to
the dedicated ``amlogic-unlock`` command.
"""

from __future__ import annotations

from typing import Any

from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classify,
    human_board_label,
)


_MODEL_BY_TARGET: dict[str, str] = {
    "am3-aml-s19jpro": "S19j Pro",
    "am3-aml-s19jproplus": "S19j Pro+",
    "am3-aml-s19jxp": "S19j XP",
    "am3-aml-s19xp": "S19 XP",
    "am3-aml-s19kpro": "S19k Pro",
    "am3-aml-s21": "S21",
    "am3-aml-s21pro": "S21 Pro",
    "am3-aml-s21xp": "S21 XP",
    "am3-aml-t21": "T21",
    "amlogic-s19j": "S19j Pro",
    "amlogic-s19jproplus": "S19j Pro+",
    "amlogic-s19jxp": "S19j XP",
    "amlogic-s19xp": "S19 XP",
    "amlogic-s19k": "S19k Pro",
    "amlogic-s21": "S21",
    "amlogic-s21pro": "S21 Pro",
    "amlogic-s21xp": "S21 XP",
    "amlogic-t21": "T21",
}


def _selection(state: dict[str, Any]) -> tuple[str, str]:
    targets: list[str] = state.get("targets") or []
    if not targets:
        return "", ""
    ip = targets[0]
    context = (state.get("contexts") or {}).get(ip) or {}
    return ip, str(context.get("family") or "")


class UsbOtgStep:
    STEP_KEY = "usb_otg"
    STEP_TITLE = "USB-OTG"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        ip, board_target = _selection(state)
        label = human_board_label(board_target) if board_target else "your miner"
        cell = classify(board_target, InstallMethod.USB_OTG) if board_target else None
        supported = cell is not None and cell.klass in {
            MethodClass.DEVELOPER_PREVIEW,
            MethodClass.PUBLIC_BETA_EXPERIMENTAL,
            MethodClass.PUBLIC_BETA_SUPPORTED,
        }

        lines = [
            f"[bold]USB-OTG recovery for {label}[/bold]",
            "",
        ]
        if not supported:
            confidence = cell.confidence_label if cell else "Not supported yet"
            reason = cell.reason if cell else "No exact USB-OTG route is registered."
            lines.extend(
                [
                    f"[yellow]USB-OTG is {confidence.lower()} for this board.[/yellow] "
                    f"{reason}",
                    "",
                    "[dim]Press Backspace to choose a different method, or Esc to close.[/dim]",
                ]
            )
            return "\n".join(lines)

        model = _MODEL_BY_TARGET.get(board_target, "")
        if not model:
            lines.append(
                "[yellow]The controller is Amlogic, but its exact product model is "
                "not bound. Recovery remains refused.[/yellow]"
            )
            return "\n".join(lines)

        command = (
            f'dcent --json amlogic-unlock {ip} --board-type amlogic '
            f'--model "{model}" --dry-run'
        )
        lines.extend(
            [
                "[yellow]Advanced recovery only.[/yellow] Use an exact genuine "
                "pre-lock image for this model. USB-OTG does not authorize a "
                "generic DCENT_OS image or a sibling model image.",
                "",
                "[bold]Before a live burn:[/bold]",
                "  1. Match the exact model and PCB/control-board identity.",
                "  2. Pin the recovery image SHA256 and its pre-lock firmware date.",
                "  3. Prepare same-unit backup and restore evidence.",
                "  4. Run the non-destructive plan and resolve every refusal.",
                "",
                "[bold]Dry-run command:[/bold]",
                f"  {command}",
                "",
                "[dim]This wizard does not execute USB recovery or contact the miner.[/dim]",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        return True

    @staticmethod
    def hint() -> str:
        return (
            "Enter to finish | Backspace to choose a different method | "
            "Esc to close."
        )


__all__ = ["UsbOtgStep"]
