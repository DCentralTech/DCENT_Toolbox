# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 2 - Method (the novice-facing install/recovery fork).

This is the "Homer" step: a first-time operator who just wants DCENT_OS on
their Antminer S9 lands here after Target and is asked ONE plain-language
question — *how do you want to install it?* — with two obvious choices and an
honest one-line trade-off for each:

* **SD card** — easiest and fully reversible. Boots DCENT_OS from a card;
  never writes the miner. Pull the card + move the jumper back to undo.
* **Network install** — persistent SSH/OTA where the exact controller supports
  it, with the controller-specific backup and rollback gates.
* **USB-OTG recovery** — advanced Amlogic physical recovery/unlock guidance.
* **UART rescue** — advanced recovery over a USB-to-UART cable (rescue only).

The classification / confidence labels come straight from
:mod:`dcent_toolbox.core.install_methods` (the single source of truth), so this
step can never claim more support than the honesty matrix allows. Choosing SD
or USB-OTG branches to terminal guidance; choosing Network or UART continues
into the existing route, artifact, plan, execute, and verify pipeline.
"""

from __future__ import annotations

from typing import Any

from dcent_toolbox.core.flash_readiness import stock_boot_input_preview
from dcent_toolbox.core.install_methods import (
    InstallMethod,
    classifications_for,
    human_board_label,
    recommended_method,
)


# Ordered safest-first so a cautious novice sees the reversible option at the
# top. The recommended method (from install_methods) is starred wherever it
# lands in this list; the default cursor sits on it.
_METHOD_ORDER: tuple[InstallMethod, ...] = (
    InstallMethod.SD_CARD,
    InstallMethod.NETWORK_OTA,
    InstallMethod.USB_OTG,
    InstallMethod.UART_RESCUE,
)

# Short, plain one-liner shown on each selectable row (no jargon).
_METHOD_ONELINE: dict[InstallMethod, str] = {
    InstallMethod.SD_CARD:
        "SD card — easiest, fully reversible (boots from the card, "
        "never writes your miner)",
    InstallMethod.NETWORK_OTA:
        "Network install — permanent SSH/OTA (exact-board safety gates apply)",
    InstallMethod.USB_OTG:
        "USB-OTG recovery — advanced (Amlogic physical recovery/unlock)",
    InstallMethod.UART_RESCUE:
        "UART rescue — advanced (recovery cable, for a miner that "
        "won't boot)",
}

# Fuller plain-language explanation shown for the highlighted method.
_METHOD_BLURB: dict[InstallMethod, str] = {
    InstallMethod.SD_CARD:
        "You write DCENT_OS to an SD card, set one jumper, and power the "
        "miner on — it boots DCENT_OS straight from the card. Nothing on the "
        "miner is changed, so you can always go back by powering off, removing "
        "the card, and moving the jumper back. This is the safest way to try "
        "DCENT_OS.",
    InstallMethod.NETWORK_OTA:
        "The Toolbox plans the exact controller's SSH/OTA route and enforces "
        "its package, identity, backup, readback, and restore gates. The "
        "underlying layout may be A/B or a bounded rootfs window; the planner "
        "must prove the exact path before any persistent write.",
    InstallMethod.USB_OTG:
        "A physical recovery/unlock path for supported Amlogic controllers. "
        "It requires a genuine model-matched pre-lock image and explicit live "
        "gates. The wizard shows guidance only and never starts the burn.",
    InstallMethod.UART_RESCUE:
        "A recovery path for a miner that won't boot: you connect a "
        "D-Central USB-to-UART cable and drive the miner's boot console. This "
        "is advanced — use it only for rescue.",
}


def _confidence_colour(label: str) -> str:
    return {
        "Recommended": "green",
        "Experimental": "yellow",
    }.get(label, "dim")


def _board_target(state: dict[str, Any]) -> str:
    targets: list[str] = state.get("targets") or []
    if not targets:
        return ""
    ctx = (state.get("contexts") or {}).get(targets[0]) or {}
    shared = (state.get("shared_profiles") or {}).get(targets[0]) or {}
    status = str(shared.get("status") or "")
    if status in {"ambiguous", "incomplete"}:
        return ""
    return str(
        shared.get("board_target")
        or ctx.get("board_target")
        or ctx.get("family")
        or ""
    )


def default_method_for(state: dict[str, Any]) -> str:
    """The method to pre-select — the honest recommendation, else SD.

    Returns an :class:`InstallMethod` ``value`` string. Defaults to SD card
    (the reversible option) when nothing is even experimentally supported, so
    the novice always has a safe cursor position and the downstream step still
    renders the honest "not a supported path" wording rather than a dead end.
    """
    bt = _board_target(state)
    rec = recommended_method(bt, network_reachable=True) if bt else None
    return rec.value if rec is not None else InstallMethod.SD_CARD.value


class MethodStep:
    STEP_KEY = "method"
    STEP_TITLE = "How to install"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        targets: list[str] = state.get("targets") or []
        if not targets:
            return "[red]No targets selected.[/red] Cancel and pick a row."
        bt = _board_target(state)
        label = human_board_label(bt) if bt else "your miner"
        options = classifications_for(bt) if bt else {}
        rec = recommended_method(bt, network_reachable=True) if bt else None
        stock_inputs = stock_boot_input_preview(bt)

        chosen = state.get("chosen_method")
        if chosen is None:
            chosen = default_method_for(state)
            state["chosen_method"] = chosen

        lines: list[str] = [
            f"[bold]How do you want to install DCENT_OS on your "
            f"{label}?[/bold]",
        ]
        if len(targets) > 1:
            lines.append(
                f"[dim]All {len(targets)} selected miners will use this "
                "method.[/dim]"
            )
        lines.append("")

        if bt in {"am3-s19jpro-aml", "am3-s19jproa", "am3-s19jproplus"}:
            lines.extend([
                "[bold]Have a local Classic, A126 or Plus120 seven-file package?[/bold]",
                "Close this wizard and search the command palette for 'host-package'.",
                "It inspects, prepares, updates or recovers files in a host folder. It does not install or boot the miner.",
                "",
            ])

        for method in _METHOD_ORDER:
            cls = options.get(method)
            conf = cls.confidence_label if cls is not None else "Not supported yet"
            colour = _confidence_colour(conf)
            marker = "▶" if method.value == chosen else " "
            star = " ★" if (rec is not None and method is rec) else ""
            if method is InstallMethod.SD_CARD and stock_inputs:
                lines.append(f"{marker} [bold]SD card — verify stock boot inputs[/bold]  [dim]· Local files[/dim]")
                continue
            lines.append(
                f"{marker} [bold]{_METHOD_ONELINE[method]}[/bold]{star}  "
                f"[{colour}]· {conf}[/{colour}]"
            )
        lines.append("")

        # Detail block for the currently-highlighted method.
        sel = next(
            (m for m in _METHOD_ORDER if m.value == chosen),
            InstallMethod.SD_CARD,
        )
        sel_cls = options.get(sel)
        lines.append(f"[bold]{sel.display}[/bold]")
        if sel is InstallMethod.SD_CARD and stock_inputs:
            lines.append("Verify and export the exact stock boot files on this computer. Physical SD boot is pending.")
            return "\n".join(lines)
        lines.append(_METHOD_BLURB[sel])
        if sel_cls is not None:
            conf = sel_cls.confidence_label
            colour = _confidence_colour(conf)
            lines.append(f"[{colour}]This miner: {conf}.[/{colour}] {sel_cls.reason}")
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        # A method is always chosen (defaulted on first render / entry); the
        # downstream step is honest about whether it is actually supported.
        return bool(state.get("chosen_method"))

    @staticmethod
    def hint() -> str:
        return (
            "↑/↓ to choose, Enter to continue, Backspace to go back, "
            "Esc to cancel."
        )

    @staticmethod
    def select_next(state: dict[str, Any], delta: int) -> None:
        chosen = state.get("chosen_method") or default_method_for(state)
        values = [m.value for m in _METHOD_ORDER]
        try:
            idx = values.index(chosen)
        except ValueError:
            idx = 0
        state["chosen_method"] = values[(idx + delta) % len(values)]

    @staticmethod
    def chosen_is_sd(state: dict[str, Any]) -> bool:
        return state.get("chosen_method") == InstallMethod.SD_CARD.value

    @staticmethod
    def chosen_is_usb_otg(state: dict[str, Any]) -> bool:
        return state.get("chosen_method") == InstallMethod.USB_OTG.value


__all__ = ["MethodStep", "default_method_for"]
