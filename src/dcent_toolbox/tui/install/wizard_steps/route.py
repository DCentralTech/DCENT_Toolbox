# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 2 — Route.

Renders the list of :class:`RoutePlan` entries returned by the
classifier for the current target. The recommended route is
highlighted; the operator can press ↑/↓ to move the selection and
Enter/N to accept.

When multiple targets are selected (bulk-select), only routes that
ALL targets share are offered; mismatched ones are greyed out. The
state dict records the chosen ``route_key`` so downstream steps can
read it.
"""

from __future__ import annotations

from typing import Any


_RISK_COLOR = {"safe": "green", "lab": "magenta", "salvage": "red"}


def _looks_like_esp(targets: list[str], contexts: dict[str, Any]) -> bool:
    """True when any selected target fingerprints as a Bitaxe / ESP device.

    Antminer install routes never apply to a Bitaxe; when one is selected
    the wizard offers the ESP rail instead of a dead-end.
    """
    for t in targets:
        ctx = (contexts or {}).get(t) or {}
        fw = str(ctx.get("firmware_type") or "").lower()
        fam = str(ctx.get("family") or "").lower()
        if "bitaxe" in fw or "axeos" in fw or "esp" in fam or "bitaxe" in fam:
            return True
    return False


class RouteStep:
    STEP_KEY = "route"
    STEP_TITLE = "Route"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        plans = state.get("route_plans") or []
        if not plans:
            targets: list[str] = state.get("targets") or []
            contexts: dict[str, Any] = state.get("contexts") or {}
            first_ip = targets[0] if targets else "<ip>"
            if _looks_like_esp(targets, contexts):
                # Actionable ESP redirect instead of a dead-end.
                return (
                    "[yellow]This looks like a Bitaxe / ESP device.[/yellow]\n"
                    "Antminer install routes don't apply here — use the ESP rail:\n"
                    "  • press [bold]Ctrl+Shift+A[/bold] to open the "
                    "DCENT_axe install wizard\n"
                    f"  • or run: [bold]dcent install {first_ip} -f "
                    "<board>-update.bin[/bold]"
                )
            return (
                "[red]No install route is available for this target.[/red]\n"
                f"Run [bold]dcent detect {first_ip}[/bold] or "
                f"[bold]dcent fingerprint {first_ip}[/bold] to gather the "
                "board identity, then re-open the wizard."
            )
        chosen = state.get("chosen_route_key")
        if chosen is None and plans and not state.get("choose_route_explicitly"):
            chosen = plans[0].route_key
            state["chosen_route_key"] = chosen
        lines: list[str] = [
            "[bold]Choose by current firmware, board family, and recovery posture.[/bold]",
            "Route selection does not bypass lab gates, restore_verified evidence, or dry-run/--yes confirmation.",
            "",
        ]
        for plan in plans:
            color = _RISK_COLOR.get(plan.risk, "white")
            marker = "▶" if plan.route_key == chosen else " "
            star = " ★" if plan.recommended else ""
            rec = " (recommended)" if plan.recommended else ""
            lines.append(
                f"{marker} [bold {color}][{plan.risk.upper():7s}][/bold {color}]"
                f"{star} {plan.label}{rec}"
            )
            if plan.install_maturity == "experimental":
                lines.append(
                    "    [bold yellow]EXPERIMENTAL — installable with explicit confirmation[/bold yellow]"
                )
            elif plan.install_availability == "unavailable":
                lines.append("    [dim]SIGNPOST — no executable writer is registered[/dim]")
            if plan.prerequisites:
                lines.append("    Prereqs:")
                for pre in plan.prerequisites:
                    lines.append(f"      • {pre}")
            if plan.match_reason:
                lines.append(f"    Match: {plan.match_reason}")
            if plan.contraindications:
                lines.append("    [yellow]Contraindications:[/yellow]")
                for c in plan.contraindications:
                    lines.append(f"      • [yellow]{c}[/yellow]")
            lines.append("")
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        return bool(state.get("chosen_route_key"))

    @staticmethod
    def hint() -> str:
        return (
            "↑/↓ to change, Enter to accept, Backspace to go back, "
            "Esc to cancel."
        )

    @staticmethod
    def select_next(state: dict[str, Any], delta: int) -> None:
        plans = state.get("route_plans") or []
        if not plans:
            return
        chosen = state.get("chosen_route_key")
        try:
            idx = [p.route_key for p in plans].index(chosen)
        except ValueError:
            idx = 0
        new_idx = (idx + delta) % len(plans)
        state["chosen_route_key"] = plans[new_idx].route_key


__all__ = ["RouteStep"]
