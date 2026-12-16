# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 1 — Target.

Shows the miner(s) the wizard will operate on, plus whatever
hardware identity we already know (firmware fingerprint, ASIC family,
hashboard SKU, control board). Read-only — operator either advances
or cancels. Bulk-select carries through from the main screen.
"""

from __future__ import annotations

from typing import Any


class TargetStep:
    STEP_KEY = "target"
    STEP_TITLE = "Target"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        """Render the body of the step as Rich-tagged plain text.

        Leads with the Homer-friendly plain-language identity + recommended
        install method (from :mod:`core.install_methods`), then keeps the
        technical fingerprint below in dim text for power users.
        """
        targets: list[str] = state.get("targets") or []
        if not targets:
            return "[red]No targets selected.[/red] Cancel and pick a row."
        # Local import keeps this step module import-cheap.
        from dcent_toolbox.core.install_methods import (
            classify,
            human_board_label,
            recommended_method,
        )
        from dcent_toolbox.core.wizard_identity import attach_shared_profiles

        if "shared_profiles" not in state:
            attach_shared_profiles(state)
        lines = [f"[bold]Targets ({len(targets)})[/bold]:"]
        for t in targets:
            ctx = (state.get("contexts") or {}).get(t) or {}
            shared = (state.get("shared_profiles") or {}).get(t) or {}
            fw = ctx.get("firmware_type") or "[dim]unknown[/dim]"
            family = (
                shared.get("board_target")
                or ctx.get("family")
                or ""
            )
            asic = ctx.get("asic") or "[dim]?[/dim]"
            board = ctx.get("control_board") or "[dim]?[/dim]"
            sku = ctx.get("hashboard_sku") or "[dim]?[/dim]"
            warn = ""
            from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS
            if t in EVIDENCE_GAP_TARGETS:
                warn = "  [bold red](evidence-gap target)[/bold red]"
            # Plain-language line (the miner was discovered on the network, so
            # treat it as reachable for the recommendation).
            plain = ""
            status = shared.get("status") or ""
            if status in {"ambiguous", "incomplete"}:
                plain = (
                    f"\n      [yellow]{shared.get('headline') or 'Control board is not unique.'}[/yellow]"
                    "\n      [dim]Identify the control board before install. Plan-only.[/dim]"
                )
            elif family:
                label = human_board_label(family)
                rec = recommended_method(family, network_reachable=True)
                if rec is not None:
                    conf = classify(family, rec).confidence_label
                    colour = "green" if conf == "Recommended" else "yellow"
                    plain = (
                        f"\n      [bold]{label}[/bold] — best way to install: "
                        f"{rec.display} ([{colour}]{conf}[/{colour}])"
                    )
                else:
                    plain = (
                        f"\n      [bold]{label}[/bold] — "
                        "[yellow]not supported yet for install[/yellow]"
                    )
            expected = (
                ((shared.get("artifact") or {}).get("expected_filenames")) or []
            )
            if expected:
                plain += (
                    "\n      [dim]expected package: "
                    + ", ".join(expected[:3])
                    + "[/dim]"
                )
            lines.append(
                f"  • {t}{warn}{plain}\n"
                f"      [dim]firmware={fw}  family={family or 'unknown'}\n"
                f"      asic={asic}  control_board={board}  hb_sku={sku}[/dim]"
            )
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        return bool(state.get("targets"))

    @staticmethod
    def hint() -> str:
        return (
            "Confirm the targets are right. Enter / N to choose how to "
            "install (SD card or Network), Esc to cancel."
        )


__all__ = ["TargetStep"]
