# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ToolSpec entries for the 5 persona wizards.

Holding pen for the persona-wizard ToolSpecs. The integrator splices
``ENTRIES`` into the main registry via ``registry._build_registry``.

Each entry is a meta marker — the actual wizard flow runs in the main
screen (push_screen) rather than through ``run_tool``. The marker
handler exists so palette/headless callers don't crash; it returns a
``local_artifact_only`` ToolResult pointing the operator at the TUI key.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


def _make_marker(name: str, hotkey: str, what: str) -> Callable:
    async def _marker(
        *,
        targets: list[str],
        args: dict[str, Any],
        plan_only: bool = False,
        on_log: Optional[Callable[[str], None]] = None,
    ) -> ToolResult:
        if on_log is not None:
            on_log(
                f"{name} is an interactive flow; open `dcent tui` and "
                f"press {hotkey}."
            )
        return make_result(
            ok=True,
            proof_ladder_state="local_artifact_only",
            proof_scope="not_target_contacted",
            summary=f"{what} (interactive — TUI hotkey {hotkey})",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=list(targets or []),
        )
    _marker.__name__ = f"_marker_{name}"
    return _marker


_RECOVERY_SPEC = ToolSpec(
    name="recovery_wizard",
    title="Recovery Wizard (doctor -> backup -> install -> verify)",
    risk="destructive",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    description=(
        "Recovery technician flow: read-only doctor first, then a "
        "selected path. Full recovery blocks install until NAND backup "
        "completes; install and proof gates stay delegated to the "
        "underlying wizards."
    ),
    category="install",
)


_SPACE_HEATER_SPEC = ToolSpec(
    name="space_heater_wizard",
    title="Space Heater Wizard (fan <=30%, voltage <=14500 mV)",
    risk="write",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    description=(
        "Home space-heater profile: hard fan + voltage caps, target "
        "wattage subordinate to those caps, then verify-mining accepted "
        "share proof. DCENT_OS-only wattage writes report NOT applied "
        "instead of pretending on other firmware."
    ),
    category="install",
)


_FLEET_ONBOARDING_SPEC = ToolSpec(
    name="fleet_onboarding_wizard",
    title="Fleet Onboarding (discover -> unlock -> harden -> save)",
    risk="write",
    requires_target=False,
    supports_bulk=True,
    has_plan_mode=False,
    description=(
        "Fleet operator flow: scan CIDR, multi-select miners, then run "
        "bulk unlock + harden only on selected targets before saving "
        "~/.dcent/fleet.toml."
    ),
    category="install",
)


_REVERT_TO_STOCK_SPEC = ToolSpec(
    name="revert_to_stock_wizard",
    title="Revert to Stock Bitmain firmware (requires typed acknowledgment)",
    risk="destructive",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    description=(
        "Per-family revert script behind a typed `REVERT TO STOCK <ip>` "
        "acknowledgment + ProofLadderConfirm gate. No generic revert "
        "shortcut."
    ),
    category="install",
)


_RE_SESSION_SPEC = ToolSpec(
    name="re_session_wizard",
    title="RE Session (fingerprint + BMU + EEPROM + corpus dump)",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    description=(
        "Read-only reverse-engineering capture: fingerprint, extract "
        "BMU, unpack, EEPROM (XXTEA), save manifest.json. No miner "
        "writes."
    ),
    category="install",
)


ENTRIES: list[ToolEntry] = [
    ToolEntry(
        _RECOVERY_SPEC,
        _make_marker("recovery_wizard", "Ctrl+Shift+R", "recovery flow"),
    ),
    ToolEntry(
        _SPACE_HEATER_SPEC,
        _make_marker(
            "space_heater_wizard", "Ctrl+Shift+H", "space-heater apply"
        ),
    ),
    ToolEntry(
        _FLEET_ONBOARDING_SPEC,
        _make_marker(
            "fleet_onboarding_wizard", "Ctrl+Shift+F", "fleet onboarding"
        ),
    ),
    ToolEntry(
        _REVERT_TO_STOCK_SPEC,
        _make_marker(
            "revert_to_stock_wizard", "Ctrl+Shift+B", "revert to stock"
        ),
    ),
    ToolEntry(
        _RE_SESSION_SPEC,
        _make_marker(
            "re_session_wizard", "Ctrl+Shift+E", "RE corpus capture"
        ),
    ),
]


__all__ = ["ENTRIES"]
