# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 DCENT_axe palette entries (integrator-merged).

Firmware-filter rationale (wave 5b):
- ``install-dcentaxe-wizard``, ``axe-flash-usb``, and ``axe-ota`` are
  all BitAxe-only. ``axe-flash-usb`` and ``axe-ota`` get the filter via
  the raw specs in :mod:`dcent_toolbox.tui.tools.wrappers.axe`; the
  wizard spec is set explicitly below.

This file sits *alongside* :mod:`dcent_toolbox.tui.tools.registry` rather
than being imported by it. The integrator running the wave-4 merge will
splice :data:`AXE_ENTRIES` into :func:`registry._build_registry` (see
README at the bottom of this file for the exact diff).

Three entries live here:

* ``install-dcentaxe-wizard`` — a meta entry that opens the
  :class:`AxeInstallWizard` modal instead of invoking a CLI directly.
  Risk ``destructive``, ``requires_target=False`` (target picked inside
  the wizard), ``supports_bulk=False``.

* ``axe-flash-usb`` and ``axe-ota`` — the raw power-user entries from
  :mod:`dcent_toolbox.tui.tools.wrappers.axe`. They stay reachable from
  the palette so operators with a known port + .bin can skip the wizard.

The wizard tool's handler raises :class:`AxeWizardHandoff` instead of
returning a ToolResult — the calling MainScreen captures this exception
and pushes :class:`AxeInstallWizard`. Tests can assert the handoff was
raised without spinning up Textual.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry
from dcent_toolbox.tui.tools.wrappers.axe import (
    ENTRIES as _RAW_AXE_ENTRIES,
)


class AxeWizardHandoff(Exception):
    """Sentinel exception — MainScreen catches this and opens the wizard.

    Raised by :func:`_run_install_dcentaxe_wizard` so the tool bridge has
    a clear, testable signal that the call should be routed to the
    Textual modal rather than a CLI subprocess. The bridge dispatcher
    catches it and converts the failure into a graceful ToolResult.
    """


_INSTALL_DCENTAXE_WIZARD_SPEC = ToolSpec(
    name="install-dcentaxe-wizard",
    title="Install DCENT_axe…",
    risk="destructive",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(),
    description="Install DCENT_axe on a BitAxe via USB or OTA",
    category="install",
    is_dcent_os_install=True,
    applies_to_firmware=("bitaxe",),
)


async def _run_install_dcentaxe_wizard(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    """Handler for the wizard meta-entry.

    Returns a ToolResult that explains the caller should have opened the
    modal. The Textual layer normally intercepts this entry by name
    before reaching the dispatcher (see
    ``wave4_axe_screen_mixin.WizardLauncherMixin``); if the dispatcher
    *does* run it (e.g. from a unit test), we surface a clear advisory
    state instead of crashing.
    """
    msg = (
        "install-dcentaxe-wizard is a UI-only entry — open the TUI palette "
        "(Ctrl+P) and pick 'Install DCENT_axe…' to launch the wizard."
    )
    if on_log:
        on_log(msg)
    return make_result(
        ok=True,
        proof_ladder_state="dry_run_ready" if plan_only else "not_started",
        proof_scope="not_target_contacted",
        summary=msg,
        rows=[],
        raw_output=msg,
        device_contact="none",
        targets=list(targets),
    )


_WIZARD_ENTRY = ToolEntry(_INSTALL_DCENTAXE_WIZARD_SPEC, _run_install_dcentaxe_wizard)


# Public collection for the integrator. Order: wizard first (most
# discoverable in the palette), then the raw power-user entries.
AXE_ENTRIES: list[ToolEntry] = [_WIZARD_ENTRY, *_RAW_AXE_ENTRIES]


__all__ = [
    "AXE_ENTRIES",
    "AxeWizardHandoff",
    "_INSTALL_DCENTAXE_WIZARD_SPEC",
    "_WIZARD_ENTRY",
]


# Integrator README
# -----------------
#
# To wire these entries into the main registry, edit
# ``dcent_toolbox/tui/tools/registry.py``:
#
#   from dcent_toolbox.tui.tools import wave4_axe_registry as _wave4_axe
#   ...
#   def _build_registry() -> dict[str, ToolEntry]:
#       entries: list[ToolEntry] = []
#       for module in (_core, _exploit, _security, _recon, _tuning,
#                      _diagnostics, _install, _firmware):
#           entries.extend(module.ENTRIES)
#       entries.extend(_wave4_axe.AXE_ENTRIES)   # <-- add this line
#       ...
#
# That is the only edit needed; the rest of this file is self-contained.
