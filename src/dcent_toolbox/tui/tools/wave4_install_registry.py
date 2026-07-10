# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4 add-on ToolSpec entries for the Install Wizard.

This file is a holding pen — the integrator merges its ``ENTRIES``
list into the main registry. We deliberately do NOT modify
``tui.tools.registry`` from here; importing this module is safe (no
import-time side effects beyond defining ENTRIES).

The headline entry, ``install-dcentos-wizard``, opens the
multi-step :class:`InstallWizard` instead of the raw
``ProofLadderConfirm`` modal. Power users can still pick the raw
``install`` ToolSpec from the palette; the wizard is recommended.

Importing this module does not register the entry. Wire-up::

    # in registry._build_registry
    from dcent_toolbox.tui.tools import wave4_install_registry
    entries.extend(wave4_install_registry.ENTRIES)

Firmware-filter rationale (wave 5b):
- ``install-dcentos-wizard`` targets the same Bitmain Antminer family
  as the underlying ``install`` ToolSpec (stock / BraiinsOS / VNish /
  DCENT_OS / LuxOS). BitAxe has a dedicated wizard.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_WIZARD_SPEC = ToolSpec(
    name="install-dcentos-wizard",
    title="Install DCENT_OS on the selected miner(s)",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        # Wizard collects its own args via the step flow — we keep
        # the ArgSpec list empty so the palette skips ArgPromptModal.
    ),
    description=(
        "Guided wizard: target → route → artifact → plan → execute "
        "→ verify. Composes the existing dcent install pipeline."
    ),
    category="install",
    is_dcent_os_install=True,
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_wizard_marker(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    """Marker handler for the wizard entry.

    The actual wizard flow runs in the main screen, NOT through
    ``run_tool``. This handler exists so the registry can still
    answer ``run_tool('install-dcentos-wizard', ...)`` calls (e.g.
    headless automation) with a non-misleading proof state.
    """
    if on_log is not None:
        on_log(
            "install-dcentos-wizard is an interactive flow; "
            "call dcent install directly for headless use."
        )
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=(
            "Install Wizard is interactive; "
            "open `dcent tui` and press I."
        ),
        rows=[],
        raw_output="",
        device_contact="none",
        targets=list(targets or []),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_WIZARD_SPEC, _run_wizard_marker),
]


__all__ = ["ENTRIES"]
