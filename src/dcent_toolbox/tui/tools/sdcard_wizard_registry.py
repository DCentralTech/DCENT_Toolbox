# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ToolSpec entry for the SD-card wizard (supremacy/s2-02).

The wizard meta-entry opens :class:`SdCardWizard` instead of running
through the regular tool dispatcher. Power users can still invoke any
of the 8 existing ``sdcard *`` ToolSpecs from the palette; this wizard
is the recommended entry point.

The headline spec carries ``risk="destructive"`` because the wizard
*may* end in a raw write to a physical SD device (the write step is
optional and skip-by-default). All actual safety gates remain enforced
by :mod:`dcent_toolbox.core.sdcard_writer` — pinning destructive risk
here just ensures the palette renders the entry in the high-risk colour
and routes through :class:`ProofLadderConfirm` if anyone wires it that
way later.

Firmware-filter rationale: SD card builds are firmware-agnostic (the
template selection happens INSIDE the wizard based on board family),
so ``applies_to_firmware`` stays empty.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_SDCARD_WIZARD_SPEC = ToolSpec(
    name="sdcard-wizard",
    title="SD-card wizard (build -> optional write -> sign)",
    risk="destructive",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        # Wizard collects every selection through its own step UI.
    ),
    description=(
        "Guided 6-step SD-card workflow: pick board -> template -> "
        "payload artifacts -> build .img -> optional raw write -> "
        "optional Ed25519 sign. Raw write defaults to skip; OS-disk "
        "refusal and >256 GB --yes gates stay in the writer."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_wizard_marker(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    """Marker handler — the real flow runs in the TUI screen.

    Headless callers get a non-misleading result that points them at
    the interactive entry point. The wizard never contacts a miner so
    ``device_contact`` stays ``none``.
    """
    if on_log is not None:
        on_log(
            "sdcard-wizard is an interactive flow; "
            "open `dcent tui` and press Ctrl+D, or call the individual "
            "`dcent sdcard build`, `dcent sdcard write --dry-run`, and "
            "`dcent sdcard write` subcommands directly for headless "
            "automation."
        )
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=(
            "SD-card wizard is interactive; open `dcent tui` and press "
            "Ctrl+D."
        ),
        rows=[],
        raw_output="",
        device_contact="none",
        targets=list(targets or []),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_SDCARD_WIZARD_SPEC, _run_wizard_marker),
]


__all__ = ["ENTRIES"]
