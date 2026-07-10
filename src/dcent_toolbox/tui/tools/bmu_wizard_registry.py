# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BMU wizard meta ToolSpec entry.

Mirrors the ``wave4_install_registry`` pattern: this file exports a list
of :class:`ToolEntry` objects the central registry splices into the
dispatch table. The wizard itself runs in the main screen / palette,
not through ``run_tool``; the marker handler here exists so a headless
``run_tool('bmu-wizard', ...)`` call doesn't crash.

The three underlying CLI commands (``extract-bmu`` / ``verify-bmu`` /
``decrypt-bmu-s21``) keep their existing :class:`ToolSpec` entries in
:mod:`dcent_toolbox.tui.tools.wrappers.extras` unchanged. The wizard is
additive — power users keep using the raw entries from the palette;
operators get the guided flow.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_BMU_WIZARD_SPEC = ToolSpec(
    name="bmu-wizard",
    title="BMU Wizard (parse → verify → optional decrypt → save)",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        # Wizard collects its own args via the step flow — empty so the
        # palette doesn't pop ArgPromptModal before opening the modal.
    ),
    description=(
        "Read-only wizard over extract-bmu / verify-bmu / decrypt-bmu-s21. "
        "Auto-detects scheme (RSA / VNish / S21 AES-CBC) and walks through "
        "parse → verify → optional decrypt → save artifacts."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_bmu_wizard_marker(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    """Headless marker handler — the wizard is interactive.

    Mirrors ``wave4_install_registry._run_wizard_marker``: a non-misleading
    proof state for automation that calls ``run_tool('bmu-wizard', ...)``
    directly. Operators get the wizard via the palette or Ctrl+B in the
    main TUI screen.
    """
    if on_log is not None:
        on_log(
            "bmu-wizard is an interactive flow; "
            "use dcent extract-bmu / verify-bmu / decrypt-bmu-s21 for "
            "headless inspection."
        )
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=(
            "BMU wizard is interactive; "
            "open `dcent tui` and press Ctrl+B."
        ),
        rows=[],
        raw_output="",
        device_contact="none",
        targets=list(targets or []),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_BMU_WIZARD_SPEC, _run_bmu_wizard_marker),
]


__all__ = ["ENTRIES"]
