# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""supremacy/s2-03 — SSH Enabler wizard ToolSpec entry.

The SSH Enabler 5-method cascade is the toolbox's #1 iconic weapon
(per ``audits/04-competitive-luxos-commander.md`` §7 do-not-regress
matrix). It already has a CLI surface (``dcent unlock``) and an
``unlock`` ToolSpec wired through the core wrappers; this module adds
a parallel wizard meta entry — ``ssh-enabler-wizard`` — so the
palette can route to the multi-step TUI flow.

Two distinct surfaces are intentional:

* ``unlock`` — the existing wrapped CLI command. CLI semantics + every
  ``--method`` choice preserved. Keep this entry.
* ``ssh-enabler-wizard`` — the new wizard meta entry. Palette / Ctrl+U
  open the modal; headless ``run_tool('ssh-enabler-wizard', ...)``
  returns a marker ToolResult pointing at the CLI for scripted use.

Importing this module is side-effect free; the registry wires it in.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_WIZARD_SPEC = ToolSpec(
    name="ssh-enabler-wizard",
    title="SSH Enabler Wizard (5-method bypass cascade)",
    risk="destructive",
    requires_target=True,
    supports_bulk=False,  # Wizard is single-target — bulk stays on `dcent unlock`.
    has_plan_mode=True,
    args=(),  # The wizard collects its own state via the step flow.
    description=(
        "Guided wizard: target → classify routes → choose method → "
        "confirm → execute → verify. Surfaces the 5-method cascade "
        "(pre-July 2019 RSA bypass · July2019+ runme.sh patcher · "
        "hostname CVE-2018-11220 · VNish Unlocker2 · api_enabler)."
    ),
    category="exploit",
    # Stock-Bitmain Zynq is the primary target. VNish row lights up
    # when the operator's miner reports VNish firmware. Empty tuple
    # would make this show up on BitAxe/DCENT_OS targets where it can't
    # actually do anything, so we whitelist explicitly.
    applies_to_firmware=("stock", "vnish", "unknown"),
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
    ``run_tool``. Headless callers should use ``dcent unlock``
    directly; this handler exists so ``run_tool('ssh-enabler-wizard',
    ...)`` returns a non-misleading proof state instead of crashing.
    """
    if on_log is not None:
        on_log(
            "ssh-enabler-wizard is an interactive flow; "
            "use `dcent unlock --method <name>` for headless runs."
        )
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=(
            "SSH Enabler Wizard is interactive; open `dcent tui` and "
            "press Ctrl+U, or use `dcent unlock` headlessly."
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
