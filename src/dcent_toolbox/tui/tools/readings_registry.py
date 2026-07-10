# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Command-palette entries for bundled local readings."""

from __future__ import annotations

from dcent_toolbox.tui.assets.readings import list_readings
from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools.wrappers import ToolEntry


async def _run_reading_marker(*, targets, args, plan_only, on_log) -> ToolResult:
    """Marker handler used only if a reading entry is invoked outside MainScreen."""
    return ToolResult(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary="Bundled local reading. Open from the TUI command palette.",
        rows=[],
        raw_output="",
        device_contact="none",
        targets=[],
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(
        ToolSpec(
            name=f"read-{meta.id}",
            title=meta.title,
            risk="read",
            requires_target=False,
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description=meta.description,
            category="general",
        ),
        _run_reading_marker,
    )
    for meta in list_readings()
]


__all__ = ["ENTRIES"]
