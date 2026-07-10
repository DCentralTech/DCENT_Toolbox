# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ToolSpec entry for the NAND Backup Wizard (supremacy/s2-04).

Mirrors :mod:`wave4_install_registry` — the wizard is a TUI flow, not
a headless tool, so the handler returns a non-misleading marker
ToolResult when ``run_tool`` is called directly. Operators trigger the
real flow via the ``Ctrl+N`` keybind on :class:`MainScreen` or by
picking ``nand-backup-wizard`` from the Command Palette.

Risk = ``read`` because the wizard never writes to the target's NAND /
eMMC / bootenv / services. Local-disk writes (manifest + partition
dumps) are bounded to the operator-chosen output directory.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_NAND_BACKUP_SPEC = ToolSpec(
    name="nand-backup-wizard",
    title="NAND/eMMC/config backup wizard",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(),
    description=(
        "Guided 6-step backup wizard: target → fingerprint → level "
        "(config/full-NAND/amlogic-rootfs-window/cv1835) → pre-flight "
        "→ confirm → execute. Emits manifest.json with per-partition "
        "SHA256s. Read-only on the target."
    ),
    category="diagnostics",
    # Backup needs SSH access — applies to every firmware family that
    # exposes a root shell. Bitaxe is excluded (no NAND / different
    # backup story — handled by axe-flash-usb / nvs-dump).
    applies_to_firmware=(
        "stock",
        "braiinsos",
        "vnish",
        "dcentos",
        "luxos",
    ),
)


async def _run_wizard_marker(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    """Marker handler for the NAND-backup wizard entry.

    The actual wizard flow runs inside the TUI, NOT through
    ``run_tool``. This handler exists so the registry can still answer
    ``run_tool('nand-backup-wizard', ...)`` calls (e.g. headless
    automation) with a non-misleading proof state — pointing the
    operator at ``dcent backup`` for the CLI surface that already
    exists.
    """
    if on_log is not None:
        on_log(
            "nand-backup-wizard is an interactive flow; "
            "open `dcent tui` and press Ctrl+N, or use `dcent backup` "
            "for the CLI surface."
        )
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=(
            "NAND Backup Wizard is interactive; "
            "open `dcent tui` and press Ctrl+N."
        ),
        rows=[],
        raw_output="",
        device_contact="none",
        targets=list(targets or []),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_NAND_BACKUP_SPEC, _run_wizard_marker),
]


__all__ = ["ENTRIES"]
