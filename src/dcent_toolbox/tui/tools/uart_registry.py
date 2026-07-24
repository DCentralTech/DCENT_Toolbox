# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""TUI ToolSpec entries for the UART rescue path (Developer Preview).

Two READ-ONLY specs surface the third install-method group inside the TUI:

* ``uart-list-ports`` — enumerate serial ports; flag USB-to-UART cables.
* ``uart-plan``       — build the non-destructive U-Boot console plan for a
                        board target (wiring + terminal + safe sequences).

Both are read/plan only — they open no serial port and write nothing, so they
carry ``risk="read"`` and stay outside the ProofLadderConfirm write flow. The
guarded ``uart flash`` gate is deliberately NOT exposed as a one-click TUI tool:
it is an operator runbook step, consistent with the "advanced / recovery only"
classification.

Wire-up mirrors ``wave4_install_registry``::

    # in registry._build_registry
    from dcent_toolbox.tui.tools import uart_registry as _uart
    entries.extend(_uart.ENTRIES)
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import make_result
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_LIST_PORTS_SPEC = ToolSpec(
    name="uart-list-ports",
    title="UART rescue: list serial ports / cables",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(),
    description=(
        "Enumerate host serial ports and flag which are a D-Central USB-to-UART "
        "cable (or a compatible FTDI/CP210x/CH340 bridge). Read-only."
    ),
    category="install",
)

_PLAN_SPEC = ToolSpec(
    name="uart-plan",
    title="UART rescue: U-Boot console plan (dry-run)",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            name="board",
            type="str",
            required=True,
            choices=(),
            description="Board target (e.g. am1-s9, am3-bb-s19jpro)",
        ),
    ),
    description=(
        "Build the non-destructive U-Boot serial-console plan: cable wiring, "
        "terminal settings, and safe (RAM-only) command sequences. Opens no port."
    ),
    category="install",
)


async def _run_list_ports(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    from dcent_toolbox.core import serial_discovery

    result = serial_discovery.discover()
    if on_log is not None:
        on_log(result.summary())
    rows = [p.to_dict() for p in result.ports]
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=result.summary(),
        rows=rows,
        raw_output="",
        device_contact="none",
        targets=[],
    )


async def _run_plan(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    from dcent_toolbox.core import install_methods
    from dcent_toolbox.locked_install.uboot_console import (
        UartBoardClass,
        plan_uboot_console_session,
    )

    board = (args or {}).get("board", "") or ""
    token = install_methods.uart_board_class_token(board)
    label = install_methods.human_board_label(board)
    if token is None:
        summary = (
            f"{label}: no U-Boot UART console path for this control board "
            "(Amlogic=USB-OTG, CV1835=eMMC). CV1835 deployment is not implemented."
        )
        if on_log is not None:
            on_log(summary)
        return make_result(
            ok=False,
            proof_ladder_state="local_artifact_only",
            proof_scope="not_target_contacted",
            summary=summary,
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
        )
    plan = plan_uboot_console_session(UartBoardClass(token))
    d = plan.to_dict()
    if on_log is not None:
        on_log(f"{label}: {d['header_label']} @ {d['terminal']['baud']} "
               f"{d['terminal']['mode']} — advanced/recovery only.")
    return make_result(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary=f"{label}: U-Boot console plan ready (dry-run, no port opened).",
        rows=[{"wiring": d["wiring"], "caveats": d["caveats"]}],
        raw_output="",
        device_contact="none",
        targets=[],
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_LIST_PORTS_SPEC, _run_list_ports),
    ToolEntry(_PLAN_SPEC, _run_plan),
]


__all__ = ["ENTRIES"]
