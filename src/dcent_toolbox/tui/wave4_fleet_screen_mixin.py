# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 integrator: ``action_fleet_ops`` for MainScreen.

The integrator copies these methods into :class:`MainScreen` (or
mixes them in via inheritance). They implement the full F2 flow:

    F2 → action_fleet_ops()
        ├─ resolve all_targets from data source
        ├─ resolve selected_targets from screen.selected_miners
        ├─ push FleetOpsMenu
        ├─ on pick → _on_fleet_op_pick(spec, args, targets)
        │     ├─ if spec.args → push ArgPromptModal
        │     │     └─ on submit → _after_fleet_args(...)
        │     └─ else → _after_fleet_args(spec, targets, {})
        ├─ _after_fleet_args(...)
        │     ├─ if spec.risk == "read":
        │     │     → _run_fleet_read(spec, targets, args)
        │     │       streams into OutputPanel directly
        │     └─ else:
        │           → push FleetPlanTable
        │             on Y → _on_fleet_plan_authorise(spec, subset, args)
        │               → push ProofLadderConfirm
        │                 on done → _run_fleet_execute(spec, subset, args)
        │                   per-target run, collect results into summary
        └─ _run_fleet_execute(...)
            writes per-target summary into OutputPanel

Also updates the F-key footer text from "F2 Pool · F3 Wallet · F5 Mine"
to "F2 Fleet · F3 Wallet · F5 Mine" (F3/F5 still TODO).
"""

from __future__ import annotations

import logging
from typing import Any, Optional, Sequence

from .tools import ToolResult, ToolSpec, run_tool
from .widgets import (
    ArgPromptModal,
    EVIDENCE_GAP_TARGETS,
    FleetOpsMenu,
    FleetPlanTable,
    ProofLadderConfirm,
    build_fleet_summary_table,
    render_fleet_summary_line,
    summarise_fleet,
)


_LOG = logging.getLogger(__name__)


# The replacement F-key footer string. The MainScreen footer is rendered
# as a single ``Static`` with this exact text — see
# ``screens/main.py::compose()`` for the current line. The integrator
# swaps the literal ``F2 Pool`` substring for ``F2 Fleet``.
FKEY_BAR_REPLACEMENT: str = (
    "F1 Help · F2 Fleet · F3 Wallet · F4 Devices · "
    "F5 Mine · Ctrl+P Palette · Space Select · "
    "Enter Action · R Rescan · P Pause · M Mute · F10 Quit"
)


def update_fkey_bar(old: str) -> str:
    """Idempotent F-key footer rewrite.

    Looks for ``F2 Pool`` and replaces with ``F2 Fleet``. Tolerant of
    variations in surrounding spaces (matches the project docs convention of
    keeping minor formatting tweaks loose).
    """
    if "F2 Fleet" in old:
        return old
    return old.replace("F2 Pool", "F2 Fleet")


# ---------------------------------------------------------------------------
# Screen methods — to be merged into MainScreen
# ---------------------------------------------------------------------------


def action_fleet_ops(self) -> None:
    """F2: open the FleetOpsMenu.

    Resolves ``all_targets`` (every miner currently in the data source)
    and ``selected_targets`` (current bulk-select set), pushes the
    modal, and chains to :func:`_on_fleet_op_pick` on dismissal.
    """
    all_targets = _collect_all_targets(self)
    selected = list(self.selected_miners or [])
    menu = FleetOpsMenu(
        all_targets=all_targets,
        selected_targets=selected,
    )
    self.app.push_screen(menu, lambda result: _on_fleet_op_pick(self, result))


def _collect_all_targets(self) -> list[str]:
    """Pull every IP-like label from the data source.

    Live mode: miner.name has format ``"<ip> · <model>"``. Mock mode:
    miner.name is just the model — we still surface it as a target so
    the demo flow works. We use :meth:`MainScreen._device_label` (the
    same helper used by bulk-select).
    """
    out: list[str] = []
    try:
        n_devices = len(self._data.devices())
    except Exception:  # noqa: BLE001
        return out
    for idx in range(n_devices):
        label = self._device_label(idx)
        if label:
            out.append(label)
    return out


def _on_fleet_op_pick(
    self,
    pick,
) -> None:
    """Operator picked an op (or hit Esc).

    ``pick`` is one of: ``None`` (Esc), a ``str`` navigation sentinel
    (``"fleet-map"`` / ``"fleet-matrix"`` — TUI-2, route to the pushable
    dashboard screen), or the usual ``(ToolSpec, args, targets)`` tuple.
    """
    if pick is None:
        return
    # Navigation sentinel — open the read-only fleet dashboard.
    if isinstance(pick, str):
        from .widgets.fleet_ops import FLEET_NAV_MAP, FLEET_NAV_MATRIX

        if pick == FLEET_NAV_MAP:
            opener = getattr(self, "action_fleet_map", None)
            if callable(opener):
                opener()
        elif pick == FLEET_NAV_MATRIX:
            opener = getattr(self, "action_fleet_matrix", None)
            if callable(opener):
                opener()
        return
    spec, _args_unused, targets = pick
    if not targets:
        # No targets resolved (e.g. "selected" scope with empty set).
        # Surface a single line into the OutputPanel.
        _start_output(self, spec, [])
        if self._output_panel is not None:
            self._output_panel.append_line(
                "[red]no targets in scope — operation skipped[/red]"
            )
        return
    if spec.args:
        modal = ArgPromptModal(spec.title, spec.args)
        self.app.push_screen(
            modal,
            lambda args: _after_fleet_args(self, spec, targets, args),
        )
        return
    _after_fleet_args(self, spec, targets, {})


def _after_fleet_args(
    self,
    spec: ToolSpec,
    targets: list[str],
    args: Optional[dict],
) -> None:
    """Args collected — branch into read vs write/destructive flows."""
    if args is None:
        # Cancelled the arg prompt.
        return
    if getattr(spec, "name", "") == "install":
        from dcent_toolbox.core.wizard_identity import bind_install_identity_args

        ds = getattr(self, "_data", None)
        devices = []
        core = None
        if ds is not None:
            try:
                devices = list(ds.devices())
            except Exception:  # noqa: BLE001
                devices = []
            core = getattr(ds, "_miners", None)
        args = bind_install_identity_args(
            args, targets, devices=devices, core_miners=core
        )
    from .tools import tui_click_requires_confirm

    if not tui_click_requires_confirm(spec):
        _run_fleet_read(self, spec, targets, args)
        return
    # write / destructive / lab: push FleetPlanTable.
    plan_modal = FleetPlanTable(spec, targets, args)
    self.app.push_screen(
        plan_modal,
        lambda subset: _on_fleet_plan_authorise(self, spec, subset, args),
    )


def _on_fleet_plan_authorise(
    self,
    spec: ToolSpec,
    subset: Optional[list[str]],
    args: dict,
) -> None:
    """Operator pressed Y on the plan table with a non-empty subset."""
    if not subset:
        return
    # ProofLadderConfirm gets the subset. It will run its own internal
    # plan + execute, but the FleetPlanTable already vetted these
    # targets — the confirm step is the final Y-gate.
    #
    # ``self`` is the MainScreen instance (this function is bound onto
    # MainScreen as ``action_fleet_ops``'s collaborator), so it carries
    # the screen ``_enable_fx`` flag — thread it so --no-fx strips the
    # GENERATE swagger in this safety-critical modal (V2-X5).
    confirm = ProofLadderConfirm(
        spec, subset, args, fx=getattr(self, "_enable_fx", True)
    )
    self.app.push_screen(
        confirm,
        lambda result: _after_fleet_confirm(self, spec, subset, args, result),
    )


def _after_fleet_confirm(
    self,
    spec: ToolSpec,
    subset: list[str],
    args: dict,
    result: Optional[ToolResult],
) -> None:
    """ProofLadderConfirm closed after executing the fleet op once."""
    if result is None:
        return
    _start_output(self, spec, subset)
    if self._output_panel is not None:
        try:
            if result.raw_output:
                self._output_panel.append_line(result.raw_output)
            self._output_panel.finish_run(result)
        except Exception:  # noqa: BLE001
            pass


def _run_fleet_read(
    self,
    spec: ToolSpec,
    targets: list[str],
    args: dict,
) -> None:
    """Read-risk path: skip ProofLadderConfirm entirely, run directly."""
    _start_output(self, spec, targets)
    self.run_worker(
        _worker_run_fleet_execute(self, spec, targets, args),
        exclusive=False,
        name=f"fleet-{spec.name}",
    )


def _start_output(
    self,
    spec: ToolSpec,
    targets: list[str],
) -> None:
    """Open the OutputPanel split view for a fleet run."""
    if self._output_panel is not None:
        try:
            self._output_panel.start_run(spec, targets)
        except Exception:  # noqa: BLE001
            pass
    self.output_visible = True


async def _worker_run_fleet_execute(
    self,
    spec: ToolSpec,
    targets: list[str],
    args: dict,
) -> None:
    """Run the tool across every target (sequentially, failures
    accumulate, never abort).

    Streams a per-target outcome line into the OutputPanel as each
    target finishes, then writes the aggregate Rich table at the end.
    """
    panel = self._output_panel
    if panel is None:
        return
    # Make sure header is up first.
    try:
        panel.start_run(spec, targets)
    except Exception:  # noqa: BLE001
        pass

    results: dict[str, ToolResult] = {}
    for t in targets:
        try:
            r = await run_tool(spec.name, [t], args, plan_only=False)
        except Exception as exc:  # noqa: BLE001
            r = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=f"execute crashed: {exc}",
                error=str(exc),
                targets=[t],
            )
        results[t] = r
        # Per-target streaming line — short, colour-coded.
        color = "green" if r.ok else "red"
        try:
            panel.append_line(
                f"[bold {color}]{t}[/bold {color}] · "
                f"{r.proof_ladder_state} · {r.proof_scope} · "
                f"{(r.summary or '')[:60]}"
            )
        except Exception:  # noqa: BLE001
            pass

    # Aggregate summary.
    try:
        table = build_fleet_summary_table(spec, results)
        panel.append_line(table)  # RichLog accepts Rich renderables
        panel.append_line(render_fleet_summary_line(spec, results))
    except Exception:  # noqa: BLE001
        ok, failed = summarise_fleet(results)
        panel.append_line(
            f"fleet {spec.name}: {ok} ok · {failed} failed "
            f"across {len(results)} target(s)"
        )

    # Final structured result on the OutputPanel footer. We synthesise a
    # ToolResult that summarises the whole fleet run — proof_ladder_state
    # bubbles up from the worst per-target outcome.
    ok_count, failed_count = summarise_fleet(results)
    aggregate_state = "completed" if failed_count == 0 else "partial_failure"
    aggregate_ok = failed_count == 0
    aggregate = ToolResult(
        ok=aggregate_ok,
        proof_ladder_state=aggregate_state,
        proof_scope="per_target_aggregate",
        summary=(
            f"fleet {spec.name} across {len(results)} target(s) — "
            f"{ok_count} ok, {failed_count} failed"
        ),
        targets=list(results.keys()),
    )
    try:
        panel.finish_run(aggregate)
    except Exception:  # noqa: BLE001
        pass


__all__ = [
    "FKEY_BAR_REPLACEMENT",
    "update_fkey_bar",
    "action_fleet_ops",
    "_collect_all_targets",
    "_on_fleet_op_pick",
    "_after_fleet_args",
    "_on_fleet_plan_authorise",
    "_after_fleet_confirm",
    "_run_fleet_read",
    "_start_output",
    "_worker_run_fleet_execute",
]
