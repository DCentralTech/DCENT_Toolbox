# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetPlanTable — per-target plan view for fleet-wide write/destructive ops.

For ``write``/``destructive`` fleet ops we run ``run_tool(name, target,
args, plan_only=True)`` once per target, collect the planner outcome,
and present them as a deselectable table. The operator reviews:

    [x] 203.0.113.139   ROUTE     dry_run_ready    notes...
    [x] 203.0.113.74    ROUTE     dry_run_ready    notes...
    [ ] 203.0.113.78    WARNING   evidence-gap     ⚠ lab unit default-deselect
    [x] 203.0.113.135   ROUTE     dry_run_ready    notes...
    [ ] 203.0.113.79    SKIP      planner_failed   route refused

Then presses Y to authorize the (still-checked) subset → ProofLadderConfirm
fires across that subset → execute. Failures inside execute don't abort
the rest of the fleet — they surface in the post-execute summary.

Dismiss value is ``list[str]`` (the authorized target subset) on Y, or
``None`` on Esc.

The lab unit evidence-gap rule (``EVIDENCE_GAP_TARGETS``) is enforced HERE:
when a row's target is in that set AND the op is destructive, the row
is checked-OFF by default with a red warning. Operator must Space-toggle
to include it — that's the extra friction the project docs asks for.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional, Sequence

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Static

from ..tools import ToolResult, ToolSpec, run_tool
from .confirm import EVIDENCE_GAP_TARGETS


# Visual marker for the checkbox column. Picked for terminal-monospace
# friendliness; keep the trailing space so the column width is stable.
_CHECK_ON: str = "[x] "
_CHECK_OFF: str = "[ ] "


class FleetPlanTable(ModalScreen[Optional[list[str]]]):
    """Per-target plan table for fleet write/destructive ops.

    The table has 5 columns: ``[sel]``, target IP, planner outcome,
    proof_ladder_state, notes. Row selection is toggled with Space on
    the cursor row. Y dismisses with the still-selected target list.
    Esc cancels (dismiss None).
    """

    BINDINGS = [
        Binding("escape", "cancel",      "Cancel",          show=False),
        Binding("y",      "authorise",   "Authorise",       show=False),
        Binding("space",  "toggle_row",  "Toggle selection", show=False),
        Binding("a",      "select_all",  "Select all",      show=False),
        Binding("n",      "select_none", "Select none",     show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .fleet-plan*.

    def __init__(
        self,
        spec: ToolSpec,
        targets: Sequence[str],
        args: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(classes=f"fleet-plan fleet-plan-{spec.risk}")
        self._spec = spec
        self._targets: list[str] = list(targets)
        self._args: dict[str, Any] = dict(args or {})
        # per-target state.
        self._selected: dict[str, bool] = {
            t: self._default_selection(t) for t in self._targets
        }
        # per-target planner result, filled in as worker runs.
        self._plan_results: dict[str, Optional[ToolResult]] = {
            t: None for t in self._targets
        }
        # Widgets.
        self._title_label: Static | None = None
        self._summary_label: Static | None = None
        self._table: DataTable | None = None
        self._prompt_label: Static | None = None
        self._plan_done: bool = False

    # ------------------------------------------------------------------
    # Default-selection rule
    # ------------------------------------------------------------------

    def _default_selection(self, target: str) -> bool:
        """Per-target default-checkbox state.

        lab unit evidence-gap rule: if the target is in ``EVIDENCE_GAP_TARGETS``
        AND the op risk is ``destructive``, default to UNCHECKED. The
        operator must explicitly Space-toggle to include it.
        """
        if self._spec.risk == "destructive" and target in EVIDENCE_GAP_TARGETS:
            return False
        return True

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="fleet-plan-root", classes="fleet-plan-root"):
            risk_color = {
                "read": "green",
                "write": "yellow",
                "destructive": "red",
                "lab": "magenta",
            }.get(self._spec.risk, "white")
            self._title_label = Static(
                f"[bold {risk_color}]── FLEET PLAN ─ {self._spec.title} "
                f"[{self._spec.risk.upper()}] ──[/bold {risk_color}]",
                classes="fleet-plan-title",
            )
            yield self._title_label
            self._summary_label = Static(
                self._render_summary(),
                classes="fleet-plan-summary",
            )
            yield self._summary_label
            with VerticalScroll(classes="fleet-plan-body"):
                self._table = DataTable(
                    id="fleet-plan-table",
                    show_cursor=True,
                    cursor_type="row",
                    zebra_stripes=True,
                )
                yield self._table
            self._prompt_label = Static(
                self._render_prompt(),
                classes="fleet-plan-prompt",
            )
            yield self._prompt_label

    def on_mount(self) -> None:
        # Populate table with initial rows (planner outcome = pending).
        if self._table is not None:
            self._table.add_columns(
                "Sel", "Target", "Plan", "Proof state", "Notes"
            )
            for t in self._targets:
                self._table.add_row(*self._format_row(t))
            try:
                self._table.focus()
            except Exception:  # noqa: BLE001
                pass
        self._run_plan_phase()

    # ------------------------------------------------------------------
    # Plan phase — run plan once per target, fill in the table
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_plan_phase(self) -> None:
        """Sequential plan-only run per target.

        We deliberately don't parallelise — the toolbox's per-target
        planner can hit the same local network; doing them one at a
        time keeps log output ordered and easier to read.
        """
        for t in self._targets:
            try:
                result = await run_tool(
                    self._spec.name,
                    [t],
                    self._args,
                    plan_only=True,
                )
            except Exception as exc:  # noqa: BLE001
                result = ToolResult(
                    ok=False,
                    proof_ladder_state="failed",
                    proof_scope="not_target_contacted",
                    summary=f"plan crashed: {exc}",
                    error=str(exc),
                    targets=[t],
                )
            self._plan_results[t] = result
            # Auto-deselect planner-failed targets so the operator doesn't
            # have to manually uncheck them. lab unit default-deselect rule
            # still wins — once a row is unchecked it stays unchecked.
            if not result.ok and self._selected.get(t, True):
                self._selected[t] = False
            self._refresh_row(t)
            self._refresh_summary()
        self._plan_done = True
        self._refresh_prompt()

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _format_row(self, target: str) -> tuple[str, str, str, str, str]:
        sel = _CHECK_ON if self._selected.get(target, False) else _CHECK_OFF
        result = self._plan_results.get(target)
        if target in EVIDENCE_GAP_TARGETS and self._spec.risk == "destructive":
            notes = "[bold red]⚠ lab unit evidence-gap — default-deselected[/bold red]"
        elif result is None:
            notes = "[dim](planning...)[/dim]"
        elif not result.ok:
            notes = f"[red]plan refused: {result.summary or 'unknown'}[/red]"
        else:
            notes = (result.summary or "")[:60]
        plan_label = (
            "[dim]pending[/dim]" if result is None
            else "[green]ready[/green]" if result.ok
            else "[red]SKIP[/red]"
        )
        proof_state = (
            "—" if result is None else (result.proof_ladder_state or "—")
        )
        return (sel, target, plan_label, proof_state, notes)

    def _refresh_row(self, target: str) -> None:
        if self._table is None:
            return
        try:
            idx = self._targets.index(target)
        except ValueError:
            return
        from textual.coordinate import Coordinate
        cells = self._format_row(target)
        for col, value in enumerate(cells):
            try:
                self._table.update_cell_at(
                    Coordinate(idx, col), value
                )
            except Exception:  # noqa: BLE001
                continue

    def _selected_targets(self) -> list[str]:
        out: list[str] = []
        for t in self._targets:
            if not self._selected.get(t, False):
                continue
            # Don't include planner-failed rows even if they're somehow
            # still checked — defensive.
            r = self._plan_results.get(t)
            if r is not None and not r.ok:
                continue
            out.append(t)
        return out

    def _render_summary(self) -> str:
        total = len(self._targets)
        selected = len(self._selected_targets())
        evidence_gap_in = sum(
            1 for t in self._targets if t in EVIDENCE_GAP_TARGETS
        )
        bits = [
            f"[bold]{selected}[/bold] of {total} selected",
        ]
        if evidence_gap_in:
            bits.append(
                f"[dim]{evidence_gap_in} evidence-gap row(s) default-deselected[/dim]"
            )
        if not self._plan_done:
            bits.append("[yellow]planning...[/yellow]")
        return "  ·  ".join(bits)

    def _refresh_summary(self) -> None:
        if self._summary_label is not None:
            self._summary_label.update(self._render_summary())

    def _render_prompt(self) -> str:
        if not self._plan_done:
            return (
                "[dim]planning targets... Space toggles a row when ready · "
                "Esc cancels[/dim]"
            )
        n = len(self._selected_targets())
        destructive = self._spec.risk == "destructive"
        has_evidence_gap = any(
            t in EVIDENCE_GAP_TARGETS for t in self._targets
        )
        gap_suffix = (
            "  ([yellow]A skips lab unit evidence-gap — Space to override[/])"
            if destructive and has_evidence_gap else ""
        )
        if n == 0:
            return (
                "[bold red]No targets selected[/bold red]   "
                "Space to toggle · A select-all · N select-none · Esc cancel"
                + gap_suffix
            )
        return (
            f"Press [bold]Y[/] to authorise {n} target(s) · "
            "[bold]Space[/] toggle · [bold]A[/] all · "
            "[bold]N[/] none · [bold]Esc[/] cancel" + gap_suffix
        )

    def _refresh_prompt(self) -> None:
        if self._prompt_label is not None:
            self._prompt_label.update(self._render_prompt())

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_toggle_row(self) -> None:
        if self._table is None or self._table.row_count == 0:
            return
        idx = int(self._table.cursor_row or 0)
        if idx < 0 or idx >= len(self._targets):
            return
        target = self._targets[idx]
        # If planner refused this target, don't let the operator
        # re-select it — that would just push a guaranteed-fail row
        # into ProofLadderConfirm.
        result = self._plan_results.get(target)
        if result is not None and not result.ok:
            return
        self._selected[target] = not self._selected.get(target, False)
        self._refresh_row(target)
        self._refresh_summary()
        self._refresh_prompt()

    def action_select_all(self) -> None:
        """Select every target, with two automatic exclusions:

        * Targets the planner refused (``result.ok is False``) — selecting
          them would just push guaranteed-fail rows downstream.
        * Wave-4 audit SAFETY-3b: evidence-gap targets when the spec
          risk is destructive. These targets carry a the project docs
          safety rule (defaults to deselected). Bulk-A silently
          re-checking them would erase that rule. Operator must toggle
          Space explicitly per-row to opt in.
        """
        destructive = self._spec.risk == "destructive"
        for t in self._targets:
            r = self._plan_results.get(t)
            if r is not None and not r.ok:
                continue
            if destructive and t in EVIDENCE_GAP_TARGETS:
                continue
            self._selected[t] = True
        self._refresh_all_rows()

    def action_select_none(self) -> None:
        for t in self._targets:
            self._selected[t] = False
        self._refresh_all_rows()

    def _refresh_all_rows(self) -> None:
        for t in self._targets:
            self._refresh_row(t)
        self._refresh_summary()
        self._refresh_prompt()

    def action_authorise(self) -> None:
        if not self._plan_done:
            return
        targets = self._selected_targets()
        if not targets:
            return
        self.dismiss(targets)

    def action_cancel(self) -> None:
        self.dismiss(None)

    # ------------------------------------------------------------------
    # Public read-only API for callers + tests
    # ------------------------------------------------------------------

    @property
    def plan_done(self) -> bool:
        return self._plan_done

    @property
    def plan_results(self) -> dict[str, Optional[ToolResult]]:
        return dict(self._plan_results)

    @property
    def selected_targets(self) -> list[str]:
        return self._selected_targets()

    @property
    def all_targets(self) -> list[str]:
        return list(self._targets)

    def is_selected(self, target: str) -> bool:
        return bool(self._selected.get(target, False))


__all__ = ["FleetPlanTable"]
