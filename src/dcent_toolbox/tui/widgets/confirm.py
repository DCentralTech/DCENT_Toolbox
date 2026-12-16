# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Proof-ladder confirm modal.

Implements the two-phase safety gate for write/destructive/lab risk
tools. Most read-risk tools bypass this modal (they execute
directly from the caller).

Phase 1 — PLAN
    Runs ``run_tool(..., plan_only=True)`` and shows:

    * Tool name + colored risk badge
    * Target list (full IPs, one per line, never abbreviated)
    * Proof ladder state reported by the plan result
    * Captured plan output (scrollable)
    * Prompt: ``Y`` to authorise execution, ``Esc`` to cancel.

Phase 2 — EXECUTE
    On ``Y``, the modal:

    1. Switches title to "EXECUTING".
    2. Starts a streaming task driven by
       :func:`dcent_toolbox.tui.tools.stream_tool` whose lines update
       the body in place.
    3. Awaits the final ToolResult from :func:`run_tool` and renders
       the final ``proof_ladder_state`` + ``proof_scope`` + summary in
       the appropriate colour:

       * green   — completed / expected_version_observed
       * amber   — unknown_after_upload / device_online_after_upload
       * red     — failed / rejected / errored

Tools with ``has_plan_mode=False`` skip Phase 1 entirely and show a
single-step confirm dialog with target list + "Y to proceed".

If targets include ``203.0.113.78`` an extra prominent warning line
appears (the project docs evidence-gap install target). The user can still
proceed; this is a loud advisory, not a hard block.

Dismiss value is the final :class:`ToolResult` on completion, or
``None`` if the user cancelled before execution.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional, Sequence

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll, Horizontal
from textual.screen import ModalScreen
from textual.widgets import RichLog, Static

from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS

from ..assets.scene import keygen_spinner, scene_header
from ..tools import ToolResult, ToolSpec, run_tool, stream_tool


# Sentinel IP — flagged in the project docs as evidence-gap install target.
# Canonical owner is :data:`dcent_toolbox.core.evidence_gap.EVIDENCE_GAP_TARGETS`
# (a TUI-independent core module). This module re-exports it so every TUI
# wizard that does ``from .confirm import EVIDENCE_GAP_TARGETS`` and the two
# CLI destructive paths (``install.py`` / ``factory_reset.py``) all share the
# SAME frozenset object. Pinned by tests/test_evidence_gap_single_source.py.


_RISK_COLOR = {
    "read": "green",
    "write": "yellow",
    "destructive": "red",
    "lab": "magenta",
}

_CONFIRM_GATE_NOTE = (
    "Plan rows and JSON/CSV output are evidence only; this modal executes "
    "only after an explicit Y."
)

_RISK_TOKEN = {
    "read": "dcent-green",
    "write": "dcent-amber",
    "destructive": "dcent-red",
    "lab": "dcent-magenta",
}


# ---------------------------------------------------------------------------
# Keygen GENERATE swagger — DISPLAY FLAVOR ONLY.
#
# Operator decision (LOCKED): full keygen swagger everywhere, additive,
# including destructive confirms. The defining keygen interaction is a
# big ASCII "GENERATE" block that pulses while ready and a scene-verb
# running state ("CRACKING / OWNING / PWNED") during execution.
#
# This is a PURELY ADDITIVE rendered overlay. It NEVER:
#   * alters proof_ladder_state / proof_scope / summary / any ToolResult
#     field or JSON/CSV key (the merge gate diffs the proof-ladder
#     vocabulary — it must stay byte-identical),
#   * touches `_classify_terminal_state` or its vocabulary sets,
#   * changes the cancel-synthesis / double-Esc logic in
#     `_run_execute_phase` / `action_cancel`,
#   * gates anything. It is a label that pulses; that is all.
# ---------------------------------------------------------------------------

# Pulse frames for the ready-state GENERATE block. The TEXT never
# changes — only the surrounding shade-block ornament pulses, so the
# word stays legible (same discipline as the GroupTag sigil).
_GEN_READY_FRAMES: tuple[str, ...] = (
    "░▒▓  [ G E N E R A T E ]  ▓▒░",
    "▒▓█  [ G E N E R A T E ]  █▓▒",
    "░▒▓  [ G E N E R A T E ]  ▓▒░",
    " ▒░  [ G E N E R A T E ]  ░▒ ",
)

# Per-risk scene verb shown while executing. Truth-contract vocabulary
# (proof_ladder_state) is unaffected — this is the operator-facing
# flavor layer.
_SCENE_VERB = {
    "read": "PROBING",
    "write": "OWNING",
    "destructive": "CRACKING",
    "lab": "LIBERATING",
}
_GEN_RUN_FRAMES: tuple[str, ...] = (
    "▓▒░  ▮▯▯▯▯▯  {verb}…  ▓▒░",
    "▓▒░  ▮▮▯▯▯▯  {verb}…  ▓▒░",
    "▓▒░  ▮▮▮▮▯▯  {verb}…  ▓▒░",
    "▓▒░  ▮▮▮▮▮▮  {verb}…  ▓▒░",
)
_GEN_PULSE_TICK_S: float = 0.12


def _classify_terminal_state(state: str, ok: bool) -> str:
    """Return a colour name for the final-state line.

    Vocabulary follows the proof-ladder contracts plus a few common
    engine-level outcomes.
    """
    if not ok or state in {"failed", "rejected", "errored",
                           "failed_before_upload"}:
        return "red"
    green = {
        "completed",
        "expected_version_observed",
        "rollback_committed",
        "mining_proof_observed",
        "local_artifact_only",
    }
    if state in green:
        return "green"
    amber = {
        "unknown_after_upload",
        "device_online_after_upload",
        "upload_accepted",
        "verification_pending",
        "dry_run_ready",
        "confirmation_required",
    }
    if state in amber:
        return "yellow"
    return "white"


def _plan_indicates_failure(result: "ToolResult") -> bool:
    """A plan whose own proof-ladder state is a failure blocks execution."""
    return (not result.ok) or _classify_terminal_state(
        result.proof_ladder_state, result.ok
    ) == "red"


class ProofLadderConfirm(ModalScreen[Optional[ToolResult]]):
    """Two-phase confirm modal: plan → execute → result.

    For tools with ``has_plan_mode=False``, the plan phase is skipped
    and the modal opens directly in the "ready to execute" state.
    With ``approval_details``, the caller owns execution and the modal
    returns the operator's approval of a completed review.
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("y", "authorise", "Authorise / Proceed", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .confirm.<risk>*.

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def __init__(
        self,
        spec: ToolSpec,
        targets: Sequence[str],
        args: dict[str, Any] | None = None,
        *,
        fx: bool = True,
        approval_details: str | None = None,
    ) -> None:
        if approval_details is not None and spec.has_plan_mode:
            raise ValueError("An approval-only prompt needs a completed caller review.")
        risk_class = f"confirm-{spec.risk}"
        super().__init__(classes=f"confirm {risk_class}")
        self._spec = spec
        self._approval_details = approval_details
        self._targets: list[str] = list(targets)
        self._args: dict[str, Any] = dict(args or {})
        # ``--no-fx`` / reduced-motion: when False the GENERATE swagger
        # renders a single static frame (no timer, no ~8 Hz animation)
        # in this safety-critical destructive-confirm modal. Mirrors the
        # exact pattern of ``fx/accept_flash.py::AcceptFlash``.
        # Display-only — the proof-ladder vocabulary, cancel-synthesis
        # logic and all safety content are unaffected.
        self._fx = bool(fx)
        self._plan_result: ToolResult | None = None
        self._final_result: ToolResult | None = None
        self._phase = "plan" if spec.has_plan_mode else "ready"
        # Widgets filled in compose.
        self._title_label: Static | None = None
        self._target_label: Static | None = None
        self._warning_label: Static | None = None
        self._state_label: Static | None = None
        self._output_log: RichLog | None = None
        self._prompt_label: Static | None = None
        # Keygen GENERATE swagger — additive display-only label + its
        # own pulse timer (captured + stopped on unmount). Does NOT
        # participate in the proof-ladder / result path.
        self._swagger_label: Static | None = None
        self._swagger_frame: int = 0
        self._swagger_timer = None  # type: Any
        self._has_evidence_gap = any(
            t in EVIDENCE_GAP_TARGETS for t in self._targets
        )
        self._executing: bool = False
        self._cancelled: bool = False
        # Double-Esc guard while executing: first Esc signals the worker
        # to stop and arms this flag; second Esc actually dismisses. See
        # InstallWizard.action_cancel for the canonical idiom.
        self._cancel_pending: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(
            id="confirm-root",
            classes="confirm-root",
        ):
            self._title_label = Static(
                self._render_title(),
                classes="confirm-title",
            )
            yield self._title_label

            # Target block — never abbreviated.
            self._target_label = Static(
                self._render_targets(),
                classes="confirm-targets",
            )
            yield self._target_label

            # Optional lab unit warning line.
            self._warning_label = Static(
                self._render_warning(),
                classes="confirm-warning",
            )
            yield self._warning_label

            self._state_label = Static(
                self._render_state_line(),
                classes="confirm-state",
            )
            yield self._state_label

            # Keygen GENERATE swagger — additive flavor block. Pulses
            # "[ G E N E R A T E ]" while ready, "CRACKING…/OWNING…" while
            # executing. Display only — never feeds the result/JSON path.
            self._swagger_label = Static(
                self._render_swagger(),
                classes="confirm-swagger",
            )
            yield self._swagger_label

            with VerticalScroll(classes="confirm-body"):
                self._output_log = RichLog(
                    id="confirm-output",
                    classes="confirm-output",
                    highlight=False,
                    markup=True,
                    wrap=True,
                )
                yield self._output_log

            self._prompt_label = Static(
                self._render_prompt(),
                classes="confirm-prompt",
            )
            yield self._prompt_label

    def on_mount(self) -> None:
        # Keygen GENERATE swagger pulse — additive, display-only. The
        # timer is captured + stopped on unmount so a dismissed modal
        # never leaks a pulse callback.
        #
        # ``--no-fx`` / reduced-motion (``self._fx is False``): schedule
        # NO timer at all — the swagger label is left on its single
        # static frame 0 (rendered in compose via _render_swagger with
        # _swagger_frame == 0). Same discipline as the other FX widgets
        # under --no-fx; the safety content (title, targets, lab unit
        # warning, proof-ladder line, Y/Esc prompt) is fully visible and
        # unchanged either way.
        if self._fx:
            self._swagger_timer = self.set_interval(
                _GEN_PULSE_TICK_S, self._tick_swagger
            )
        # Kick off the plan phase (if applicable) as soon as we're up.
        if self._phase == "plan":
            self._run_plan_phase()

    def on_unmount(self) -> None:
        if self._swagger_timer is not None:
            try:
                self._swagger_timer.stop()
            except Exception:  # noqa: BLE001
                pass
            self._swagger_timer = None

    def _tick_swagger(self) -> None:
        """Advance the GENERATE swagger pulse frame (display only)."""
        self._swagger_frame += 1
        if self._swagger_label is not None:
            self._swagger_label.update(self._render_swagger())

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _render_title(self) -> str:
        risk = self._spec.risk
        color = _RISK_COLOR.get(risk, "white")
        token = _RISK_TOKEN.get(risk, "dcent-white")
        phase_label = {
            "plan": "PLAN",
            "plan-ready": "PLAN",
            "plan-failed": "BLOCKED",
            "ready": "CONFIRM",
            "executing": "EXECUTE",
            "done": "RESULT",
        }.get(self._phase, "CONFIRM")
        # Wrap the modal heading in the scene-canon ░▒▓ … ▓▒░ ornament
        # so plan/execute phases match the rest of the keygen chrome.
        wrapped_label = f"░▒▓ PROOF LADDER :: {phase_label} ▓▒░"
        return (
            f"{scene_header(wrapped_label, token)} "
            f"[bold {color}]{self._spec.title} [{risk.upper()}][/]"
        )

    def _render_targets(self) -> str:
        if self._approval_details is not None:
            return ""
        if not self._targets:
            return "[dim]no targets[/dim]"
        n = len(self._targets)
        head = (
            f"Target ({n} miner{'s' if n != 1 else ''}):"
        )
        body = "\n".join(f"  • {t}" for t in self._targets)
        return f"{head}\n{body}"

    def _render_warning(self) -> str:
        if not self._has_evidence_gap:
            return ""
        return (
            "[bold red]⚠ 203.0.113.78 is flagged as evidence-gap install "
            "target in the project docs — explicit authorization required[/bold red]"
        )

    def _render_state_line(self) -> str:
        if self._phase == "plan":
            return (
                f"{keygen_spinner(self._swagger_frame, label='planning')} "
                "[dim]plan_only=True[/dim]"
            )
        if self._phase == "ready":
            if self._approval_details is not None:
                return self._approval_details
            return (
                "[yellow]ready to execute · no plan available[/yellow]\n"
                f"[dim]{_CONFIRM_GATE_NOTE}[/dim]"
            )
        if self._phase == "plan-failed":
            r = self._plan_result
            state = r.proof_ladder_state if r is not None else "failed"
            scope = r.proof_scope if r is not None else "not_target_contacted"
            return (
                f"[bold red]plan proof_ladder_state[/]: {state}   "
                f"[bold red]plan proof_scope[/]: {scope}\n"
                "[bold red]execution: not_started · blocked — plan phase "
                "failed[/]"
            )
        if self._phase == "executing":
            return keygen_spinner(self._swagger_frame, label="executing")
        # done
        if self._final_result is None:
            return ""
        r = self._final_result
        color = _classify_terminal_state(r.proof_ladder_state, r.ok)
        return (
            f"[bold {color}]proof_ladder_state[/]: {r.proof_ladder_state}   "
            f"[bold {color}]proof_scope[/]: {r.proof_scope}\n"
            f"summary: {r.summary or '(no summary)'}"
        )

    def _render_prompt(self) -> str:
        if self._phase in ("plan",):
            return (
                f"{keygen_spinner(self._swagger_frame, label='preparing')} "
                "[dim]Esc cancels before execution[/dim]"
            )
        if self._phase == "ready":
            return (
                "Press [bold]Y[/] to proceed · [bold]Esc[/] to cancel · "
                "structured output cannot authorise execution"
            )
        if self._phase == "executing":
            if self._cancel_pending:
                return "[bold red]cancelling... Esc again to abort modal[/]"
            return "[dim]running... Esc to cancel[/dim]"
        if self._phase == "plan-failed":
            return (
                "[bold red]execution blocked — plan failed[/] · "
                "Press Esc to close"
            )
        if self._phase == "done":
            return "Press [bold]Esc[/] to close"
        # default
        return (
            "Press [bold]Y[/] to authorise execution · "
            "[bold]Esc[/] to cancel · "
            "structured output cannot authorise execution"
        )

    def _render_swagger(self) -> str:
        """Render the additive GENERATE / scene-verb swagger block.

        DISPLAY FLAVOR ONLY. This string is never parsed, never stored
        in a ToolResult, never emitted to JSON/CSV, and never gates
        anything. It pulses while the operator is deciding ("[ G E N E
        R A T E ]") and runs a scene-verb bar while executing
        ("CRACKING… / OWNING…"). The proof-ladder vocabulary on the
        state line above is untouched.
        """
        risk = self._spec.risk
        color = _RISK_COLOR.get(risk, "white")
        if self._phase in ("executing",):
            verb = _SCENE_VERB.get(risk, "RUNNING")
            frame = _GEN_RUN_FRAMES[
                self._swagger_frame % len(_GEN_RUN_FRAMES)
            ].format(verb=verb)
            return f"[bold {color}]{frame}[/bold {color}]"
        if self._phase in ("plan", "done", "plan-failed"):
            # No pulse while planning (state line owns that), after the
            # run has settled (the result line is the headline), or when
            # the plan phase is blocked (operator cannot generate a
            # blocked run — CE-331).
            return ""
        # ready / plan-ready — the operator is at the GENERATE moment.
        frame = _GEN_READY_FRAMES[
            self._swagger_frame % len(_GEN_READY_FRAMES)
        ]
        return f"[bold {color}]{frame}[/bold {color}]"

    def _refresh_labels(self) -> None:
        if self._title_label is not None:
            self._title_label.update(self._render_title())
        if self._state_label is not None:
            self._state_label.update(self._render_state_line())
        if self._prompt_label is not None:
            self._prompt_label.update(self._render_prompt())
        if self._swagger_label is not None:
            self._swagger_label.update(self._render_swagger())

    # ------------------------------------------------------------------
    # Plan phase
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_plan_phase(self) -> None:
        try:
            def _log(line: str) -> None:
                if self._output_log is not None:
                    self._output_log.write(line)

            result = await run_tool(
                self._spec.name,
                self._targets,
                self._args,
                plan_only=True,
                on_log=_log,
            )
        except Exception as exc:  # noqa: BLE001
            if self._output_log is not None:
                self._output_log.write(f"[red]plan failed: {exc}[/red]")
            # Fail closed: a crashed plan phase must NOT downgrade to the
            # authorizable "ready" state (CE-331). Block execution entirely.
            self._plan_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=f"plan phase crashed: {exc}",
                error=str(exc),
                targets=list(self._targets),
            )
            self._phase = "plan-failed"
            self._refresh_labels()
            return
        self._plan_result = result
        if self._output_log is not None and result.raw_output:
            self._output_log.write(result.raw_output)
        if _plan_indicates_failure(result):
            # Fail closed (CE-331): a plan that reports failure can never
            # authorise execution — the gate exists to refuse exactly this.
            self._phase = "plan-failed"
            self._refresh_labels()
            return
        # After plan: wait for Y. We stage at "ready"-like phase but
        # display the plan's proof_ladder_state on the state line.
        self._phase = "plan-ready"
        if self._state_label is not None:
            self._state_label.update(self._render_plan_state())
        self._refresh_labels()

    def _render_plan_state(self) -> str:
        r = self._plan_result
        if r is None:
            return ""
        color = _classify_terminal_state(r.proof_ladder_state, r.ok)
        return (
            f"[bold {color}]plan proof_ladder_state[/]: "
            f"{r.proof_ladder_state}   "
            f"[bold {color}]plan proof_scope[/]: {r.proof_scope}\n"
            f"[dim]{_CONFIRM_GATE_NOTE}[/dim]"
        )

    # ------------------------------------------------------------------
    # Execute phase
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_execute_phase(self) -> None:
        """Execute the tool exactly once via ``stream_tool``.

        ``stream_tool`` internally invokes ``run_tool`` and emits the
        final structured ``ToolResult`` as a ``__tool_result__:<json>``
        sentinel on its last yielded line. We MUST NOT call
        ``run_tool`` a second time — destructive ops would execute
        twice (and 2N+2 times for fleet ops). This is a brick risk.
        """
        import json

        self._executing = True
        self._phase = "executing"
        self._refresh_labels()
        if self._output_log is not None:
            self._output_log.write(
                f"[bold yellow]── executing {self._spec.name} ──[/]"
            )

        result: ToolResult | None = None
        sentinel_payload: dict | None = None
        from dcent_toolbox.core.wizard_identity import confirm_install_execute_block

        blocked = confirm_install_execute_block(
            self._spec.name, self._targets, self._args
        )
        if blocked:
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=blocked,
                targets=list(self._targets),
                error=blocked,
                device_contact="none",
            )
            self._final_result = result
            self._executing = False
            self._phase = "done"
            if self._output_log is not None:
                self._output_log.write(f"[red]execute refused:[/red] {blocked}")
            self._refresh_labels()
            return
        # The operator pressed Y to authorise this execute phase, which IS the
        # confirmation the CLI's `--yes` gate demands. Inject yes=True here (only
        # on execute, never on the plan phase) so destructive ops — install/flash
        # routed through palette / device-menu / fleet-ops — actually run instead
        # of returning confirmation_required and silently no-op'ing (A2d-2).
        # Tools without a --yes gate ignore the extra key.
        # Write-blocked install identities never reach this branch.
        execute_args = {**self._args, "yes": True}
        if self._spec.name in {"host-package", "native-sd-files", "native-sd-first-boot"}:
            # Carry the exact displayed local package identities into the
            # existing consumer; never ask operators to copy a digest.
            import copy
            execute_args["_host_package_plan"] = copy.deepcopy(
                self._plan_result.rows[0].get("plan")
                if self._plan_result and self._plan_result.ok and self._plan_result.rows else None
            )
        try:
            async for line in stream_tool(
                self._spec.name,
                self._targets,
                execute_args,
                plan_only=False,
            ):
                if self._cancelled:
                    # Esc pressed mid-stream — stop consuming. We do
                    # NOT parse a result; we synthesize a cancelled
                    # ToolResult so the modal closes cleanly.
                    break
                if isinstance(line, str) and line.startswith(
                    "__tool_result__:"
                ):
                    try:
                        sentinel_payload = json.loads(
                            line[len("__tool_result__:"):]
                        )
                    except Exception:  # noqa: BLE001
                        sentinel_payload = None
                    continue
                if self._output_log is not None:
                    self._output_log.write(line)
        except Exception as exc:  # noqa: BLE001
            if self._output_log is not None:
                self._output_log.write(f"[red]stream failed: {exc}[/red]")

        if self._cancelled:
            # Cancel ALWAYS wins, even if a sentinel was buffered just
            # before the operator pressed Esc. Synthesizing the cancelled
            # result unconditionally here prevents a mid-stream cancel
            # from being mislabeled as succeeded/failed.
            result = ToolResult(
                ok=False,
                proof_ladder_state="cancelled",
                proof_scope="execution_attempted_only",
                summary="execution cancelled by operator",
                targets=list(self._targets),
            )
        elif sentinel_payload is not None:
            try:
                result = ToolResult(
                    ok=bool(sentinel_payload.get("ok", False)),
                    proof_ladder_state=str(sentinel_payload.get(
                        "proof_ladder_state", "failed"
                    )),
                    proof_scope=str(sentinel_payload.get(
                        "proof_scope", "execution_attempted_only"
                    )),
                    summary=str(sentinel_payload.get("summary", "")),
                    rows=list(sentinel_payload.get("rows", []) or []),
                    raw_output=str(sentinel_payload.get("raw_output", "")),
                    error=sentinel_payload.get("error"),
                    device_contact=sentinel_payload.get(
                        "device_contact", "none"
                    ),
                    targets=list(
                        sentinel_payload.get("targets", self._targets)
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                result = ToolResult(
                    ok=False,
                    proof_ladder_state="failed",
                    proof_scope="execution_attempted_only",
                    summary=f"sentinel parse crashed: {exc}",
                    error=str(exc),
                    targets=list(self._targets),
                )
        if result is None:
            # Stream ended without sentinel (e.g. stream_tool crashed
            # before completion). Surface as a failed result rather
            # than re-invoking run_tool (which would double-execute).
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="execution_attempted_only",
                summary="execution stream ended without result",
                targets=list(self._targets),
            )

        self._final_result = result
        self._phase = "done"
        self._executing = False
        self._refresh_labels()
        # If operator pressed Esc mid-stream, auto-dismiss now that the
        # worker has settled and _final_result is set. This ensures the
        # caller always receives a proper ToolResult (with
        # proof_ladder_state='cancelled') instead of the modal hanging.
        if self._cancel_pending:
            self.dismiss(self._final_result)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_authorise(self) -> None:
        """Y key — plan→execute or ready→execute or done→close."""
        if self._phase in ("plan",):
            # Still planning — ignore Y until plan completes.
            return
        if self._phase == "plan-failed":
            return  # fail closed: a failed/crashed plan can never be authorised
        if self._phase in ("plan-ready", "ready"):
            if self._approval_details is not None:
                self.dismiss(ToolResult(
                    ok=True, proof_ladder_state="local_artifact_only", proof_scope="not_target_contacted",
                    summary="Operator confirmed the displayed review.", targets=list(self._targets),
                ))
                return
            self._run_execute_phase()
            return
        if self._phase == "done":
            self.dismiss(self._final_result)

    def action_cancel(self) -> None:
        """Esc key — double-press to abort while a worker is running.

        First Esc during execution does NOT dismiss: it signals the
        streaming worker to stop (``_cancelled``) and arms
        ``_cancel_pending`` so the modal stays open showing
        "cancelling...". The worker then synthesizes a cancelled
        ``ToolResult`` and the modal dismisses with it. A second Esc
        forces the dismiss immediately even if the worker hasn't
        observed the cancel yet. When NOT executing, Esc closes
        returning the latest result (or ``None``) as before.
        """
        if self._executing and not self._cancel_pending:
            # First Esc mid-stream: signal stop, keep modal open.
            self._cancelled = True
            self._cancel_pending = True
            if self._prompt_label is not None:
                self._prompt_label.update(
                    "[bold red]cancelling... Esc again to abort modal[/]"
                )
            return
        # Either not executing (normal close) or this is the second Esc
        # (force close). The worker, if it finished, will already have
        # set _final_result; if it hasn't, returning None mirrors the
        # pre-execution cancel contract.
        self.dismiss(self._final_result)

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def phase(self) -> str:
        return self._phase

    @property
    def plan_result(self) -> Optional[ToolResult]:
        return self._plan_result

    @property
    def final_result(self) -> Optional[ToolResult]:
        return self._final_result

    @property
    def has_evidence_gap_warning(self) -> bool:
        return self._has_evidence_gap

    @property
    def cancel_pending(self) -> bool:
        """True when Esc was pressed mid-execution and worker is draining."""
        return self._cancel_pending


__all__ = [
    "ProofLadderConfirm",
    "EVIDENCE_GAP_TARGETS",
    "_classify_terminal_state",
]
