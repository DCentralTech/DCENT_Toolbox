# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT_OS Install Wizard — multi-step modal.

Walks the operator from "I have this miner" to "DCENT_OS is
installed" with auto-route detection and the existing proof-ladder
safety contract.

Steps: ``target → route → artifact → plan → execute → verify``.

State machine lives in :class:`InstallWizard`. Per-step rendering
delegates to ``tui.install.wizard_steps`` so each step stays small
and testable.

S2.7 update — Step 6 (Verify) ALWAYS calls
``core/verifier.verify_mining`` via the ``verify_mining_proof``
ToolSpec; the wizard never closes with "verify pending". PROVEN
auto-dismisses after 3s; PARTIAL offers retry/accept-partial;
FAILED/UNVERIFIABLE escalates to :class:`ProofLadderConfirm`.

Bindings:

* ``Enter`` / ``N`` — Next (advance to the next step if can_advance)
* ``Backspace`` — Back (previous step; refuses past Step 4 if
  execution is active)
* ``↑`` / ``↓`` — change selection in Steps 2 + 3
* ``Y`` — authorise (Step 4); double-Y for 203.0.113.78 targets
* ``P`` — re-run plan (Step 4)
* ``R`` — retry execute (Step 5, on failure)
* ``V`` — run verify (Step 6) — re-runs mining-proof verification
* ``A`` — accept partial proof (Step 6, PARTIAL verdict only)
* ``C`` — open ProofLadderConfirm to authorise mining_proof_pending
  close (Step 6, FAILED/UNVERIFIABLE verdict only)
* ``Esc`` — cancel; asks for confirmation if past Step 4
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from ..assets.scene import KEYGEN_SPINNER_FRAMES, scene_header
from ..catalog import FirmwareArtifact
from ..install import RouteContext, RoutePlan, classify_routes
from ..install.wizard_steps import (
    STEPS,
    STEP_ORDER,
    ArtifactStep,
    ExecuteStep,
    MethodStep,
    PlanStep,
    RouteStep,
    SdCardStep,
    UsbOtgStep,
    TargetStep,
    VerifyStep,
)
from ..install.wizard_steps.method import default_method_for
from ..install.wizard_steps.plan import (
    EVIDENCE_GAP_TARGETS,
    has_evidence_gap_target,
)
from ..tools import ToolResult


@dataclass
class WizardOutcome:
    """What the modal returns on dismiss.

    Truthy ``executed`` means we at least reached Step 5; ``success``
    is True only if the install pipeline reported ok=True.
    """

    cancelled: bool = True
    executed: bool = False
    success: bool = False
    final_result: Optional[ToolResult] = None


class InstallWizard(ModalScreen[WizardOutcome]):
    """The multi-step install wizard modal."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("n", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
        Binding("up", "select_prev", "Up", show=False),
        Binding("down", "select_next", "Down", show=False),
        Binding("y", "authorise", "Authorise", show=False),
        Binding("o", "choose_origin", "Choose origin", show=False),
        Binding("w", "acknowledge_risk", "Acknowledge risk", show=False),
        Binding("p", "rerun_plan", "Re-run plan", show=False),
        Binding("r", "retry_execute", "Retry", show=False),
        Binding("v", "run_verify", "Verify", show=False),
        Binding("m", "review_mining", "Review mining consent", show=False),
        # S2.7: PARTIAL → accept-partial; FAILED/UNVERIFIABLE → escalate.
        Binding("a", "accept_partial", "Accept partial proof", show=False),
        Binding("c", "confirm_proof_pending", "Confirm mining_proof_pending",
                show=False),
    ]

    DEFAULT_CSS = ""  # tui.tcss .install-wizard* — graceful fallback when missing.

    def __init__(
        self,
        *,
        targets: Sequence[str],
        contexts: Optional[dict[str, dict]] = None,
        artifacts: Optional[Sequence[FirmwareArtifact]] = None,
        # Hooks make the wizard testable without Textual workers.
        run_tool_async=None,
        catalog_scanner=None,
    ) -> None:
        super().__init__(classes="install-wizard")
        self._targets: list[str] = list(targets)
        # Wizard mutable state — passed by reference to every step.
        self.state: dict[str, Any] = {
            "targets": self._targets,
            "contexts": dict(contexts or {}),
            # Novice-facing install/recovery fork (set on Method-step entry).
            "chosen_method": None,
            "route_plans": [],
            "chosen_route_key": None,
            "all_artifacts": list(artifacts) if artifacts is not None else [],
            "filtered_artifacts": [],
            "chosen_artifact_path": None,
            "plan_running": False,
            "plan_result": None,
            "double_y_count": 0,
            "authorised": False,
            "execute_running": False,
            "execute_log": [],
            "execute_result": None,
            "verify_running": False,
            "verify_result": None,
            "verify_rows": [],
            "verify_progress": [],
            "verify_wait_seconds": 180,
            "verify_partial_accepted": False,
            "verify_proof_pending_authorised": False,
            "verify_escalating": False,
            "verify_auto_dismiss_in": None,
            "cancel_pending": False,
            "spinner_frame": 0,
        }
        self._step_idx: int = 0
        # Optional injected dependencies for tests.
        self._run_tool_async = run_tool_async
        self._catalog_scanner = catalog_scanner
        from dcent_toolbox.core.wizard_identity import attach_shared_profiles

        attach_shared_profiles(self.state)
        # Widgets.
        self._title_label: Optional[Static] = None
        self._stepper_label: Optional[Static] = None
        self._body_label: Optional[Static] = None
        self._hint_label: Optional[Static] = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="install-wizard-root", classes="install-wizard-root"):
            self._title_label = Static(
                self._render_title(),
                classes="install-wizard-title",
            )
            yield self._title_label
            self._stepper_label = Static(
                self._render_stepper(),
                classes="install-wizard-stepper",
            )
            yield self._stepper_label
            with VerticalScroll(classes="install-wizard-body-wrap"):
                self._body_label = Static(
                    self._render_body(),
                    classes="install-wizard-body",
                )
                yield self._body_label
            self._hint_label = Static(
                self._render_hint(),
                classes="install-wizard-hint",
            )
            yield self._hint_label

    def on_mount(self) -> None:
        # Compute route plans for the (first) target and prime the
        # artifact list if it wasn't pre-populated.
        self._refresh_route_plans()
        if not self.state["all_artifacts"]:
            self._scan_catalog()
        self._refresh_filtered_artifacts()
        self._refresh()

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _current_step(self):
        return STEPS[STEP_ORDER[self._step_idx]]

    def _render_title(self) -> str:
        return scene_header("DCENT_OS INSTALL WIZARD", "dcent-magenta")

    def _visible_step_keys(self) -> list[str]:
        """The step keys on the CURRENT branch, in display order.

        The wizard forks at ``method``: SD and USB-OTG end in guidance, while
        Network/UART continue through route planning and verification. Before
        a method is chosen only the first two steps are certain.
        """
        from ..install.wizard_steps.method import InstallMethod
        method = self.state.get("chosen_method")
        if method == InstallMethod.SD_CARD.value:
            return ["target", "method", "sdcard"]
        if method == InstallMethod.USB_OTG.value:
            return ["target", "method", "usb_otg"]
        if method in (
            InstallMethod.NETWORK_OTA.value,
            InstallMethod.UART_RESCUE.value,
        ):
            return ["target", "method", "route", "artifact", "plan",
                    "execute", "verify"]
        return ["target", "method"]

    def _render_stepper(self) -> str:
        visible = self._visible_step_keys()
        current_key = STEP_ORDER[self._step_idx]
        parts: list[str] = []
        for i, key in enumerate(visible):
            title = STEPS[key].STEP_TITLE
            done = STEP_ORDER.index(key) < self._step_idx and key != current_key
            if key == current_key:
                parts.append(f"[bold cyan][{i + 1} {title}][/bold cyan]")
            elif done:
                parts.append(f"[green]✓ {i + 1} {title}[/green]")
            else:
                parts.append(f"[dim]{i + 1} {title}[/dim]")
        # When the branch isn't decided yet, hint that more steps follow.
        if len(visible) == 2:
            parts.append("[dim]…[/dim]")
        return "   ".join(parts)

    def _render_body(self) -> str:
        try:
            return self._current_step().render(self.state)
        except Exception as exc:  # noqa: BLE001
            return f"[red]step render failed: {exc}[/red]"

    def _render_hint(self) -> str:
        try:
            hint = self._current_step().hint()
        except Exception:  # noqa: BLE001
            hint = ""
        if self.state.get("cancel_pending"):
            return "[bold red]Esc again to cancel this wizard[/bold red]  ·  " + hint
        return hint

    def _refresh(self) -> None:
        if (
            self.state.get("plan_running")
            or self.state.get("execute_running")
            or self.state.get("verify_running")
        ):
            self.state["spinner_frame"] = (
                int(self.state.get("spinner_frame", 0)) + 1
            ) % len(KEYGEN_SPINNER_FRAMES)
        if self._title_label is not None:
            self._title_label.update(self._render_title())
        if self._stepper_label is not None:
            self._stepper_label.update(self._render_stepper())
        if self._body_label is not None:
            self._body_label.update(self._render_body())
        if self._hint_label is not None:
            self._hint_label.update(self._render_hint())

    # ------------------------------------------------------------------
    # Step transitions
    # ------------------------------------------------------------------

    def _next_step_idx(self) -> Optional[int]:
        """Branch-aware next-step index (or None if this step is terminal).

        SD and USB-OTG use terminal guidance steps. Network and UART continue
        at ``route``.
        """
        key = STEP_ORDER[self._step_idx]
        if key == MethodStep.STEP_KEY:
            if MethodStep.chosen_is_sd(self.state):
                return STEP_ORDER.index(SdCardStep.STEP_KEY)
            if MethodStep.chosen_is_usb_otg(self.state):
                return STEP_ORDER.index(UsbOtgStep.STEP_KEY)
            return STEP_ORDER.index(RouteStep.STEP_KEY)
        if key in (SdCardStep.STEP_KEY, UsbOtgStep.STEP_KEY):
            return None  # terminal informational step
        if self._step_idx >= len(STEP_ORDER) - 1:
            return None
        return self._step_idx + 1

    def _prev_step_idx(self) -> Optional[int]:
        """Branch-aware previous-step index (skips the not-taken fork)."""
        key = STEP_ORDER[self._step_idx]
        if key in (RouteStep.STEP_KEY, SdCardStep.STEP_KEY, UsbOtgStep.STEP_KEY):
            return STEP_ORDER.index(MethodStep.STEP_KEY)
        if self._step_idx == 0:
            return None
        return self._step_idx - 1

    def action_advance(self) -> None:
        step = self._current_step()
        if not step.can_advance(self.state):
            return
        key = STEP_ORDER[self._step_idx]
        # SD-card branch is terminal — Enter closes with an informational
        # (non-executed, nothing-was-written) outcome.
        if key in (SdCardStep.STEP_KEY, UsbOtgStep.STEP_KEY):
            self._dismiss_off_device_guide()
            return
        nxt = self._next_step_idx()
        if nxt is None:
            # Final network step (verify) — Enter closes the wizard.
            self._dismiss_success()
            return
        self._step_idx = nxt
        self._on_step_entered()
        self._refresh()

    def action_back(self) -> None:
        # Refuse to go back from Execute/Verify while execution is active.
        if self.state.get("execute_running"):
            return
        prev = self._prev_step_idx()
        if prev is None:
            return
        self._step_idx = prev
        # Wave-4 audit SAFETY-3a: navigating Back from Plan invalidates
        # any accumulated double-Y authorisations. Without this reset
        # an operator could press Y once on Plan (count=1), Backspace
        # to Artifact, advance forward, press Y once (count=2), and
        # bypass the lab unit double-Y safeguard.
        if self.state.pop("nano3s_grants", None):
            self.state["plan_result"] = None
        self.state["double_y_count"] = 0
        self.state["authorised"] = False
        self.state.pop("reviewed_risks", None)
        self.state.pop("origin_choice", None)
        self.state.pop("reviewed_origin", None)
        self.state["plan_result"] = None
        self._refresh()

    def action_select_prev(self) -> None:
        self._select(-1)

    def action_select_next(self) -> None:
        self._select(+1)

    def _select(self, delta: int) -> None:
        step = self._current_step()
        if step is MethodStep:
            MethodStep.select_next(self.state, delta)
        elif step is RouteStep:
            RouteStep.select_next(self.state, delta)
            # Route change invalidates the chosen artifact.
            self.state["chosen_artifact_path"] = None
            self._refresh_filtered_artifacts()
        elif step is ArtifactStep:
            ArtifactStep.select_next(self.state, delta)
        self._refresh()

    def action_choose_origin(self) -> None:
        from ..install.wizard_steps.plan import origin_choices, pending_origin_row

        if self._current_step() is PlanStep and not self.state.get("plan_running") and len(self._targets) == 1:
            if row := pending_origin_row(self.state.get("plan_result")):
                choices = origin_choices(row)
                current = self.state.get("origin_choice")
                index = (choices.index(current) + 1) % len(choices) if current in choices else 0
                self.state["origin_choice"] = choices[index]
                self._refresh()

    def action_acknowledge_risk(self) -> None:
        from ..install.wizard_steps.plan import origin_choices, pending_origin_row, pending_risk_rows
        from dcent_toolbox.core.install_risk import risk_review_subject

        if self._current_step() is not PlanStep or self.state.get("plan_running"):
            return
        result = self.state.get("plan_result")
        if row := pending_origin_row(result):
            choice = self.state.get("origin_choice")
            if choice not in origin_choices(row) or len(self._targets) != 1:
                return
            self.state["reviewed_origin"] = {
                "ip": row["ip"], "origin": choice, "observations": row["origin_observations"],
                "board_target": row.get("board_target"),
                "package": row["package"],
            }
            self.state["plan_result"] = None
            self._run_plan()
            return
        pending = pending_risk_rows(result)
        if pending:
            self.state["reviewed_risks"] = {row["ip"]: risk_review_subject(row) for row in pending}
            self.state["plan_result"] = None
            self.state["authorised"] = False
            self.state["double_y_count"] = 0
            self._run_plan()

    def action_authorise(self) -> None:
        step = self._current_step()
        if step is not PlanStep:
            return
        plan = self.state.get("plan_result")
        if plan is None or self.state.get("plan_running"):
            return
        try:
            from dcent_toolbox.core.nano3s_install_warning import warning_identity
        except ImportError:
            warning_identity = None
        if warning_identity is not None:
            pending_nano = [
                row for row in (getattr(plan, "rows", None) or ())
                if (row.get("risk_warning") or {}).get("board_target") == "avalon-nano3s"
                and row["risk_warning"].get("acknowledgement_required")
                and not row["risk_warning"].get("acknowledged")
            ]
            if pending_nano:
                grants = {row.get("ip"): warning_identity(row) for row in pending_nano}
                if all(grants.values()):
                    self.state["nano3s_grants"] = grants
                    self.state["plan_result"] = None
                    self.state["plan_running"] = True
                    self._run_plan()
                return
        from ..install.wizard_steps.plan import pending_risk_rows
        if not plan.ok or pending_risk_rows(plan):
            return
        from dcent_toolbox.core.wizard_identity import wizard_execute_block

        if wizard_execute_block(self.state):
            return
        if has_evidence_gap_target(self._targets):
            count = self.state.get("double_y_count", 0) + 1
            self.state["double_y_count"] = count
            if count < 2:
                self._refresh()
                return
        self.state["authorised"] = True
        # Auto-advance to execute step.
        self.action_advance()

    def action_rerun_plan(self) -> None:
        if self._current_step() is not PlanStep:
            return
        self.state.pop("reviewed_risks", None)
        self.state.pop("origin_choice", None)
        self.state.pop("reviewed_origin", None)
        self.state.pop("nano3s_grants", None)
        self.state["plan_result"] = None
        self.state["plan_running"] = False
        self.state["double_y_count"] = 0
        self.state["authorised"] = False
        from dcent_toolbox.core.wizard_identity import wizard_execute_block

        blocked = wizard_execute_block(self.state)
        if blocked:
            self.state["plan_result"] = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=blocked,
                targets=list(self._targets),
                error=blocked,
                device_contact="none",
            )
            self._refresh()
            return
        self._run_plan()

    def action_retry_execute(self) -> None:
        if self._current_step() is not ExecuteStep:
            return
        result = self.state.get("execute_result")
        if result is not None and not result.ok:
            self.state["execute_result"] = None
            self.state["execute_log"] = []
            self._run_execute()

    def action_review_mining(self) -> None:
        if (self._current_step() is VerifyStep and len(self._targets) == 1
                and getattr(self.state.get("execute_result"), "ok", False)):
            from ..install.mining_consent import review_mining_consent
            self.run_worker(review_mining_consent(self, self._targets[0], self._call_tool),
                            group="mining-consent", exclusive=True)

    def action_run_verify(self) -> None:
        if self._current_step() is not VerifyStep:
            return
        self._run_verify()

    def action_cancel(self) -> None:
        executed = self.state.get("execute_running") or self.state.get(
            "execute_result"
        ) is not None
        # Past Step 4 (Plan/Execute/Verify), require a second Esc so a
        # stray keypress cannot close the install workflow mid-proof.
        if self._step_idx >= STEP_ORDER.index("plan") and not self.state.get(
            "cancel_pending"
        ):
            self.state["cancel_pending"] = True
            self._refresh()
            return
        outcome = WizardOutcome(
            cancelled=True,
            executed=bool(executed),
            success=bool(
                self.state.get("execute_result")
                and self.state["execute_result"].ok
            ),
            final_result=self.state.get("execute_result"),
        )
        self.dismiss(outcome)

    def _dismiss_success(self) -> None:
        result = self.state.get("execute_result")
        outcome = WizardOutcome(
            cancelled=False,
            executed=result is not None,
            success=bool(result and result.ok),
            final_result=result,
        )
        self.dismiss(outcome)

    def _dismiss_off_device_guide(self) -> None:
        """Close after showing SD-card or USB-OTG guidance.

        Both branches require physical operator work outside the wizard. The
        close is informational; the wizard did not contact or write a miner.
        """
        self.dismiss(
            WizardOutcome(
                cancelled=False,
                executed=False,
                success=False,
                final_result=None,
            )
        )

    # ------------------------------------------------------------------
    # Step-entered side effects (kick off async work)
    # ------------------------------------------------------------------

    def _on_step_entered(self) -> None:
        step = self._current_step()
        if step is MethodStep:
            # Pre-select the honest recommendation so the stepper preview and
            # the default cursor are correct the instant the step is shown.
            if self.state.get("chosen_method") is None:
                self.state["chosen_method"] = default_method_for(self.state)
            return
        if step is PlanStep:
            if self.state.get("plan_result") is None:
                from dcent_toolbox.core.wizard_identity import wizard_execute_block

                blocked = wizard_execute_block(self.state)
                if blocked:
                    self.state["plan_result"] = ToolResult(
                        ok=False,
                        proof_ladder_state="failed",
                        proof_scope="not_target_contacted",
                        summary=blocked,
                        targets=list(self._targets),
                        error=blocked,
                        device_contact="none",
                    )
                else:
                    self._run_plan()
        elif step is ExecuteStep:
            if self.state.get("execute_result") is None:
                self._run_execute()
        elif step is VerifyStep:
            if self.state.get("verify_result") is None:
                self._run_verify()

    # ------------------------------------------------------------------
    # Async hooks — delegated to the tool bridge by default.
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_plan(self) -> None:
        self.state["plan_running"] = True
        self._refresh()
        try:
            result = await self._call_tool(
                "install",
                self._targets,
                self._install_args(),
                plan_only=True,
            )
        except Exception as exc:  # noqa: BLE001
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=f"plan failed: {exc}",
                targets=list(self._targets),
                error=str(exc),
            )
        self.state["plan_running"] = False
        self.state["plan_result"] = result
        self._refresh()

    @work(exclusive=True)
    async def _run_execute(self) -> None:
        self.state["execute_running"] = True
        self.state["execute_log"] = []
        self._refresh()

        def _logger(line: str) -> None:
            self.state["execute_log"].append(line)
            self._refresh()

        from dcent_toolbox.core.wizard_identity import wizard_execute_block

        blocked = wizard_execute_block(self.state)
        if blocked:
            self.state["execute_running"] = False
            self.state["execute_result"] = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=blocked,
                targets=list(self._targets),
                error=blocked,
                device_contact="none",
            )
            self._refresh()
            return

        try:
            # The operator already authorised on the Execute step (with the
            # lab unit double-Y evidence-gap gate), so this is the confirmation the
            # CLI's `--yes` gate demands. Without yes=True the install command
            # returns INSTALL_STATE_CONFIRMATION_REQUIRED and the NAND flash
            # never runs — the wizard would silently no-op (A2d-1). plan_only
            # stays True (no yes) for the earlier plan phase. Write-blocked
            # boards never reach this branch.
            execute_args = {**self._install_args(), "yes": True}
            if self.state.get("reviewed_origin"):
                from dcent_toolbox.core.install_risk import risk_review_subject
                execute_args["reviewed_plans"] = {
                    row["ip"]: risk_review_subject(row) for row in self.state["plan_result"].rows
                }
            result = await self._call_tool(
                "install",
                self._targets,
                execute_args,
                plan_only=False,
                on_log=_logger,
            )
        except Exception as exc:  # noqa: BLE001
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="execution_attempted_only",
                summary=f"execute failed: {exc}",
                targets=list(self._targets),
                error=str(exc),
            )
        self.state["execute_running"] = False
        self.state["execute_result"] = result
        self._refresh()
        # Auto-advance to verify on success.
        if result.ok and self._step_idx < len(STEP_ORDER) - 1:
            self._step_idx += 1
            self._on_step_entered()
            self._refresh()

    @work(exclusive=True)
    async def _run_verify(self) -> None:
        """S2.7: ALWAYS call verify_mining_proof — never close as pending.

        Surfaces per-budget progress via verify_progress so the body
        re-renders live. On terminal verdict, dispatches one of three
        UI transitions:
          - PROVEN → schedule 3s auto-dismiss
          - PARTIAL → wait for A (accept-partial) or V (retry)
          - FAILED/UNVERIFIABLE → escalate to ProofLadderConfirm
        """
        self.state["verify_running"] = True
        self.state["verify_progress"] = []
        self.state["verify_partial_accepted"] = False
        self.state["verify_proof_pending_authorised"] = False
        self.state["verify_escalating"] = False
        self.state["verify_auto_dismiss_in"] = None
        self._refresh()

        from dcent_toolbox.core.wizard_identity import attach_shared_profiles

        attach_shared_profiles(self.state)
        blocked = False
        for ip in self._targets:
            admit = ((self.state.get("shared_profiles") or {}).get(ip) or {}).get(
                "verify"
            ) or {}
            if not admit.get("mining_proof_allowed"):
                blocked = True
                break
        if blocked:
            result = ToolResult(
                ok=False,
                proof_ladder_state="not_target_contacted",
                proof_scope="not_target_contacted",
                summary=(
                    "verify admission blocked: identity or first-install "
                    "is not unique/complete"
                ),
                targets=list(self._targets),
                rows=[
                    {
                        "target": ip,
                        "status": "unverifiable",
                        "detail": "mining-proof refused until identity is unique",
                    }
                    for ip in self._targets
                ],
            )
            self.state["verify_running"] = False
            self.state["verify_result"] = result
            self.state["verify_rows"] = list(result.rows or [])
            self._refresh()
            return

        def _logger(line: str) -> None:
            self.state["verify_progress"].append(line)
            self._refresh()

        try:
            result = await self._call_tool(
                "verify_mining_proof",
                self._targets,
                self._verify_args(),
                plan_only=False,
                on_log=_logger,
            )
        except Exception as exc:  # noqa: BLE001
            result = ToolResult(
                ok=False,
                proof_ladder_state="unknown_after_upload",
                proof_scope="not_target_contacted",
                summary=f"verify_mining_proof failed: {exc}",
                targets=list(self._targets),
                error=str(exc),
            )
        self.state["verify_running"] = False
        self.state["verify_result"] = result
        self.state["verify_rows"] = list(getattr(result, "rows", []) or [])
        self._refresh()

        # Dispatch the post-verdict UI flow based on the aggregate verdict.
        from ..install.wizard_steps.verify import _verdict_from_result
        verdict = _verdict_from_result(result)
        if verdict == "proven":
            self._schedule_proven_auto_dismiss()
        elif verdict in ("failed", "unverifiable"):
            # Defer the escalation push so the verdict renders first.
            self._escalate_proof_pending()
        # PARTIAL: leave it to the operator (V to retry, A to accept).

    # ------------------------------------------------------------------
    # S2.7: Verify action handlers + auto-dismiss + escalation
    # ------------------------------------------------------------------

    def action_accept_partial(self) -> None:
        """A key — accept partial mining-proof verdict and close.

        Only meaningful on Step 6 with a PARTIAL verdict.
        """
        if self._current_step() is not VerifyStep:
            return
        result = self.state.get("verify_result")
        if result is None:
            return
        from ..install.wizard_steps.verify import _verdict_from_result
        if _verdict_from_result(result) != "partial":
            return
        self.state["verify_partial_accepted"] = True
        self._refresh()
        # Auto-close on accept.
        self._dismiss_success()

    def action_confirm_proof_pending(self) -> None:
        """C key — open ProofLadderConfirm to authorise closing with
        mining_proof_pending state. Only meaningful on FAILED /
        UNVERIFIABLE verdicts."""
        if self._current_step() is not VerifyStep:
            return
        result = self.state.get("verify_result")
        if result is None:
            return
        from ..install.wizard_steps.verify import _verdict_from_result
        verdict = _verdict_from_result(result)
        if verdict not in ("failed", "unverifiable"):
            return
        self._escalate_proof_pending()

    def _schedule_proven_auto_dismiss(self) -> None:
        """PROVEN verdict — show 3-second countdown then auto-close."""
        self.state["verify_auto_dismiss_in"] = 3
        self._refresh()
        try:
            self.set_interval(1.0, self._tick_auto_dismiss, name="auto-dismiss")
        except Exception:  # noqa: BLE001
            # No event loop (test path) — best-effort, fall through.
            pass

    def _tick_auto_dismiss(self) -> None:
        remaining = self.state.get("verify_auto_dismiss_in")
        if remaining is None:
            return
        remaining -= 1
        if remaining <= 0:
            self.state["verify_auto_dismiss_in"] = 0
            self._refresh()
            self._dismiss_success()
            return
        self.state["verify_auto_dismiss_in"] = remaining
        self._refresh()

    def _escalate_proof_pending(self) -> None:
        """FAILED / UNVERIFIABLE — open :class:`ProofLadderConfirm` so the
        operator must explicitly authorise closing with
        mining_proof_pending state. Without this, the wizard does NOT
        close — the load-bearing fix per S2.7.
        """
        if self.state.get("verify_escalating"):
            return
        self.state["verify_escalating"] = True
        self._refresh()
        # Build an opt-in lab-risk ToolSpec proxy for the confirm modal
        # so it reuses the wave-3 proof-ladder contract. We deliberately
        # do NOT run the underlying tool again — we synthesise a plan
        # result from the verify_result and let the modal collect the
        # operator's Y/Esc decision.
        try:
            from ..tools import ToolSpec
            from .confirm import ProofLadderConfirm

            spec = ToolSpec(
                name="install-proof-pending",
                title=(
                    "Authorise close with mining_proof_pending"
                ),
                risk="lab",
                requires_target=True,
                supports_bulk=True,
                has_plan_mode=False,
                description=(
                    "Install completed but mining proof did not pass. "
                    "Continue anyway? (this leaves the install in "
                    "mining_proof_pending state — operator MUST verify "
                    "manually.)"
                ),
            )

            def _on_dismiss(result_obj) -> None:
                self.state["verify_escalating"] = False
                # ProofLadderConfirm returns a ToolResult or None. We
                # treat ANY non-None final_result as "operator
                # authorised continuing" because the confirm modal
                # only emits a final result after Y is pressed.
                if result_obj is not None and getattr(
                    result_obj, "ok", False
                ):
                    self.state["verify_proof_pending_authorised"] = True
                    self._refresh()
                    self._dismiss_success()
                else:
                    self._refresh()

            # ``push_screen`` may not be available on the bare modal
            # outside of an App.run_test harness; guard so unit tests
            # can drive _escalate_proof_pending without crashing.
            try:
                self.app.push_screen(
                    ProofLadderConfirm(spec, self._targets, args={}),
                    _on_dismiss,
                )
            except Exception:  # noqa: BLE001
                # No App attached (e.g. pure unit test) — just leave
                # escalation flagged and let the test inspect state.
                pass
        except Exception:  # noqa: BLE001
            self.state["verify_escalating"] = False
            self._refresh()

    def _verify_args(self) -> dict:
        """Args dict passed to the ``verify_mining_proof`` tool."""
        return {
            "wait_seconds": int(self.state.get("verify_wait_seconds", 180)),
            "output_format": "json",
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _call_tool(
        self,
        name: str,
        targets: list[str],
        args: dict,
        *,
        plan_only: bool = False,
        on_log=None,
    ) -> ToolResult:
        """Invoke a tool either via the injected hook or the live bridge."""
        if self._run_tool_async is not None:
            return await self._run_tool_async(
                name, targets, args,
                plan_only=plan_only, on_log=on_log,
            )
        from ..tools import run_tool
        return await run_tool(
            name, targets, args, plan_only=plan_only, on_log=on_log,
        )

    def _install_args(self) -> dict:
        """Build the install command args dict from wizard state."""
        plans: list[RoutePlan] = self.state.get("route_plans") or []
        chosen_key = self.state.get("chosen_route_key")
        plan = next((p for p in plans if p.route_key == chosen_key), None)
        args: dict = {}
        if plan is not None:
            args.update(plan.install_args)
        artifact = self.state.get("chosen_artifact_path")
        if artifact:
            args["firmware"] = str(artifact)
            selected = next((item for item in self.state.get("filtered_artifacts") or []
                             if str(item.path) == str(artifact)), None)
            if release_board := getattr(selected, "release_board_target", ""):
                args["release_board_target"] = release_board
        if origin := self.state.get("reviewed_origin"):
            args.update(assume_origin=origin["origin"], reviewed_origin=origin)
        if reviewed := self.state.get("reviewed_risks"):
            args.update(accept_risk=True, reviewed_risks=reviewed)
        if self.state.get("nano3s_grants"):
            args["nano3s_grants"] = dict(self.state["nano3s_grants"])
        return args

    def _refresh_route_plans(self) -> None:
        if not self._targets:
            self.state["route_plans"] = []
            return
        first = self._targets[0]
        ctx_data = (self.state.get("contexts") or {}).get(first, {})
        shared = (self.state.get("shared_profiles") or {}).get(first) or {}
        if shared.get("status") in {"ambiguous", "incomplete"}:
            self.state["route_plans"] = []
            self.state["chosen_route_key"] = None
            return
        family = shared.get("board_target") or ctx_data.get("family", "")
        # Best-effort: pull family from the shared profile, never a marketing guess.
        ctx = RouteContext(
            firmware_type=ctx_data.get("firmware_type", ""),
            family=family,
            asic=ctx_data.get("asic", ""),
            hashboard_sku=ctx_data.get("hashboard_sku", ""),
            control_board=ctx_data.get("control_board", ""),
            host=first,
            has_root_ssh=bool(ctx_data.get("has_root_ssh", False)),
            artifact_state=ctx_data.get("artifact_state", ""),
            package_family=ctx_data.get("package_family", ""),
        )
        plans = classify_routes(ctx)
        # Bulk-select: only keep routes shared by EVERY target.
        if len(self._targets) > 1:
            shared_keys = {p.route_key for p in plans}
            for t in self._targets[1:]:
                tctx_data = (self.state.get("contexts") or {}).get(t, {})
                tctx = RouteContext(
                    firmware_type=tctx_data.get("firmware_type", ""),
                    family=tctx_data.get("family", ""),
                    asic=tctx_data.get("asic", ""),
                    hashboard_sku=tctx_data.get("hashboard_sku", ""),
                    control_board=tctx_data.get("control_board", ""),
                    host=t,
                    has_root_ssh=bool(tctx_data.get("has_root_ssh", False)),
                    artifact_state=tctx_data.get("artifact_state", ""),
                    package_family=tctx_data.get("package_family", ""),
                )
                tkeys = {p.route_key for p in classify_routes(tctx)}
                shared_keys &= tkeys
            plans = [p for p in plans if p.route_key in shared_keys]
        self.state["route_plans"] = plans
        self.state["choose_route_explicitly"] = any(
            (context.get("firmware_type") or "unknown") == "unknown"
            or len(set(context.get("origin_observations", {}).values()) - {"unknown"}) > 1
            for context in ((self.state.get("contexts") or {}).get(ip, {}) for ip in self._targets)
        )
        if plans and not self.state["choose_route_explicitly"]:
            self.state["chosen_route_key"] = plans[0].route_key
        else:
            self.state["chosen_route_key"] = None

    def _scan_catalog(self) -> None:
        if self._catalog_scanner is not None:
            self.state["all_artifacts"] = list(self._catalog_scanner())
            return
        try:
            from ..catalog import scan_catalog
            self.state["all_artifacts"] = list(scan_catalog())
        except Exception:  # noqa: BLE001
            self.state["all_artifacts"] = []

    def _refresh_filtered_artifacts(self) -> None:
        from dcent_toolbox.core.wizard_identity import (
            admit_wizard_artifacts,
            wizard_mixed_identity_block,
        )

        all_arts: list[FirmwareArtifact] = self.state.get("all_artifacts") or []
        mixed = wizard_mixed_identity_block(self.state)
        if mixed:
            refused = [getattr(item.path, "name", str(item.path)) for item in all_arts]
            self.state["filtered_artifacts"] = []
            self.state["artifact_admission"] = {
                "reason": mixed,
                "refused": refused,
                "expected_filenames": [],
            }
            self.state["chosen_artifact_path"] = None
            return
        first = self._targets[0] if self._targets else ""
        shared = (self.state.get("shared_profiles") or {}).get(first) or {}
        decision = admit_wizard_artifacts(
            all_arts,
            shared,
            chosen_route_key=self.state.get("chosen_route_key"),
        )
        self.state["filtered_artifacts"] = list(decision["admitted"])
        self.state["artifact_admission"] = {
            "reason": decision.get("reason") or "",
            "refused": list(decision.get("refused") or []),
            "expected_filenames": list(decision.get("expected_filenames") or []),
            "requires_choice": bool(decision.get("requires_choice")),
        }
        admitted_paths = {str(item.path) for item in decision["admitted"]}
        chosen = self.state.get("chosen_artifact_path")
        if chosen not in admitted_paths:
            self.state["chosen_artifact_path"] = decision.get("chosen_path")

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def step_idx(self) -> int:
        return self._step_idx

    @property
    def step_key(self) -> str:
        return STEP_ORDER[self._step_idx]

    @property
    def has_evidence_gap_target(self) -> bool:
        return has_evidence_gap_target(self._targets)

    def set_step_for_test(self, key: str) -> None:
        self._step_idx = STEP_ORDER.index(key)
        self._on_step_entered()
        try:
            self._refresh()
        except Exception:  # noqa: BLE001
            pass


__all__ = ["InstallWizard", "WizardOutcome", "EVIDENCE_GAP_TARGETS"]
