# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 4 — Plan.

Step 4 IS Phase 1 of the proof-ladder safety contract. We call
``run_tool('install', targets, args, plan_only=True)`` via the tool
bridge, render the result's ``proof_ladder_state`` + ``proof_scope``,
and gate execution behind an explicit Y press.

the project docs hard safety rule:

    Do not contact, flash, reboot, or otherwise run live/destructive
    commands on 203.0.113.78 unless the operator explicitly
    authorises that exact action.

We enforce this with a DOUBLE-Y gate (press Y twice) when 203.0.113.78
is in the target list. A red banner makes it impossible to miss.
"""

from __future__ import annotations

from typing import Any

from ...assets.scene import keygen_spinner, scene_empty_state

# Sentinel IP — flagged in the project docs as evidence-gap install target.
#
# SINGLE SOURCE (V2-X7): the lab unit sentinel is owned by the proof-ladder
# modal, ``dcent_toolbox.tui.widgets.confirm.EVIDENCE_GAP_TARGETS``.
# This module no longer re-declares its own literal — that copy-paste
# was the maintainer-drift risk the v2 review flagged.
#
# The import is *deferred* (resolved on first use, not at module
# import) for one structural reason only: this module is imported by
# ``wizard_steps/__init__.py`` BEFORE that package finishes binding
# ``STEPS``; importing ``confirm`` here at module-load time pulls the
# tool-registry chain (…→ ``install_wizard`` → ``...install.wizard_steps``)
# back into the half-initialised package and raises a circular
# ImportError. ``has_evidence_gap_target`` is only ever called at
# render / can-advance time (never at import time), by which point the
# package is fully initialised, so the deferral is invisible at the
# gate. The value/identity is still the ONE canonical object — see the
# ``__getattr__`` re-export below and
# ``tests/test_evidence_gap_single_source.py``.


def _evidence_gap_targets() -> frozenset[str]:
    """Return the canonical ``confirm.EVIDENCE_GAP_TARGETS`` object.

    Single source of truth; imported lazily to avoid the
    ``wizard_steps`` circular-import described above. This is the SAME
    frozenset object the proof-ladder modal gates on (``is`` identity),
    never a local copy.
    """
    from ...widgets.confirm import EVIDENCE_GAP_TARGETS

    return EVIDENCE_GAP_TARGETS


def __getattr__(name: str) -> Any:
    """PEP 562 lazy re-export of the canonical ``EVIDENCE_GAP_TARGETS``.

    Keeps ``plan.EVIDENCE_GAP_TARGETS`` working for back-compat /
    introspection while still resolving to the single canonical object
    (no module-load-time import → no circular-import).
    """
    if name == "EVIDENCE_GAP_TARGETS":
        return _evidence_gap_targets()
    raise AttributeError(
        f"module {__name__!r} has no attribute {name!r}"
    )


def has_evidence_gap_target(targets: list[str]) -> bool:
    gap = _evidence_gap_targets()
    return any(t in gap for t in (targets or []))


def origin_choices(row):
    source = row.get("source_firmware")
    choices = [source] if source in {"stock", "dcentos", "braiinsos", "vnish", "luxos"} else []
    observed = set(row.get("origin_observations", {}).values())
    fork = observed & {"dirtyos", "awesome"}
    if (row.get("board_target") == "am1-s9" or (fork and row.get("board_target") not in {None, "", "unknown"})) and "dcentos" not in observed:
        choices.extend(item for item in ("stock", "vnish") if item not in choices)
    return choices


def pending_origin_row(plan):
    rows = getattr(plan, "rows", ())
    if len(rows) == 1 and any("--assume-origin" in message for message in rows[0].get("blockers", ())):
        if origin_choices(rows[0]):
            return rows[0]
    return None


def pending_risk_rows(plan):
    return [
        row for row in getattr(plan, "rows", ())
        if (warning := row.get("risk_warning")) and warning.get("acknowledgement_required")
        and not warning.get("acknowledged")
    ]


class PlanStep:
    STEP_KEY = "plan"
    STEP_TITLE = "Plan"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        lines: list[str] = []
        if has_evidence_gap_target(state.get("targets") or []):
            lines.append(
                "[bold red on yellow]"
                " ⚠ 203.0.113.78 IS IN TARGET LIST — DOUBLE-Y GATE ACTIVE ⚠ "
                "[/bold red on yellow]"
            )
            lines.append(
                "[bold red]the project docs safety rule: do not flash/reboot lab unit "
                "unless explicitly authorised.[/bold red]"
            )
            lines.append("")

        targets = state.get("targets") or []
        if targets:
            shared = (state.get("shared_profiles") or {}).get(targets[0]) or {}
            if shared:
                lines.append(
                    f"[bold]Shared profile:[/bold] {shared.get('status') or '?'} "
                    f"· {shared.get('board_target') or '(no unique board)'}"
                )
                prep = shared.get("prepare") or {}
                if prep.get("command"):
                    lines.append(f"Prepare (plan only): {prep.get('command')}")
                art = shared.get("artifact") or {}
                fetch = art.get("fetch_plan") or {}
                if fetch:
                    lines.append(
                        f"Fetch: {fetch.get('status')} url={fetch.get('url') or '(none)'}"
                    )
                nxt = shared.get("next_action") or ""
                if nxt:
                    lines.append(f"Next: {nxt}")
                from dcent_toolbox.core.wizard_identity import wizard_execute_block

                blocked = wizard_execute_block(state)
                if blocked:
                    lines.append(f"[red]Execute refused:[/red] {blocked}")
                lines.append("[dim]Wizard next actions stay plan-only.[/dim]")
                lines.append("")
        plan = state.get("plan_result")
        plan_running = state.get("plan_running", False)
        if plan_running and plan is None:
            lines.append(
                keygen_spinner(
                    int(state.get("spinner_frame", 0)),
                    label="planning",
                    token="dcent-amber",
                )
                + " [dim]plan_only=True via tool bridge[/dim]"
            )
            return "\n".join(lines)
        if plan is None:
            lines.append(
                scene_empty_state(
                    "plan deck idle",
                    "Press P to run plan, or Backspace to choose again.",
                )
            )
            return "\n".join(lines)

        # Render plan result.
        color = "green" if plan.ok else "red"
        lines.append(
            f"[bold {color}]plan proof_ladder_state[/]: {plan.proof_ladder_state}"
        )
        lines.append(
            f"[bold {color}]plan proof_scope[/]: {plan.proof_scope}"
        )
        if plan.proof_ladder_state == "dry_run_ready":
            lines.append(
                "dry-run state: dry_run_ready means plan-only; "
                "execution_state remains not_started and destructive work "
                "still requires explicit authorisation."
            )
        elif plan.proof_ladder_state == "confirmation_required":
            lines.append(
                "dry-run state: confirmation_required means the plan is ready "
                "but execution is still blocked on operator acknowledgement."
            )
        lines.append(f"summary: {plan.summary or '(no summary)'}")
        lines.append("")
        if plan.raw_output:
            lines.append("[bold]Plan output (last 40 lines):[/bold]")
            tail = "\n".join(plan.raw_output.splitlines()[-40:])
            from rich.markup import escape
            lines.append(escape(tail))

        from rich.markup import escape
        try:
            from dcent_toolbox.core.nano3s_install_warning import disclosure_lines
        except ImportError:
            disclosure_lines = None
        for row in getattr(plan, "rows", ()) or ():
            for warning in row.get("warnings", ()):
                if "--accept-crash-cut-gap" in warning or "dcent backup amlogic-" in warning:
                    lines.append(escape(warning))
            if disclosure_lines is not None:
                for message in disclosure_lines(row):
                    lines.append(escape(message))

        if origin := pending_origin_row(plan):
            from rich.markup import escape

            for surface, value in origin["origin_observations"].items():
                lines.append(escape(f"{surface} reported {value}"))
            for blocker in origin.get("blockers", ()):
                if "--assume-origin" in blocker:
                    lines.append(escape(blocker))
            choices = ", ".join(origin_choices(origin))
            lines.append(escape(f"Press O to select the writer origin for {origin['ip']} ({choices})."))
            if choice := state.get("origin_choice"):
                lines.append(escape(f"Selected {choice}. A wrong origin can damage the existing installation. "
                                    "Use model-matched SD recovery if uncertain. "
                                    "Press W to confirm the origin and repeat the dry run."))
            return "\n".join(lines)
        pending = pending_risk_rows(plan)
        if pending:
            from rich.markup import escape

            for row in pending:
                warning = row["risk_warning"]
                lines.append(escape(f"{row['ip']} — {warning['summary']}"))
                lines.extend(escape(item) for item in warning.get("unproven", ()))
                lines.extend(escape(item) for item in warning.get("risks", ()))
                lines.extend(escape(item) for item in warning.get("recovery", ()))
            lines.append("Press W to acknowledge the listed risks and run the plan again.")
            return "\n".join(lines)

        # Authorisation hint.
        lines.append("")
        if has_evidence_gap_target(state.get("targets") or []):
            gate = state.get("double_y_count", 0)
            if gate == 0:
                lines.append(
                    "[bold red]Press Y once to acknowledge lab unit risk.[/bold red]"
                )
            elif gate == 1:
                lines.append(
                    "[bold red]Press Y AGAIN to authorise install on lab unit.[/bold red]"
                )
            else:
                lines.append("[bold green]lab unit gate satisfied.[/bold green]")
        else:
            from dcent_toolbox.core.wizard_identity import wizard_execute_block

            if wizard_execute_block(state):
                lines.append(
                    "[dim]Y is disabled — execute is write-blocked.[/dim]"
                )
            else:
                lines.append(
                    "[yellow]Press Y to authorise execution[/yellow]"
                )
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        from dcent_toolbox.core.wizard_identity import wizard_execute_block

        plan = state.get("plan_result")
        if plan is None or not plan.ok or pending_risk_rows(plan):
            return False
        if wizard_execute_block(state):
            return False
        if has_evidence_gap_target(state.get("targets") or []):
            return state.get("double_y_count", 0) >= 2
        # Single-Y gate handled in the wizard's keymap (this function
        # only reports whether we have permission to advance state).
        return state.get("authorised", False)

    @staticmethod
    def hint() -> str:
        return (
            "Y to authorise, P to re-run plan, "
            "Backspace to go back, Esc to cancel."
        )


__all__ = ["PlanStep", "has_evidence_gap_target", "EVIDENCE_GAP_TARGETS"]
