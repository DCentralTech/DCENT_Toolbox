# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 6 — Verify (S2.7: terminal mining-proof gate).

After Execute reports success, this step calls
``run_tool('verify_mining_proof', targets, ...)`` against each target,
which in turn reads ``/tmp/s99verify.json`` + ``/var/lib/dcentrald/state.json``
and applies the Phase 4H time budgets (chain enum ≤60s, first nonce
≤120s, first share ≤180s).

Outcomes:

* PROVEN       — green banner, auto-dismiss after 3s.
* PARTIAL      — amber banner with V1-V14 ladder + retry/accept-partial.
* FAILED       — red banner; wizard escalates to ProofLadderConfirm so
                 the operator can explicitly mark the install
                 ``mining_proof_pending`` and continue.
* UNVERIFIABLE — also escalates (same modal); operator must investigate
                 the artifact, not the hardware.

The load-bearing fix is: **the wizard never closes with "verify
pending"**. Either the verdict is rendered, or the operator explicitly
authorises continuing with mining_proof_pending via the confirm modal.
"""

from __future__ import annotations

from typing import Any

from ...assets.scene import keygen_spinner, scene_empty_state


def _verdict_from_result(result: Any) -> str:
    """Extract a verdict (proven|partial|failed|unverifiable) from a
    ToolResult emitted by the ``verify_mining_proof`` wrapper.

    The wrapper aggregates per-target status in row[*]["status"] and
    surfaces an envelope-level proof_ladder_state. We resolve the
    aggregate by mapping proof_ladder_state back to a verdict and
    cross-checking against per-row statuses.
    """
    if result is None:
        return "pending"
    rows = list(getattr(result, "rows", []) or [])
    # Worst-case aggregate. Order: failed > unverifiable > partial > proven.
    rank = {"failed": 3, "unverifiable": 2, "partial": 1, "proven": 0}
    if rows:
        worst_rank = -1
        worst = "pending"
        for r in rows:
            s = (r.get("status") or "").lower()
            if s in rank and rank[s] > worst_rank:
                worst_rank = rank[s]
                worst = s
        if worst != "pending":
            return worst
    # No rows → fall back to ladder state.
    ladder = (getattr(result, "proof_ladder_state", "") or "").lower()
    if ladder == "mining_proof_observed":
        return "proven"
    if ladder == "expected_version_observed":
        return "partial"
    if ladder == "failed":
        return "failed"
    if ladder in ("unknown_after_upload", "not_target_contacted"):
        return "unverifiable"
    if not getattr(result, "ok", False):
        return "failed"
    return "pending"


def _verdict_colour(verdict: str) -> str:
    return {
        "proven": "green",
        "partial": "yellow",
        "failed": "red",
        "unverifiable": "magenta",
        "pending": "dim",
    }.get(verdict, "white")


class VerifyStep:
    STEP_KEY = "verify"
    STEP_TITLE = "Verify"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        lines: list[str] = []
        if len(state.get("targets") or ()) == 1 and getattr(state.get("execute_result"), "ok", False):
            lines.append("Press M to review the running image's mining consent for this device.")
        result = state.get("verify_result")
        if state.get("execute_result") is not None:
            try:
                from dcent_toolbox.core.nano3s_install_warning import result_support_lines
            except ImportError:
                result_support_lines = None
            if result_support_lines is not None:
                lines.extend(result_support_lines(state))
        running = state.get("verify_running", False)
        live_lines = state.get("verify_progress") or []
        escalating = state.get("verify_escalating", False)
        partial_accepted = state.get("verify_partial_accepted", False)
        auto_dismiss_in = state.get("verify_auto_dismiss_in")

        if running and result is None:
            lines.append(
                keygen_spinner(
                    int(state.get("spinner_frame", 0)),
                    label="verifying",
                    token="dcent-cyan",
                )
                + " [dim]mining-proof ladder active (Phase 4H)[/dim]"
            )
            lines.append("")
            lines.append("[dim]Time budgets:[/dim]")
            lines.append("[dim]  · chain enum  ≤  60s[/dim]")
            lines.append("[dim]  · first nonce ≤ 120s[/dim]")
            lines.append("[dim]  · first share ≤ 180s[/dim]")
            if live_lines:
                lines.append("")
                lines.append("[bold]Progress:[/bold]")
                for ln in live_lines[-12:]:
                    lines.append(f"  {ln}")
            return "\n".join(lines)

        if result is None:
            lines.append(
                scene_empty_state(
                    "verify deck idle",
                    "Press V to verify; Enter stays blocked until proof exists.",
                )
            )
            lines.append("")
            lines.append(
                "[dim]Verification reads /tmp/s99verify.json and "
                "/var/lib/dcentrald/state.json over SSH (read-only); "
                "it never reboots, restarts, or writes.[/dim]"
            )
            return "\n".join(lines)

        verdict = _verdict_from_result(result)
        colour = _verdict_colour(verdict)
        banner = {
            "proven":       "✓ PROVEN — accepted-share proof met the ladder",
            "partial":      "▲ PARTIAL — Phase 4H green, V1-V14 has gaps; not PROVEN",
            "failed":       "✗ FAILED — mining proof did not pass",
            "unverifiable": "? UNVERIFIABLE — artifact missing or malformed",
        }.get(verdict, verdict.upper())
        lines.append(f"[bold {colour}]{banner}[/bold {colour}]")
        # Homer-friendly terminal success state — the "you are mining" line.
        if verdict == "proven":
            from dcent_toolbox.core.install_methods import human_board_label
            from dcent_toolbox.core.install_ux import success_message

            targets = state.get("targets") or []
            fam = ""
            if targets:
                fam = ((state.get("contexts") or {}).get(targets[0]) or {}).get(
                    "family"
                ) or ""
            label = human_board_label(fam) if fam else "miner"
            lines.append("")
            lines.append(f"[bold green]{success_message(label)}[/bold green]")
        lines.append("")
        lines.append(
            f"[bold {colour}]proof_ladder_state[/]: {result.proof_ladder_state}"
        )
        lines.append(
            f"[bold {colour}]proof_scope[/]: {result.proof_scope}"
        )
        lines.append(f"summary: {result.summary or '(no summary)'}")
        lines.append("")

        rows = list(getattr(result, "rows", []) or [])
        if rows:
            lines.append("[bold]Per-target verdict:[/bold]")
            for row in rows[:8]:
                ip = row.get("ip") or row.get("target") or "?"
                status = row.get("status", "?")
                bf = row.get("board_family") or ""
                lines.append(f"  • {ip}  status={status}  family={bf}")
                explanation = row.get("status_explanation")
                if explanation:
                    lines.append(f"      [dim]{explanation}[/dim]")
                for c in row.get("checks", []) or []:
                    icon = {
                        "pass": "✓",
                        "fail": "✗",
                        "timeout": "⏱",
                        "unverifiable": "?",
                        "skipped": "·",
                    }.get(c.get("outcome", ""), "·")
                    name = c.get("name", "?")
                    detail = c.get("detail", "")
                    lines.append(f"      {icon} {name}: {detail}")
                v14 = row.get("v14_failures") or []
                if v14:
                    lines.append(
                        f"      [yellow]V1-V14 failures: {', '.join(v14)}[/yellow]"
                    )
                parse_errs = row.get("parse_errors") or []
                if parse_errs:
                    for err in parse_errs[:3]:
                        lines.append(f"      [red]parse: {err}[/red]")
                action = row.get("next_action")
                if action:
                    lines.append(f"      [bold]next_action:[/bold] {action}")

        # Action hints.
        lines.append("")
        if verdict == "proven":
            if auto_dismiss_in is not None:
                lines.append(
                    f"[bold green]Auto-dismissing in {auto_dismiss_in}s "
                    "(any key cancels).[/bold green]"
                )
            else:
                lines.append("[bold green]Press Enter to close.[/bold green]")
        elif verdict == "partial":
            if partial_accepted:
                lines.append(
                    "[bold yellow]Partial proof accepted — "
                    "Enter to close.[/bold yellow]"
                )
            else:
                lines.append(
                    "[bold yellow]Press V to retry verify, or A to accept "
                    "partial proof and close.[/bold yellow]"
                )
        elif verdict in ("failed", "unverifiable"):
            if escalating:
                lines.append(
                    "[bold red]Awaiting ProofLadderConfirm decision...[/bold red]"
                )
            else:
                lines.append(
                    "[bold red]Install completed but mining proof did not "
                    "pass — operator authorisation required to continue.[/bold red]"
                )
                lines.append(
                    "[dim]Press C to open ProofLadderConfirm, V to retry "
                    "verify, or Esc to cancel.[/dim]"
                )

        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        # Last step — advancing means closing the wizard.
        result = state.get("verify_result")
        if result is None:
            return False
        verdict = _verdict_from_result(result)
        if verdict == "proven":
            return True
        if verdict == "partial":
            return bool(state.get("verify_partial_accepted"))
        # failed/unverifiable: only closeable after explicit operator
        # ProofLadderConfirm authorisation.
        return bool(state.get("verify_proof_pending_authorised"))

    @staticmethod
    def hint() -> str:
        return (
            "V retry verify · A accept partial · C confirm-pending "
            "(failed/unverifiable) · Enter close · Esc cancel"
        )


__all__ = ["VerifyStep", "_verdict_from_result"]
