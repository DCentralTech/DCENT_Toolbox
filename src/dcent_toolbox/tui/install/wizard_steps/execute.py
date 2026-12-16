# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 5 — Execute.

Phase 2 of the proof-ladder. After authorisation in Step 4 we call
``run_tool('install', targets, args, plan_only=False)``, streaming
output into the body. On completion we either advance to Step 6
(Verify) or surface a red Failed state with a retry option.
"""

from __future__ import annotations

from typing import Any

from ...assets.scene import keygen_spinner, scene_empty_state


class ExecuteStep:
    STEP_KEY = "execute"
    STEP_TITLE = "Execute"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        lines: list[str] = []
        result = state.get("execute_result")
        if result is not None:
            try:
                from dcent_toolbox.core.nano3s_install_warning import result_support_lines
            except ImportError:
                result_support_lines = None
            support_lines = result_support_lines(state) if result_support_lines is not None else []
            lines.extend(support_lines)
            if not support_lines and any(
                isinstance(row, dict)
                and isinstance(row.get("plan"), dict)
                and (
                    row["plan"].get("risk_acknowledged") is True
                    or (
                        isinstance(row["plan"].get("risk_warning"), dict)
                        and row["plan"]["risk_warning"].get("acknowledged") is True
                    )
                )
                for row in (getattr(result, "rows", ()) or ())
            ):
                from dcent_toolbox.core.install_risk import (
                    INSTALL_ISSUE_URL,
                    INSTALL_SUPPORT_COMMAND,
                )
                lines.append(
                    f"Report an issue at {INSTALL_ISSUE_URL}. "
                    f"Attach evidence with {INSTALL_SUPPORT_COMMAND}."
                )
        running = state.get("execute_running", False)
        if running and result is None:
            lines.append(
                keygen_spinner(
                    int(state.get("spinner_frame", 0)),
                    label="executing",
                    token="dcent-amber",
                )
                + " [dim]install pipeline streaming[/dim]"
            )
        elif result is None:
            lines.append(
                scene_empty_state(
                    "execute deck idle",
                    "Waiting for authorisation from the plan step.",
                )
            )
        else:
            color = "green" if result.ok else "red"
            lines.append(
                f"[bold {color}]execute proof_ladder_state[/]: "
                f"{result.proof_ladder_state}"
            )
            lines.append(
                f"[bold {color}]execute proof_scope[/]: {result.proof_scope}"
            )
            lines.append(f"summary: {result.summary or '(no summary)'}")
        lines.append("")
        log = state.get("execute_log") or []
        if log:
            lines.append("[bold]Live output (tail):[/bold]")
            for line in log[-30:]:
                lines.append(line)
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        result = state.get("execute_result")
        if result is None:
            return False
        return result.ok

    @staticmethod
    def hint() -> str:
        return (
            "Wait for completion. R to retry on failure, "
            "Backspace to go back, Esc to close."
        )


__all__ = ["ExecuteStep"]
