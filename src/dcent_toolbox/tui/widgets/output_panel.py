# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Right-half OutputPanel for split-view tool execution.

When a tool is running (or just finished), MainScreen reveals this
panel on the right half of the screen while the existing fleet UI
(DEVICES + LIVE OUTPUT) shrinks to the left half. The LIVE OUTPUT
box keeps scrolling general events; tool output is segregated here so
operators can correlate panel state with the in-progress run.

Layout:

    +-----------------------------+
    | header: tool name [badge]   |
    |         target_count status |
    +-----------------------------+
    | body: scrollable RichLog    |
    |       ANSI colors preserved |
    +-----------------------------+
    | footer: final summary +     |
    |         proof_ladder_state  |
    +-----------------------------+
"""

from __future__ import annotations

from typing import Optional

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widget import Widget
from textual.widgets import RichLog, Static

from ..assets.scene import (
    keygen_spinner,
    scene_empty_state,
    scene_header,
    state_badge,
)
from ..tools import ToolResult, ToolSpec
from .confirm import _classify_terminal_state


_RISK_COLOR = {
    "read": "green",
    "write": "yellow",
    "destructive": "red",
    "lab": "magenta",
}


_PROOF_STATE_HINTS = {
    "dry_run_ready": "plan only; no destructive action attempted",
    "confirmation_required": "waiting for explicit operator authorization",
    "local_artifact_only": "local artifact only; no miner proof implied",
    "upload_accepted": "upload accepted; verify before declaring success",
    "expected_version_observed": "partial proof only; not full mining proof",
    "mining_proof_observed": "accepted-share proof observed inside budget",
    "unknown_after_upload": "state unknown; not proof of success",
    "verification_pending": "verification still pending",
    "failed": "operation failed or was rejected",
    "rejected": "operation rejected",
    "errored": "operation errored",
    "cancelled": "cancelled by operator",
}


def _proof_state_hint(state: str, scope: str) -> str:
    """Return conservative display-only guidance for a proof state."""
    if state in _PROOF_STATE_HINTS:
        return _PROOF_STATE_HINTS[state]
    if scope == "not_target_contacted":
        return "no target contact"
    if state == "completed":
        return "completed; check scope before treating as proof"
    return ""


class OutputPanel(Widget):
    """Right-half panel showing live tool output + final state."""

    DEFAULT_CSS = ""  # CSS in tui.tcss .output-panel*.
    DEFAULT_CLASSES = "output-panel"

    can_focus = False

    def __init__(
        self,
        *,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._spec: Optional[ToolSpec] = None
        self._targets: list[str] = []
        self._status: str = "idle"
        self._final: Optional[ToolResult] = None
        self._header: Static | None = None
        self._log: RichLog | None = None
        self._footer: Static | None = None
        self._spinner_frame: int = 0
        # Drives the spinner while a tool runs silently (e.g. an SSH
        # connect that emits no stdout for seconds). Without this the
        # spinner only advanced on log lines, so a working-but-quiet tool
        # looked hung. Paused except during a run; stopped on unmount.
        self._spinner_timer = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(classes="output-panel-root"):
            self._header = Static(
                self._render_header(),
                classes="output-panel-header",
            )
            yield self._header
            self._log = RichLog(
                id="output-panel-log",
                classes="output-panel-body",
                highlight=False,
                markup=True,
                wrap=True,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="output-panel-footer",
            )
            yield self._footer

    # ------------------------------------------------------------------
    # Public API used by MainScreen
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        # Cheap ~8 fps spinner heartbeat, paused until a run starts. One
        # Static update per tick — well inside the no-lag FX envelope.
        try:
            self._spinner_timer = self.set_interval(
                0.12, self._tick_spinner, pause=True, name="output-spinner"
            )
        except Exception:  # noqa: BLE001
            self._spinner_timer = None

    def on_unmount(self) -> None:
        # Timer-leak hygiene (V2-X6): stop the heartbeat on teardown.
        timer = self._spinner_timer
        self._spinner_timer = None
        if timer is not None:
            try:
                timer.stop()
            except Exception:  # noqa: BLE001
                pass

    def _tick_spinner(self) -> None:
        """Advance the spinner while running so a silent tool isn't frozen."""
        if self._status != "running":
            self._pause_spinner()
            return
        self._spinner_frame = (self._spinner_frame + 1) % 1024
        self._refresh_chrome()

    def _resume_spinner(self) -> None:
        if self._spinner_timer is not None:
            try:
                self._spinner_timer.resume()
            except Exception:  # noqa: BLE001
                pass

    def _pause_spinner(self) -> None:
        if self._spinner_timer is not None:
            try:
                self._spinner_timer.pause()
            except Exception:  # noqa: BLE001
                pass

    def start_run(
        self,
        spec: ToolSpec,
        targets: list[str],
    ) -> None:
        """Reset state for a new tool run and mark status=running."""
        self._spec = spec
        self._targets = list(targets)
        self._status = "running"
        self._final = None
        self._spinner_frame = 0
        if self._log is not None:
            self._log.clear()
            self._log.write(
                f"{scene_header('run loaded', 'dcent-amber')}  "
                f"[bold]{spec.title}[/bold]  "
                f"targets={len(targets)}"
            )
        self._refresh_chrome()
        self._resume_spinner()

    def append_line(self, line: str) -> None:
        """Append a raw line to the body (ANSI / markup preserved)."""
        self._spinner_frame = (self._spinner_frame + 1) % 1024
        if self._log is not None:
            self._log.write(line)
        if self._status == "running":
            self._refresh_chrome()

    def finish_run(self, result: ToolResult) -> None:
        """Mark the run finished and stamp the final state in the footer."""
        self._final = result
        self._status = "completed" if result.ok else "failed"
        self._pause_spinner()
        self._refresh_chrome()

    def reset(self) -> None:
        """Clear all state — used when the panel is dismissed."""
        self._spec = None
        self._targets = []
        self._status = "idle"
        self._final = None
        self._spinner_frame = 0
        self._pause_spinner()
        if self._log is not None:
            self._log.clear()
        self._refresh_chrome()

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _refresh_chrome(self) -> None:
        if self._header is not None:
            self._header.update(self._render_header())
        if self._footer is not None:
            self._footer.update(self._render_footer())

    def _render_header(self) -> str:
        if self._spec is None:
            return (
                f"{scene_header('output', 'dcent-amber')}  "
                f"{scene_empty_state('no active run')}"
            )
        risk = self._spec.risk
        color = _RISK_COLOR.get(risk, "white")
        n = len(self._targets)
        return (
            f"{scene_header('output', 'dcent-amber')}  "
            f"[bold {color}][{risk.upper()}][/] "
            f"{self._spec.title}  ·  targets={n}  ·  "
            f"{state_badge(self._status, frame=self._spinner_frame)}"
        )

    def _render_footer(self) -> str:
        if self._final is None:
            if self._status == "running":
                return (
                    f"{keygen_spinner(self._spinner_frame, label='streaming', rainbow=True)} "
                    "[dim]Esc keeps the run visible; output scrolls above[/dim]"
                )
            return "[dim]Esc to close · Ctrl+P command palette[/dim]"
        r = self._final
        color = _classify_terminal_state(r.proof_ladder_state, r.ok)
        summary = r.summary or "(no summary)"
        hint = _proof_state_hint(r.proof_ladder_state, r.proof_scope)
        hint_part = f"  [dim]{hint}[/dim]  " if hint else ""
        badge = state_badge("completed" if r.ok else "failed")
        return (
            f"{badge}  [bold {color}]{r.proof_ladder_state}[/]  ·  "
            f"scope={r.proof_scope}  ·  {summary}   "
            f"{hint_part}"
            f"[dim](Esc to close)[/dim]"
        )

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def status(self) -> str:
        return self._status

    @property
    def spec(self) -> Optional[ToolSpec]:
        return self._spec

    @property
    def final(self) -> Optional[ToolResult]:
        return self._final


__all__ = ["OutputPanel", "_proof_state_hint"]
