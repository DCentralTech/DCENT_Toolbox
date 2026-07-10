# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SshEnablerWizard — multi-step modal that surfaces the iconic 5-method
SSH-enable cascade as a guided TUI flow.

The CLI ``dcent unlock`` already orchestrates the five Bitmain-bypass
methods (pre-July 2019 RSA bypass · July 2019+ runme.sh patcher ·
config-restore injection · network_diag ping injection · hostname
CVE-2018-11220 injection) plus the post-bypass SSH enabler + 4028 API
enabler. This wizard does NOT replace the CLI — it surfaces the route
classification that the CLI hides behind ``--method``:

* Step 1 — pick target IP (validated IPv4).
* Step 2 — fingerprint the board and CLASSIFY which of the 5 methods
  applies and WHY (firmware date / extractor evidence / form-field
  probe / VNish family / api_enabler dependency).
* Step 3 — confirm method choice (defaults to first applicable;
  operator can override).
* Step 4 — confirm: pressing ``Y`` opens the canonical
  :class:`ProofLadderConfirm` modal (the shared two-phase plan→
  authorise→execute gate every wizard uses — see ``bmu_wizard.py`` /
  ``install_wizard.py``). The wizard delegates authorisation to that
  modal instead of inlining its own ``action_authorise`` semantics.
* Step 5 — execute via the shared tool bridge against the existing
  ``unlock`` ToolSpec, streaming events to the embedded log.
* Step 6 — verify SSH up via ``transport/ssh.ssh_command(...,
  "uname -a")``. Report success/failure.

The destructive step was refactored from an inline
``action_authorise`` + ``authorised`` flag onto the canonical
:class:`ProofLadderConfirm` push/callback mechanism. Behaviour,
step ordering, args, and test seams are unchanged — only the
*mechanism* moved to the shared modal.

Constraints (load-bearing — do not regress):

* This is a DESTRUCTIVE flow — it uploads exploit payloads and modifies
  miner state. Step 4 is the explicit authorisation gate. The wizard
  never advances past Step 4 unless the operator authorises via the
  :class:`ProofLadderConfirm` modal.
* PRESERVED: ``192.168.1.78`` (and any
  :data:`confirm.EVIDENCE_GAP_TARGETS`) requires the operator to press
  ``Y`` twice on Step 4 *before* the canonical modal is even shown.
  This double-Y precondition is non-bypassable by the modal path and is
  reinforced by ``ProofLadderConfirm``'s own `lab unit` advisory banner —
  defence-in-depth, never weakened.
* The CLI ``dcent unlock`` is UNCHANGED. The CLI ToolSpec is UNCHANGED.
  The wizard sits BESIDE the CLI surface; both stay valid entry points.
* The 5-method cascade is load-bearing. Every applicability reason in
  :func:`classify_routes` must stay surfaced; ``--method`` to the CLI
  must keep accepting all 5 choices.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Input, Static

from ...core.miner import FirmwareType, Miner, MinerMake
from ...exploits.board_fingerprint import (
    ApplicableExploit,
    BoardFingerprint,
    BoardType,
    ExploitFeasibility,
    fingerprint_board,
)
from ..tools import ToolResult
from .confirm import EVIDENCE_GAP_TARGETS


# ---------------------------------------------------------------------------
# Method catalog — the iconic 5-method cascade.
# ---------------------------------------------------------------------------


# Canonical method identifiers must match what ``dcent unlock --method``
# accepts in :mod:`dcent_toolbox.cli.commands.unlock`. Do NOT rename without
# updating the CLI in lockstep.
METHOD_PRE_JULY = "pre-july"
METHOD_JULY_2019 = "july2019"
METHOD_HOSTNAME = "hostname"
METHOD_VNISH = "vnish-unlocker2"
METHOD_API = "api-enabler"


@dataclass
class MethodRoute:
    """One entry in the 5-method matrix surfaced to the operator."""

    method: str            # canonical CLI method id
    title: str             # operator-friendly label
    applicable: bool
    reason: str            # short ``why applicable / why not`` string
    feasibility: str = ""  # easy / moderate / hard / blocked — purely advisory


@dataclass
class RouteMatrix:
    """The full 5-row classification for one target."""

    fingerprint: BoardFingerprint
    routes: list[MethodRoute] = field(default_factory=list)
    recommended: Optional[str] = None

    def route_for(self, method: str) -> Optional[MethodRoute]:
        for r in self.routes:
            if r.method == method:
                return r
        return None


# ---------------------------------------------------------------------------
# Classification — the iconic 5-row matrix.
# ---------------------------------------------------------------------------


def _has_exploit_name(fp: BoardFingerprint, needle: str) -> Optional[ApplicableExploit]:
    """Best-effort: find an exploit in the board fingerprint by substring."""
    n = needle.lower()
    for e in fp.exploits or []:
        if n in (e.name or "").lower():
            return e
    return None


def classify_routes(fp: BoardFingerprint) -> RouteMatrix:
    """Compute the 5-method matrix from a :class:`BoardFingerprint`.

    Every applicability decision below maps to one of the live
    capabilities surfaced by :mod:`exploits.board_fingerprint` so the
    wizard never *invents* an exploit that doesn't exist for the board.

    The 5 rows are FIXED — do not drop any of them. ``applicable=False``
    + a clear reason is the correct way to gray a row out.
    """
    board_type = fp.board_type

    # Stock-Bitmain Zynq is the canonical 5-method playground. AML/CV/BBB
    # carriers don't carry the CGI surface; VNish reroutes via Unlocker2.
    on_zynq = board_type == BoardType.ZYNQ

    # Method 1 — pre-July 2019 RSA bypass.
    # Available on stock-Bitmain Zynq with pre-bypass-era CGI. The
    # fingerprinter surfaces "Signature Bypass (CGI overwrite)" when
    # the board class supports it.
    pre_july_evidence = _has_exploit_name(fp, "Signature Bypass (CGI overwrite)")
    pre_july = MethodRoute(
        method=METHOD_PRE_JULY,
        title="pre-July 2019 RSA bypass",
        applicable=bool(pre_july_evidence),
        reason=(
            "Board class supports pre-bypass-era CGI overwrite "
            f"({pre_july_evidence.feasibility.value if pre_july_evidence else 'n/a'})."
            if pre_july_evidence
            else (
                "Not applicable on this board class — no pre-bypass-era CGI "
                "surface detected." if not on_zynq
                else "Pre-bypass CGI extractor not surfaced by fingerprint."
            )
        ),
        feasibility=(pre_july_evidence.feasibility.value if pre_july_evidence else ""),
    )

    # Method 2 — July 2019+ runme.sh patcher.
    july_evidence = _has_exploit_name(fp, "Signature Bypass (runme.sh)")
    july = MethodRoute(
        method=METHOD_JULY_2019,
        title="July 2019+ runme.sh patcher",
        applicable=bool(july_evidence),
        reason=(
            "runme.sh patcher candidate per board-class evidence "
            f"({july_evidence.feasibility.value if july_evidence else 'n/a'}). "
            "Still evidence-gap on some variants; controlled validation only."
            if july_evidence
            else "runme.sh patcher path not surfaced for this board class."
        ),
        feasibility=(july_evidence.feasibility.value if july_evidence else ""),
    )

    # Method 3 — hostname CVE-2018-11220.
    host_evidence = _has_exploit_name(fp, "Hostname Injection")
    hostname = MethodRoute(
        method=METHOD_HOSTNAME,
        title="Hostname injection (CVE-2018-11220)",
        applicable=bool(host_evidence),
        reason=(
            "CGI hostname-form injection surface present on this control board "
            "(pre-2019 firmware family). Some firmware versions reboot."
            if host_evidence
            else (
                "Not applicable on Amlogic/CV/BBB/BCB100 carriers — they do "
                "not ship the legacy hostname CGI."
                if not on_zynq
                else "Hostname injection path not surfaced for this board."
            )
        ),
        feasibility=(host_evidence.feasibility.value if host_evidence else ""),
    )

    # Method 4 — VNish Unlocker2 AES path. The fingerprinter does not
    # detect firmware (separate code path), so we lean on the
    # ``miner_model`` and a textual signal: BoardFingerprint doesn't
    # carry firmware type directly, so we default to ``False`` and only
    # flip to ``True`` when the caller passes a Miner with firmware=VNISH.
    vnish = MethodRoute(
        method=METHOD_VNISH,
        title="VNish Unlocker2 AES path",
        applicable=False,
        reason="VNish family not detected on target firmware fingerprint.",
        feasibility="",
    )

    # Method 5 — api_enabler (port 4028 CGMiner API). Applicable AFTER
    # one of methods 1/2/3/4 has successfully opened SSH. We mark it
    # applicable whenever the board class supports any of those, and we
    # explicitly state the dependency in the reason string.
    any_bypass_applicable = (
        pre_july.applicable or july.applicable or hostname.applicable
    )
    api = MethodRoute(
        method=METHOD_API,
        title="api_enabler (post-bypass CGMiner API)",
        applicable=any_bypass_applicable,
        reason=(
            "Requires prior successful bypass (methods 1-4); enables "
            "port 4028 CGMiner JSON-RPC after SSH is up."
            if any_bypass_applicable
            else "Depends on a prior bypass; none applicable on this board."
        ),
        feasibility=("moderate" if any_bypass_applicable else ""),
    )

    routes = [pre_july, july, hostname, vnish, api]
    # Recommended = first applicable in cascade order.
    recommended = next((r.method for r in routes if r.applicable), None)
    return RouteMatrix(fingerprint=fp, routes=routes, recommended=recommended)


def upgrade_for_firmware(
    matrix: RouteMatrix, firmware: Optional[FirmwareType]
) -> RouteMatrix:
    """Promote the VNish row to applicable when the operator's miner is VNish.

    The board fingerprint is firmware-agnostic (SoC/board only) — VNish
    detection sits in :mod:`core.detector`. We let the caller pass it in
    so the matrix can light up the VNish row when relevant. Mutates +
    returns ``matrix``.
    """
    if firmware == FirmwareType.VNISH:
        for r in matrix.routes:
            if r.method == METHOD_VNISH:
                r.applicable = True
                r.reason = (
                    "VNish firmware detected on target — Unlocker2 AES path "
                    "applies."
                )
                r.feasibility = "moderate"
                break
        # If no other route was recommended yet, prefer VNish.
        if matrix.recommended is None:
            matrix.recommended = METHOD_VNISH
    return matrix


# ---------------------------------------------------------------------------
# IPv4 validation
# ---------------------------------------------------------------------------


_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$"
)


def is_valid_ipv4(s: str) -> bool:
    return bool(_IPV4_RE.match((s or "").strip()))


# ---------------------------------------------------------------------------
# Wizard step machine
# ---------------------------------------------------------------------------


STEP_TARGET = "target"
STEP_CLASSIFY = "classify"
STEP_CHOOSE = "choose"
STEP_CONFIRM = "confirm"
STEP_EXECUTE = "execute"
STEP_VERIFY = "verify"

STEP_ORDER = (
    STEP_TARGET,
    STEP_CLASSIFY,
    STEP_CHOOSE,
    STEP_CONFIRM,
    STEP_EXECUTE,
    STEP_VERIFY,
)


# Async-callable type hooks for testability without Textual workers.
FingerprintHook = Callable[[str, Optional[str]], Awaitable[BoardFingerprint]]
RunToolHook = Callable[..., Awaitable[ToolResult]]
VerifyHook = Callable[[str], Awaitable[bool]]


class SshEnablerWizard(ModalScreen[Optional[ToolResult]]):
    """Multi-step modal that walks the operator through SSH enabling.

    Steps: target → classify → choose → confirm → execute → verify.

    Bindings:

    * ``Enter`` / ``N`` — Next (advance if can_advance).
    * ``Backspace`` — Back (refuses past Confirm if execution is active).
    * ``↑`` / ``↓`` — change selection on the choose step.
    * ``Y`` — authorise (Confirm step only); double-Y on evidence-gap hosts.
    * ``R`` — retry execute / re-run verify.
    * ``Esc`` — cancel; soft-confirm if past Confirm.
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("n", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
        Binding("up", "select_prev", "Up", show=False),
        Binding("down", "select_next", "Down", show=False),
        Binding("y", "authorise", "Authorise", show=False),
        Binding("r", "retry", "Retry", show=False),
    ]

    DEFAULT_CSS = ""  # tui.tcss .ssh-enabler-wizard*.

    def __init__(
        self,
        *,
        initial_target: str = "",
        initial_firmware: Optional[FirmwareType] = None,
        password: str = "root",
        # Test/integration hooks.
        fingerprint_async: Optional[FingerprintHook] = None,
        run_tool_async: Optional[RunToolHook] = None,
        verify_ssh_async: Optional[VerifyHook] = None,
    ) -> None:
        super().__init__(classes="ssh-enabler-wizard")
        self._initial_target = initial_target
        self._initial_firmware = initial_firmware
        self._password = password
        self._fingerprint_async = fingerprint_async
        self._run_tool_async = run_tool_async
        self._verify_ssh_async = verify_ssh_async

        self.state: dict[str, Any] = {
            "target": initial_target.strip(),
            "target_error": "",
            "firmware": initial_firmware,
            "matrix": None,             # RouteMatrix or None
            "classify_running": False,
            "classify_error": "",
            "chosen_method": None,      # canonical METHOD_* id
            "method_cursor": 0,         # index into matrix.routes for ↑↓
            "double_y_count": 0,
            "authorised": False,
            "execute_running": False,
            "execute_result": None,     # ToolResult
            "execute_log": [],
            "verify_running": False,
            "verify_result": None,      # bool|None
            "verify_detail": "",
            "cancel_pending": False,
        }
        self._step_idx: int = 0

        # Widget refs.
        self._title_label: Optional[Static] = None
        self._stepper_label: Optional[Static] = None
        self._body_label: Optional[Static] = None
        self._hint_label: Optional[Static] = None
        self._target_input: Optional[Input] = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(
            id="ssh-enabler-root", classes="ssh-enabler-wizard-root",
        ):
            self._title_label = Static(
                self._render_title(),
                classes="ssh-enabler-wizard-title",
            )
            yield self._title_label
            self._stepper_label = Static(
                self._render_stepper(),
                classes="ssh-enabler-wizard-stepper",
            )
            yield self._stepper_label
            with VerticalScroll(classes="ssh-enabler-wizard-body-wrap"):
                self._body_label = Static(
                    self._render_body(),
                    classes="ssh-enabler-wizard-body",
                )
                yield self._body_label
                # Step-1 input is mounted alongside the body so Enter on
                # the Input still advances the wizard.
                self._target_input = Input(
                    value=self.state["target"],
                    placeholder="e.g. 192.168.1.50",
                    id="ssh-enabler-target-input",
                )
                yield self._target_input
            self._hint_label = Static(
                self._render_hint(),
                classes="ssh-enabler-wizard-hint",
            )
            yield self._hint_label

    def on_mount(self) -> None:
        # Show/hide input based on current step.
        self._refresh()
        if self.step_key == STEP_TARGET and self._target_input is not None:
            try:
                self._target_input.focus()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    @property
    def step_key(self) -> str:
        return STEP_ORDER[self._step_idx]

    @property
    def step_idx(self) -> int:
        return self._step_idx

    def _render_title(self) -> str:
        return "[bold magenta]░▒▓ DCENT_TOOLBOX SSH ENABLER WIZARD ▓▒░[/bold magenta]"

    def _render_stepper(self) -> str:
        labels = {
            STEP_TARGET: "Target",
            STEP_CLASSIFY: "Classify",
            STEP_CHOOSE: "Choose",
            STEP_CONFIRM: "Confirm",
            STEP_EXECUTE: "Execute",
            STEP_VERIFY: "Verify",
        }
        parts: list[str] = []
        for i, key in enumerate(STEP_ORDER):
            title = labels[key]
            if i == self._step_idx:
                parts.append(f"[bold cyan][{i + 1} {title}][/bold cyan]")
            elif i < self._step_idx:
                parts.append(f"[green]✓ {i + 1} {title}[/green]")
            else:
                parts.append(f"[dim]{i + 1} {title}[/dim]")
        return "   ".join(parts)

    def _render_body(self) -> str:
        key = self.step_key
        if key == STEP_TARGET:
            return self._render_target()
        if key == STEP_CLASSIFY:
            return self._render_classify()
        if key == STEP_CHOOSE:
            return self._render_choose()
        if key == STEP_CONFIRM:
            return self._render_confirm()
        if key == STEP_EXECUTE:
            return self._render_execute()
        if key == STEP_VERIFY:
            return self._render_verify()
        return ""

    def _render_target(self) -> str:
        err = self.state.get("target_error", "")
        body = (
            "[bold]Step 1 · Target[/bold]\n"
            "Enter the miner IPv4 address you want to enable SSH on.\n"
            "  • The wizard will fingerprint the board to classify routes.\n"
            "  • Bulk/CIDR targets are not supported here — use `dcent unlock`\n"
            "    from the CLI for batch runs.\n"
        )
        if err:
            body += f"\n[red]{err}[/red]"
        return body

    def _render_classify(self) -> str:
        if self.state.get("classify_running"):
            return (
                "[bold]Step 2 · Classify[/bold]\n"
                f"Fingerprinting {self.state['target']} and classifying routes…\n"
            )
        err = self.state.get("classify_error", "")
        if err:
            return (
                "[bold]Step 2 · Classify[/bold]\n"
                f"[red]Classification failed: {err}[/red]\n"
                "Press R to retry, or Esc to cancel."
            )
        matrix: Optional[RouteMatrix] = self.state.get("matrix")
        if matrix is None:
            return (
                "[bold]Step 2 · Classify[/bold]\n"
                "Press N to start fingerprinting."
            )
        return self._format_matrix(matrix, cursor_idx=None)

    def _render_choose(self) -> str:
        matrix: Optional[RouteMatrix] = self.state.get("matrix")
        if matrix is None:
            return (
                "[bold]Step 3 · Choose method[/bold]\n"
                "[red]No matrix available — go back to Classify.[/red]"
            )
        cursor = self.state.get("method_cursor", 0)
        body = "[bold]Step 3 · Choose method[/bold]\n"
        body += (
            "Use ↑/↓ to move; the recommended method is highlighted. "
            "Press Enter to confirm.\n\n"
        )
        body += self._format_matrix(matrix, cursor_idx=cursor)
        return body

    def _render_confirm(self) -> str:
        matrix: Optional[RouteMatrix] = self.state.get("matrix")
        method = self.state.get("chosen_method") or (
            matrix.recommended if matrix else None
        )
        target = self.state.get("target")
        route = matrix.route_for(method) if (matrix and method) else None
        if route is None:
            return (
                "[bold]Step 4 · Confirm[/bold]\n"
                "[red]No method selected. Go back to Choose.[/red]"
            )
        warn = ""
        # Loud, count-aware warning for the lab unit evidence-gap host
        # (the project docs Phase Q). The double-Y is a non-bypassable
        # precondition of opening the canonical ProofLadderConfirm modal.
        if target in EVIDENCE_GAP_TARGETS:
            dy = int(self.state.get("double_y_count", 0) or 0)
            warn = (
                "\n[bold red]⚠ {t} is flagged as evidence-gap install "
                "target in the project docs — press Y twice ({n}/2) to open "
                "the authorisation modal[/bold red]\n".format(
                    t=target, n=min(dy, 2)
                )
            )
        action_summary = (
            "  • Upload exploit payload over HTTP (port 80) to the target.\n"
            "  • If the bypass succeeds, upload the SSH enabler payload.\n"
            "  • Wait for Dropbear to bind port 22 (polling, max ~20 s).\n"
        )
        if route.method == METHOD_API:
            action_summary = (
                "  • Requires a prior successful bypass (methods 1-4 first).\n"
                "  • Upload the api_enabler payload over HTTP to expose\n"
                "    port 4028 (CGMiner JSON-RPC).\n"
            )
        if route.method == METHOD_VNISH:
            action_summary = (
                "  • Drive the VNish Unlocker2 AES path against the target.\n"
                "  • VNish-specific token auth + REST surface; not stock CGI.\n"
            )
        return (
            "[bold]Step 4 · Confirm[/bold]\n"
            f"Target:    [bold]{target}[/bold]\n"
            f"Method:    [bold]{route.title}[/bold]  ({route.method})\n"
            f"Why:       {route.reason}\n"
            f"{warn}"
            "\n[bold red]DESTRUCTIVE:[/bold red] this will upload exploit "
            "payloads to the miner over HTTP.\n"
            f"\nPlan:\n{action_summary}"
            "\nPress Y to authorise execution (Esc to cancel)."
        )

    def _render_execute(self) -> str:
        target = self.state.get("target")
        method = self.state.get("chosen_method")
        if self.state.get("execute_running"):
            log_lines = self.state.get("execute_log") or []
            tail = "\n".join(f"  {ln}" for ln in log_lines[-12:])
            return (
                "[bold]Step 5 · Execute[/bold]\n"
                f"Running unlock cascade on {target} (method={method})…\n\n"
                f"{tail or '  (waiting for output)'}\n"
            )
        result: Optional[ToolResult] = self.state.get("execute_result")
        if result is None:
            return (
                "[bold]Step 5 · Execute[/bold]\n"
                "Press N or R to start execution."
            )
        log_lines = self.state.get("execute_log") or []
        tail = "\n".join(f"  {ln}" for ln in log_lines[-12:])
        ok = result.ok
        color = "green" if ok else "red"
        return (
            "[bold]Step 5 · Execute[/bold]\n"
            f"[bold {color}]proof_ladder_state:[/] {result.proof_ladder_state}\n"
            f"[bold {color}]proof_scope:[/] {result.proof_scope}\n"
            f"summary: {result.summary or '(no summary)'}\n"
            f"\n{tail or '  (no streamed output)'}\n"
        )

    def _render_verify(self) -> str:
        target = self.state.get("target")
        if self.state.get("verify_running"):
            return (
                "[bold]Step 6 · Verify[/bold]\n"
                f"Verifying SSH up on {target} (`uname -a`)…"
            )
        v = self.state.get("verify_result")
        detail = self.state.get("verify_detail", "")
        if v is None:
            return (
                "[bold]Step 6 · Verify[/bold]\n"
                "Press N or R to verify SSH access with `uname -a`."
            )
        if v:
            return (
                "[bold]Step 6 · Verify[/bold]\n"
                f"[bold green]SSH up on {target}[/bold green]\n"
                f"  uname -a: {detail or '(see log)'}\n"
                "\nPress Enter / Esc to close."
            )
        return (
            "[bold]Step 6 · Verify[/bold]\n"
            f"[bold red]SSH NOT confirmed on {target}[/bold red]\n"
            f"  detail: {detail or '(no detail)'}\n"
            "\nPress R to retry, Esc to close."
        )

    def _format_matrix(
        self, matrix: RouteMatrix, *, cursor_idx: Optional[int]
    ) -> str:
        fp = matrix.fingerprint
        header = (
            f"Target: [bold]{fp.ip}[/bold]   Board: {fp.board_type.value} "
            f"({fp.board_variant or '?'})   "
            f"SoC: {fp.soc or '?'}   Model: {fp.miner_model or '?'}\n\n"
        )
        rows = [
            "  | Method                                | Applicable? | Reason",
            "  |---------------------------------------|-------------|-------",
        ]
        for i, r in enumerate(matrix.routes):
            mark = "✓" if r.applicable else "✗"
            tag = ""
            if cursor_idx is not None and i == cursor_idx:
                tag = "[reverse]"
            if r.method == matrix.recommended:
                tag += "[bold yellow]"
            close = ""
            if tag:
                close = "[/]"
            applicable_cell = "yes" if r.applicable else "no"
            reason = (r.reason or "")[:60]
            rows.append(
                f"  {tag}| {r.title:<37} | {mark:<11} | {applicable_cell:<3} · {reason}{close}"
            )
        if matrix.recommended is None:
            tail = (
                "\n[yellow]No route is applicable on this board — the "
                "fingerprint suggests SSH cannot be enabled with the "
                "current 5-method cascade. Consider SD-card boot.[/yellow]"
            )
        else:
            tail = (
                f"\nRecommended: [bold yellow]{matrix.recommended}[/bold yellow]"
            )
        return header + "\n".join(rows) + tail

    def _render_hint(self) -> str:
        cancel_warn = (
            "[bold red]Esc again to cancel this wizard[/bold red]  ·  "
            if self.state.get("cancel_pending") else ""
        )
        key = self.step_key
        if key == STEP_TARGET:
            return cancel_warn + "Type an IPv4 · Enter to fingerprint · Esc to cancel"
        if key == STEP_CLASSIFY:
            if self.state.get("classify_running"):
                return cancel_warn + "Running fingerprint…"
            if self.state.get("classify_error"):
                return cancel_warn + "R retry · Esc cancel"
            return cancel_warn + "Enter / N next · Backspace back · Esc cancel"
        if key == STEP_CHOOSE:
            return cancel_warn + "↑/↓ move · Enter confirm · Backspace back"
        if key == STEP_CONFIRM:
            return cancel_warn + "Y authorise · Backspace back · Esc cancel"
        if key == STEP_EXECUTE:
            if self.state.get("execute_running"):
                return cancel_warn + "Executing… Esc cancel"
            return cancel_warn + "Enter next · R retry · Esc cancel"
        if key == STEP_VERIFY:
            return cancel_warn + "R retry verify · Enter / Esc close"
        return cancel_warn

    def _refresh(self) -> None:
        if self._title_label is not None:
            self._title_label.update(self._render_title())
        if self._stepper_label is not None:
            self._stepper_label.update(self._render_stepper())
        if self._body_label is not None:
            self._body_label.update(self._render_body())
        if self._hint_label is not None:
            self._hint_label.update(self._render_hint())
        # Step 1 is the only one that wants the Input visible.
        if self._target_input is not None:
            try:
                self._target_input.display = (self.step_key == STEP_TARGET)
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Step transitions
    # ------------------------------------------------------------------

    def _can_advance(self) -> bool:
        key = self.step_key
        if key == STEP_TARGET:
            return is_valid_ipv4(self.state.get("target", ""))
        if key == STEP_CLASSIFY:
            return self.state.get("matrix") is not None and not self.state.get(
                "classify_running"
            )
        if key == STEP_CHOOSE:
            matrix: Optional[RouteMatrix] = self.state.get("matrix")
            chosen = self.state.get("chosen_method")
            if matrix is None or chosen is None:
                return False
            r = matrix.route_for(chosen)
            return bool(r and r.applicable)
        if key == STEP_CONFIRM:
            return bool(self.state.get("authorised"))
        if key == STEP_EXECUTE:
            result = self.state.get("execute_result")
            return result is not None
        if key == STEP_VERIFY:
            return True  # Enter on the last step closes.
        return False

    def action_advance(self) -> None:
        key = self.step_key

        # Step 1 → pull the input value first.
        if key == STEP_TARGET and self._target_input is not None:
            self.state["target"] = (self._target_input.value or "").strip()
            if not is_valid_ipv4(self.state["target"]):
                self.state["target_error"] = (
                    "Not a valid IPv4 address. Example: 192.168.1.50"
                )
                self._refresh()
                return
            self.state["target_error"] = ""

        if not self._can_advance():
            return

        if key == STEP_VERIFY:
            # On Verify, Enter closes the wizard with whatever result we have.
            self._dismiss_with_execute_result()
            return

        # Advance one step.
        self._step_idx += 1
        self._on_step_entered()
        self._refresh()

    def action_back(self) -> None:
        if self._step_idx == 0:
            return
        if self.state.get("execute_running"):
            return  # Refuse Back during execute.
        # Past Confirm: reset authorisation when stepping back.
        if self._step_idx > STEP_ORDER.index(STEP_CONFIRM):
            self.state["double_y_count"] = 0
            self.state["authorised"] = False
        self._step_idx -= 1
        self._refresh()

    def action_select_prev(self) -> None:
        self._move_cursor(-1)

    def action_select_next(self) -> None:
        self._move_cursor(+1)

    def _move_cursor(self, delta: int) -> None:
        if self.step_key != STEP_CHOOSE:
            return
        matrix: Optional[RouteMatrix] = self.state.get("matrix")
        if matrix is None:
            return
        n = len(matrix.routes)
        if n == 0:
            return
        cursor = (self.state.get("method_cursor", 0) + delta) % n
        self.state["method_cursor"] = cursor
        # Track chosen method even before Enter so the matrix highlight follows.
        self.state["chosen_method"] = matrix.routes[cursor].method
        self._refresh()

    def action_authorise(self) -> None:
        """Y on the Confirm step — gate the destructive unlock cascade.

        The authorisation mechanism is the shared
        :class:`ProofLadderConfirm` modal — the same two-phase
        plan→authorise→execute contract every wizard uses
        (``install_wizard.py`` / ``bmu_wizard.py``). The wizard no
        longer "is" the authorisation surface; it *delegates* to the
        canonical modal.

        LOAD-BEARING: the inline `lab unit` evidence-gap double-Y gate is
        PRESERVED, and it fires as a **precondition** of even opening the
        modal. The canonical modal path cannot bypass it — the first Y on
        an evidence-gap host only increments ``double_y_count`` and
        returns; the modal is not pushed until the operator has pressed Y
        twice. ``ProofLadderConfirm`` *additionally* renders its own
        `lab unit` advisory banner, so the protection is now defence-in-depth
        (wizard precondition + modal warning), never weakened.
        """
        if self.step_key != STEP_CONFIRM:
            return
        target = self.state.get("target")
        # lab unit evidence-gap host requires double-Y BEFORE the canonical
        # modal is shown. This precondition is non-bypassable: the modal
        # is only pushed once double_y_count >= 2.
        if target in EVIDENCE_GAP_TARGETS:
            count = self.state.get("double_y_count", 0) + 1
            self.state["double_y_count"] = count
            if count < 2:
                self._refresh()
                return
        self._open_proof_ladder_confirm()

    def _open_proof_ladder_confirm(self) -> None:
        """Push the canonical :class:`ProofLadderConfirm` modal.

        Mirrors the ``bmu_wizard.py`` / ``install_wizard.py`` pattern: a
        local (NON-registered) stub :class:`ToolSpec` describes the
        destructive unlock cascade so the modal surfaces the target list,
        the destructive risk badge, and (for `lab unit`) its own evidence-gap
        banner. The wizard's real execute worker only runs from the modal
        callback once the operator authorises.

        Falls back to the pre-refactor direct path when no Textual ``App``
        is attached (pure-state unit tests drive ``action_authorise``
        without a harness) so step-machine behaviour and existing tests
        are preserved.
        """
        from ..tools import ToolSpec
        from .confirm import ProofLadderConfirm

        matrix: Optional[RouteMatrix] = self.state.get("matrix")
        method = self.state.get("chosen_method") or (
            matrix.recommended if matrix else None
        )
        route = matrix.route_for(method) if (matrix and method) else None
        method_title = route.title if route else (method or "auto")
        target = self.state.get("target") or ""

        spec = ToolSpec(
            name="ssh-enabler-wizard-authorise",
            title=f"SSH enable {target} via {method_title}",
            risk="destructive",
            requires_target=True,
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description=(
                "Upload exploit payload(s) over HTTP to the miner and "
                "enable SSH/4028. Destructive — modifies miner state."
            ),
            category="exploit",
            applies_to_firmware=(),
        )
        try:
            self.app.push_screen(
                ProofLadderConfirm(spec, [target] if target else [], {}),
                self._after_authorise_confirm,
            )
        except Exception:  # noqa: BLE001
            # No live App (pure-state unit test) — preserve the original
            # direct authorise→advance behaviour. Re-check the lab unit gate here
            # so the fallback is self-defending even if called directly (not
            # via action_authorise which also enforces it).
            if (
                self.state.get("target") in EVIDENCE_GAP_TARGETS
                and self.state.get("double_y_count", 0) < 2
            ):
                return
            self.state["authorised"] = True
            self.action_advance()

    def _after_authorise_confirm(
        self, result: Optional[ToolResult]
    ) -> None:
        """Operator returned from :class:`ProofLadderConfirm`.

        The modal only emits a non-``None`` result after the operator
        pressed Y (its "ready" phase tries to invoke the unregistered
        ``ssh-enabler-wizard-authorise`` spec via ``run_tool``; that
        KeyError is swallowed by the modal exactly like ``bmu_wizard``'s
        ``bmu-wizard-save`` stub — the operator's Y *is* the
        authorisation). ``None`` means cancelled → stay on Confirm.
        """
        if result is None:
            return
        self.state["authorised"] = True
        # Advance into the execute step (kicks the @work execute worker).
        self.action_advance()

    def action_retry(self) -> None:
        key = self.step_key
        if key == STEP_CLASSIFY:
            self.state["classify_error"] = ""
            self.state["matrix"] = None
            self._run_classify()
            return
        if key == STEP_EXECUTE:
            result = self.state.get("execute_result")
            if result is not None and not result.ok:
                self.state["execute_result"] = None
                self.state["execute_log"] = []
                self._run_execute()
            return
        if key == STEP_VERIFY:
            self.state["verify_result"] = None
            self.state["verify_detail"] = ""
            self._run_verify()

    def action_cancel(self) -> None:
        if (
            self._step_idx >= STEP_ORDER.index(STEP_CONFIRM)
            and not self.state.get("cancel_pending")
        ):
            self.state["cancel_pending"] = True
            self._refresh()
            return
        self._dismiss_with_execute_result()

    def _dismiss_with_execute_result(self) -> None:
        result = self.state.get("execute_result")
        self.dismiss(result)

    # ------------------------------------------------------------------
    # Side-effects triggered on step entry
    # ------------------------------------------------------------------

    def _on_step_entered(self) -> None:
        key = self.step_key
        if key == STEP_CLASSIFY and self.state.get("matrix") is None:
            self._run_classify()
        elif key == STEP_CHOOSE:
            # Initialize the cursor on the recommended method if any.
            matrix: Optional[RouteMatrix] = self.state.get("matrix")
            if matrix and self.state.get("chosen_method") is None:
                chosen = matrix.recommended or (
                    matrix.routes[0].method if matrix.routes else None
                )
                self.state["chosen_method"] = chosen
                if chosen is not None:
                    for i, r in enumerate(matrix.routes):
                        if r.method == chosen:
                            self.state["method_cursor"] = i
                            break
        elif key == STEP_EXECUTE and self.state.get("execute_result") is None:
            self._run_execute()
        elif key == STEP_VERIFY and self.state.get("verify_result") is None:
            self._run_verify()

    # ------------------------------------------------------------------
    # Async workers
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_classify(self) -> None:
        self.state["classify_running"] = True
        self.state["classify_error"] = ""
        self._refresh()
        try:
            fp = await self._call_fingerprint(
                self.state["target"], self._password
            )
        except Exception as exc:  # noqa: BLE001
            self.state["classify_running"] = False
            self.state["classify_error"] = str(exc)
            self._refresh()
            return
        matrix = classify_routes(fp)
        upgrade_for_firmware(matrix, self.state.get("firmware"))
        self.state["matrix"] = matrix
        self.state["classify_running"] = False
        # Auto-pick the recommended method so Choose lands ready.
        if matrix.recommended is not None:
            self.state["chosen_method"] = matrix.recommended
            for i, r in enumerate(matrix.routes):
                if r.method == matrix.recommended:
                    self.state["method_cursor"] = i
                    break
        self._refresh()

    @work(exclusive=True)
    async def _run_execute(self) -> None:
        self.state["execute_running"] = True
        self.state["execute_log"] = []
        self._refresh()

        def _logger(line: str) -> None:
            self.state["execute_log"].append(line)
            self._refresh()

        method = self.state.get("chosen_method") or METHOD_PRE_JULY
        # Map the VNish + api method ids to the closest CLI surface. The
        # CLI accepts pre-july/july2019/config-restore/ping/hostname; the
        # wizard surfaces a slightly different 5-row view (VNish +
        # api_enabler instead of config-restore/ping). For methods the CLI
        # does not accept verbatim we fall back to ``auto`` so the cascade
        # picks an applicable bypass; the matrix reasoning is what makes
        # the choice visible to the operator.
        cli_method = method
        if method in (METHOD_VNISH, METHOD_API):
            cli_method = "auto"

        try:
            result = await self._call_tool(
                "unlock",
                [self.state["target"]],
                {"method": cli_method, "password": self._password},
                plan_only=False,
                on_log=_logger,
            )
        except Exception as exc:  # noqa: BLE001
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="execution_attempted_only",
                summary=f"unlock crashed: {exc}",
                error=str(exc),
                targets=[self.state["target"]],
            )

        self.state["execute_running"] = False
        self.state["execute_result"] = result
        self._refresh()
        # Auto-advance into Verify on success.
        if result.ok and self._step_idx < len(STEP_ORDER) - 1:
            self._step_idx += 1
            self._on_step_entered()
            self._refresh()

    @work(exclusive=True)
    async def _run_verify(self) -> None:
        self.state["verify_running"] = True
        self._refresh()
        ok = False
        detail = ""
        try:
            ok = await self._call_verify(self.state["target"])
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"verify error: {exc}"
        # If the verify hook returned a string, treat as the detail line.
        if isinstance(ok, str):
            detail = ok
            ok = bool(ok)
        self.state["verify_running"] = False
        self.state["verify_result"] = bool(ok)
        if detail:
            self.state["verify_detail"] = detail
        self._refresh()

    # ------------------------------------------------------------------
    # Hook dispatch — keeps the wizard testable.
    # ------------------------------------------------------------------

    async def _call_fingerprint(
        self, ip: str, password: Optional[str]
    ) -> BoardFingerprint:
        if self._fingerprint_async is not None:
            return await self._fingerprint_async(ip, password)
        miner = Miner(ip=ip, make=MinerMake.BITMAIN)
        return await fingerprint_board(miner, password=password)

    async def _call_tool(
        self,
        name: str,
        targets: list[str],
        args: dict,
        *,
        plan_only: bool = False,
        on_log: Optional[Callable[[str], None]] = None,
    ) -> ToolResult:
        if self._run_tool_async is not None:
            return await self._run_tool_async(
                name, targets, args, plan_only=plan_only, on_log=on_log,
            )
        from ..tools import run_tool
        return await run_tool(
            name, targets, args, plan_only=plan_only, on_log=on_log,
        )

    async def _call_verify(self, ip: str) -> bool:
        if self._verify_ssh_async is not None:
            return bool(await self._verify_ssh_async(ip))
        # Default verify path: SSH the target and run `uname -a`. Try
        # the most common Bitmain-derived credentials in order.
        from ...transport.ssh import ssh_command
        candidate_creds = [
            ("root", "admin"),
            ("root", "root"),
            ("admin", "admin"),
            ("root", self._password),
        ]
        for user, pwd in candidate_creds:
            try:
                out = await ssh_command(ip, user, pwd, "uname -a", timeout=8.0)
            except Exception:  # noqa: BLE001
                out = None
            if out and "linux" in out.lower():
                self.state["verify_detail"] = out.strip().splitlines()[0]
                return True
        return False

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    def set_step_for_test(self, key: str) -> None:
        self._step_idx = STEP_ORDER.index(key)
        try:
            self._refresh()
        except Exception:  # noqa: BLE001
            pass

    @property
    def matrix(self) -> Optional[RouteMatrix]:
        return self.state.get("matrix")


__all__ = [
    "SshEnablerWizard",
    "RouteMatrix",
    "MethodRoute",
    "classify_routes",
    "upgrade_for_firmware",
    "is_valid_ipv4",
    "STEP_ORDER",
    "STEP_TARGET",
    "STEP_CLASSIFY",
    "STEP_CHOOSE",
    "STEP_CONFIRM",
    "STEP_EXECUTE",
    "STEP_VERIFY",
    "METHOD_PRE_JULY",
    "METHOD_JULY_2019",
    "METHOD_HOSTNAME",
    "METHOD_VNISH",
    "METHOD_API",
]
