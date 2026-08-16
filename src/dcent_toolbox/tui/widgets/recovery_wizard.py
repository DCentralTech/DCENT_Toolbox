# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""RecoveryWizard — thin shell that chains doctor → NAND backup → install → verify.

Persona target: recovery technicians.

The wizard collects the target IP, calls
:func:`dcent_toolbox.core.doctor.run_doctor`
in read-only mode, surfaces the findings + ranked next-actions, lets
the operator pick a recovery path, and then chains the sub-modals
(``NandBackupWizard`` if available → :class:`InstallWizard`) followed by
``verify-mining`` for the proof.

If a sub-modal is not yet available the wizard falls back to a CLI
subprocess invocation so the flow stays usable in any merge order.

Dismiss value is the final ``ToolResult`` from the terminal step (verify
or install) or ``None`` on cancel.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, RichLog, Static

from ..tools import ToolResult


_STEP_TARGET = "target"
_STEP_DOCTOR = "doctor"
_STEP_FINDINGS = "findings"
_STEP_PICK_PATH = "pick_path"
_STEP_BACKUP = "backup"
_STEP_INSTALL = "install"
_STEP_VERIFY = "verify"
_STEP_DONE = "done"

_STEPS = (
    _STEP_TARGET,
    _STEP_DOCTOR,
    _STEP_FINDINGS,
    _STEP_PICK_PATH,
    _STEP_BACKUP,
    _STEP_INSTALL,
    _STEP_VERIFY,
    _STEP_DONE,
)

# Recovery paths the operator can pick at step 4.
_PATH_FULL_RECOVERY = "full_recovery"  # backup → install → verify
_PATH_INSTALL_ONLY = "install_only"    # skip backup
_PATH_VERIFY_ONLY = "verify_only"      # skip both, just verify


class RecoveryWizard(ModalScreen[Optional[ToolResult]]):
    """Recovery persona orchestrator."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
    ]

    DEFAULT_CSS = ""

    def __init__(
        self,
        *,
        initial_target: Optional[str] = None,
    ) -> None:
        super().__init__(classes="recovery-wizard")
        self._step: str = _STEP_TARGET
        self._target_ip: Optional[str] = initial_target
        self._doctor_report: Any = None
        self._doctor_exit_code: int | None = None
        self._chosen_path: Optional[str] = None
        self._final_result: Optional[ToolResult] = None
        # Widget refs filled in compose.
        self._header: Static | None = None
        self._body: VerticalScroll | None = None
        self._log: RichLog | None = None
        self._footer: Static | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="recovery-wizard-root", classes="recovery-wizard-root"):
            self._header = Static(
                self._render_header(),
                classes="recovery-wizard-header",
            )
            yield self._header
            self._body = VerticalScroll(
                id="recovery-wizard-body",
                classes="recovery-wizard-body",
            )
            yield self._body
            self._log = RichLog(
                id="recovery-wizard-log",
                classes="recovery-wizard-log",
                highlight=False,
                markup=True,
                wrap=True,
                max_lines=200,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="recovery-wizard-footer",
            )
            yield self._footer

    def on_mount(self) -> None:
        self._render_step()

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _render_header(self) -> str:
        idx = _STEPS.index(self._step) + 1 if self._step in _STEPS else 1
        labels = {
            _STEP_TARGET: "Target",
            _STEP_DOCTOR: "Doctor",
            _STEP_FINDINGS: "Findings",
            _STEP_PICK_PATH: "Pick path",
            _STEP_BACKUP: "NAND backup",
            _STEP_INSTALL: "Install",
            _STEP_VERIFY: "Verify",
            _STEP_DONE: "Done",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold magenta]── RECOVERY WIZARD ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold magenta]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_TARGET:
            return "Type miner IP · Enter Next · Esc Cancel"
        if self._step == _STEP_DOCTOR:
            return "[dim]Running doctor…[/dim]"
        if self._step == _STEP_FINDINGS:
            return "Enter Next · Backspace Back · Esc Cancel"
        if self._step == _STEP_PICK_PATH:
            return "Click a path button · Backspace Back · Esc Cancel"
        if self._step == _STEP_BACKUP:
            return "[dim]Running NAND backup…[/dim]"
        if self._step == _STEP_INSTALL:
            return "[dim]Launching install wizard…[/dim]"
        if self._step == _STEP_VERIFY:
            return "[dim]Running verify-mining…[/dim]"
        return "Esc to close"

    def _refresh_labels(self) -> None:
        if self._header is not None:
            self._header.update(self._render_header())
        if self._footer is not None:
            self._footer.update(self._render_footer())

    def _clear_body(self) -> None:
        if self._body is None:
            return
        try:
            for child in list(self._body.children):
                child.remove()
        except Exception:  # noqa: BLE001
            pass

    def _log_line(self, line: str) -> None:
        if self._log is not None:
            try:
                self._log.write(line)
            except Exception:  # noqa: BLE001
                pass

    def _render_step(self) -> None:
        self._refresh_labels()
        if self._body is None:
            return
        self._clear_body()
        if self._step == _STEP_TARGET:
            self._render_target_step()
        elif self._step == _STEP_FINDINGS:
            self._render_findings_step()
        elif self._step == _STEP_PICK_PATH:
            self._render_pick_path_step()
        elif self._step == _STEP_DONE:
            self._render_done_step()

    # ------------------------------------------------------------------
    # Step 1 — target
    # ------------------------------------------------------------------

    def _render_target_step(self) -> None:
        assert self._body is not None
        # When the IP was prefilled from the DEVICES cursor and is a valid
        # IPv4, don't force a redundant Enter on a pre-populated field —
        # carry the context and advance straight into doctor.
        # Esc still aborts on the (briefly shown) doctor step.
        from .ssh_enabler_wizard import is_valid_ipv4

        prefilled = (self._target_ip or "").strip()
        if prefilled and is_valid_ipv4(prefilled):
            self._target_ip = prefilled
            self._body.mount(
                Static(
                    f"Recovery wizard — target [bold]{prefilled}[/] "
                    "carried from the device cursor.\n\n"
                    "[dim]running doctor… (Esc to cancel)[/]",
                    classes="recovery-wizard-help",
                )
            )
            # Defer the step transition off the render path so the body
            # mount settles first (call_after_refresh = next message).
            self.call_after_refresh(self._auto_advance_from_target)
            return
        self._body.mount(
            Static(
                "Recovery wizard — chains [bold]doctor → NAND backup → install → verify[/].\n\n"
                "Enter the IP of the miner to recover:",
                classes="recovery-wizard-help",
            )
        )
        self._body.mount(
            Input(
                value=self._target_ip or "",
                placeholder="e.g. 192.168.1.42",
                id="recovery-target-ip",
            )
        )

    def _auto_advance_from_target(self) -> None:
        """Carry a cursor-prefilled IP straight into the doctor step.

        Same downstream effect as :meth:`_on_target_submitted` minus the
        keystroke. Guarded so a re-render (e.g. Back then Forward) can't
        double-fire it.
        """
        if self._step != _STEP_TARGET or not self._target_ip:
            return
        self._advance(_STEP_DOCTOR)
        self._run_doctor()

    @on(Input.Submitted, "#recovery-target-ip")
    def _on_target_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        ip = (event.value or "").strip()
        if not ip:
            return
        self._target_ip = ip
        self._advance(_STEP_DOCTOR)
        self._run_doctor()

    # ------------------------------------------------------------------
    # Step 2 — doctor (background async)
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_doctor(self) -> None:
        target = self._target_ip
        if not target:
            return
        self._log_line(f"[dim]running dcent doctor {target}…[/]")
        try:
            from ...core.doctor import (
                doctor_exit_code,
                doctor_refuses_writes,
                run_doctor,
            )
            report = await run_doctor(target=target, mode="quick", timeout=20.0)
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]doctor failed: {exc}[/]")
            report = None
            doctor_exit_code = None  # type: ignore[assignment]
        self._doctor_report = report
        if report is None or doctor_exit_code is None:
            self._doctor_exit_code = 2
        else:
            self._doctor_exit_code = doctor_exit_code([report])
            n_checks = len(getattr(report, "checks", []) or [])
            if self._doctor_exit_code == 2:
                self._log_line(
                    f"[red]doctor BLOCKER ({n_checks} checks) — "
                    "write recovery is refused[/]"
                )
            elif doctor_refuses_writes(report):
                self._log_line(
                    f"[red]doctor ERROR ({n_checks} checks) — "
                    "write recovery is refused[/]"
                )
            elif self._doctor_exit_code == 1:
                self._log_line(
                    f"[yellow]doctor cannot certify DCENT_OS mining-PROVEN "
                    f"({n_checks} checks)[/]"
                )
            else:
                self._log_line(f"[green]doctor done: {n_checks} checks[/]")
        self._advance(_STEP_FINDINGS)

    # ------------------------------------------------------------------
    # Step 3 — findings (read-only summary)
    # ------------------------------------------------------------------

    def _render_findings_step(self) -> None:
        assert self._body is not None
        r = self._doctor_report
        if r is None:
            self._body.mount(
                Static(
                    "[yellow]Doctor report unavailable (see log above).[/]",
                    classes="recovery-wizard-help",
                )
            )
            return
        lines = [f"[bold]Doctor report for {self._target_ip}[/bold]\n"]
        from ...core.doctor import doctor_refuses_writes

        code = getattr(self, "_doctor_exit_code", None)
        if doctor_refuses_writes(r) or code == 2:
            lines.append(
                "[red]Doctor blocker/ERROR — Full/Install recovery is refused.[/]\n"
            )
        elif code == 1:
            lines.append(
                "[yellow]Doctor cannot certify DCENT_OS mining-PROVEN. "
                "Install stays plan-gated.[/]\n"
            )
        try:
            checks = getattr(r, "checks", []) or []
            for c in checks[:12]:
                name = getattr(c, "name", "?")
                status = getattr(c, "status", "?")
                status_val = getattr(status, "value", str(status))
                summary = getattr(c, "summary", "") or ""
                lines.append(f"  • {name:18} [{status_val}] {summary[:70]}")
            # The DoctorReport field is ``suggested_next_commands``
            # (see core/doctor.py DoctorReport dataclass). The old
            # ``suggested_commands`` attr never existed, so getattr's []
            # default silently emptied the Recovery wizard's central
            # operator hand-off. Use the real field name.
            from ...core.doctor import sanitize_suggested_commands

            commands = sanitize_suggested_commands(
                getattr(r, "suggested_next_commands", []) or []
            )
            if commands:
                lines.append("\n[bold]Suggested next commands:[/]")
                for cmd in commands[:5]:
                    lines.append(f"  $ {cmd}")
        except Exception:  # noqa: BLE001
            lines.append("[dim](report fields unavailable)[/]")
        self._body.mount(
            Static("\n".join(lines), classes="recovery-wizard-help")
        )

    # ------------------------------------------------------------------
    # Step 4 — pick path
    # ------------------------------------------------------------------

    def _render_pick_path_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                "Choose recovery path:\n\n"
                "  [bold cyan]Full[/]: NAND backup → install → verify\n"
                "  [bold cyan]Install only[/]: skip backup (already have one)\n"
                "  [bold cyan]Verify only[/]: assume install done, just prove mining",
                classes="recovery-wizard-help",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Full recovery", id="recovery-path-full", variant="primary"),
                Button("Install only", id="recovery-path-install", variant="default"),
                Button("Verify only", id="recovery-path-verify", variant="default"),
                classes="recovery-wizard-row",
            )
        )

    def _writes_refused(self) -> bool:
        from ...core.doctor import doctor_refuses_writes

        return doctor_refuses_writes(getattr(self, "_doctor_report", None))

    @on(Button.Pressed, "#recovery-path-full")
    def _pick_full(self, event: Button.Pressed) -> None:
        event.stop()
        if self._writes_refused():
            self._log_line("[red]Doctor blocker — write recovery refused[/]")
            return
        self._chosen_path = _PATH_FULL_RECOVERY
        self._advance(_STEP_BACKUP)
        self._run_backup_then_install()

    @on(Button.Pressed, "#recovery-path-install")
    def _pick_install(self, event: Button.Pressed) -> None:
        event.stop()
        if self._writes_refused():
            self._log_line("[red]Doctor blocker — write recovery refused[/]")
            return
        self._chosen_path = _PATH_INSTALL_ONLY
        self._advance(_STEP_INSTALL)
        self._run_install_then_verify_inline()

    @on(Button.Pressed, "#recovery-path-verify")
    def _pick_verify(self, event: Button.Pressed) -> None:
        event.stop()
        self._chosen_path = _PATH_VERIFY_ONLY
        self._advance(_STEP_VERIFY)
        self._run_verify_only()

    # ------------------------------------------------------------------
    # Backup + install + verify orchestration
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_backup_then_install(self) -> None:
        # The whole point of the "Full recovery" path is that install
        # NEVER launches without a completed NAND backup. We block here
        # until the backup sub-modal (or CLI fallback) finishes, and we
        # only advance to install if the backup actually completed
        # (operator did not cancel it / it did not fail).
        backup_ok = await self._try_backup_submodal()
        if not backup_ok:
            self._log_line(
                "[yellow]NAND backup not completed — install NOT launched. "
                "Recovery aborted at the backup step (safety gate).[/]"
            )
            self._advance(_STEP_DONE)
            return
        self._advance(_STEP_INSTALL)
        await asyncio.sleep(0.01)
        self._run_install_then_verify_inline()

    async def _try_backup_submodal(self) -> bool:
        """Open NandBackupWizard (or CLI fallback) and WAIT for it.

        Returns ``True`` only if the backup completed successfully.
        Returns ``False`` if the operator cancelled it, it failed, or
        the sub-modal could not be opened — the caller must then refuse
        to advance to install.
        """
        try:
            from .nand_backup_wizard import NandBackupWizard  # type: ignore
        except Exception:
            self._log_line(
                "[yellow]NandBackupWizard not yet merged — running CLI fallback[/]"
            )
            return await self._cli_fallback(
                ["dcent", "backup", "nand", str(self._target_ip)],
                step_label="nand backup",
            )
        self._log_line("[cyan]Opening NandBackupWizard sub-modal…[/]")
        # Push the sub-modal with a callback that resolves a Future, then
        # await it. This runs inside a @work worker so awaiting does not
        # block the UI thread — and it guarantees we do NOT advance to
        # install until the backup modal has actually dismissed.
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()

        def _on_backup_done(outcome: Any) -> None:
            if not fut.done():
                fut.set_result(outcome)

        try:
            self.app.push_screen(
                NandBackupWizard(initial_target=self._target_ip),  # type: ignore
                _on_backup_done,
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]NandBackupWizard push failed: {exc}[/]")
            return False
        outcome = await fut
        cancelled = bool(getattr(outcome, "cancelled", True))
        success = bool(getattr(outcome, "success", False))
        if cancelled or not success:
            self._log_line(
                "[yellow]NAND backup did not complete "
                f"(cancelled={cancelled}, success={success}).[/]"
            )
            return False
        self._log_line("[green]NAND backup completed.[/]")
        return True

    def _run_install_then_verify_inline(self) -> None:
        """Push the InstallWizard then continue with verify."""
        try:
            from .install_wizard import InstallWizard  # type: ignore
        except Exception:
            self._log_line(
                "[yellow]InstallWizard not importable — running CLI fallback[/]"
            )
            self._run_cli_install_then_verify()
            return
        self._log_line("[cyan]Opening InstallWizard sub-modal…[/]")
        try:
            self.app.push_screen(
                InstallWizard(
                    targets=[self._target_ip] if self._target_ip else [],
                ),
                self._after_install_wizard,
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]InstallWizard push failed: {exc}[/]")
            self._run_cli_install_then_verify()

    def _after_install_wizard(self, outcome) -> None:
        """Called when the install sub-wizard dismisses.

        CE-273 fail-closed gate: the verify (mining-proof) step runs ONLY on a
        real install success, never on procedural completion of the sub-modal.
        If the operator cancelled the install or it failed, do NOT run
        verify-mining (a pass there would reflect the sub-wizard closing, not a
        real install). Go straight to DONE with a fail-closed verdict that never
        claims a mining proof — carry the install's own ToolResult (if any) so
        DONE shows the strongest HONEST rung.
        """
        install_ok = bool(getattr(outcome, "success", False))
        if not install_ok:
            cancelled = bool(getattr(outcome, "cancelled", True))
            self._log_line(
                "[yellow]Install did not complete "
                f"(cancelled={cancelled}, success={install_ok}) — verify NOT run. "
                "Recovery not proven (safety gate).[/]"
            )
            self._final_result = getattr(outcome, "final_result", None)
            self._advance(_STEP_DONE)
            return
        self._advance(_STEP_VERIFY)
        self._run_verify_only()

    @work(exclusive=True)
    async def _run_cli_install_then_verify(self) -> None:
        await self._cli_fallback(
            ["dcent", "install", str(self._target_ip), "--dry-run"],
            step_label="install (dry-run)",
        )
        self._advance(_STEP_VERIFY)
        await asyncio.sleep(0.01)
        await self._run_verify_inline()

    @work(exclusive=True)
    async def _run_verify_only(self) -> None:
        await self._run_verify_inline()

    async def _run_verify_inline(self) -> None:
        try:
            from ..tools import run_tool
            result = await run_tool(
                "verify-mining",
                [str(self._target_ip)] if self._target_ip else [],
                {},
                plan_only=False,
                on_log=self._log_line,
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]verify-mining failed: {exc}[/]")
            result = None
        self._final_result = result
        self._advance(_STEP_DONE)

    async def _cli_fallback(
        self, argv: list[str], *, step_label: str
    ) -> bool:
        """Run a CLI subprocess as a graceful fallback.

        Returns ``True`` only when the subprocess ran AND exited 0.
        A missing CLI, a crash, or a non-zero exit returns ``False`` so
        the backup-gate caller refuses to advance to install.
        """
        self._log_line(f"[dim]$ {' '.join(argv)}  ({step_label})[/]")
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            assert proc.stdout is not None
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip()
                if line:
                    self._log_line(line)
            await proc.wait()
            self._log_line(f"[dim]({step_label} exit={proc.returncode})[/]")
            return proc.returncode == 0
        except FileNotFoundError:
            self._log_line(f"[yellow]({step_label}: dcent CLI not on PATH)[/]")
            return False
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]({step_label} crashed: {exc})[/]")
            return False

    # ------------------------------------------------------------------
    # Step transition + done
    # ------------------------------------------------------------------

    def _advance(self, to: str) -> None:
        self._step = to
        self._render_step()

    def _render_done_step(self) -> None:
        assert self._body is not None
        r = self._final_result
        if r is None:
            verdict = "[yellow]Recovery wizard finished — no final result captured.[/]"
        elif r.ok:
            verdict = (
                f"[bold green]✓ Recovery complete[/]\n"
                f"  proof_ladder_state: {r.proof_ladder_state}\n"
                f"  proof_scope: {r.proof_scope}\n"
                f"  summary: {r.summary or '(no summary)'}"
            )
        else:
            verdict = (
                f"[bold red]✗ Recovery finished with errors[/]\n"
                f"  proof_ladder_state: {r.proof_ladder_state}\n"
                f"  proof_scope: {r.proof_scope}\n"
                f"  summary: {r.summary or '(no summary)'}"
            )
        self._body.mount(Static(verdict, classes="recovery-wizard-help"))

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_advance(self) -> None:
        if self._step == _STEP_FINDINGS:
            if self._writes_refused():
                self._log_line(
                    "[red]Doctor blocker — not advancing to write paths[/]"
                )
                return
            self._advance(_STEP_PICK_PATH)

    def action_back(self) -> None:
        if self._step == _STEP_FINDINGS:
            self._advance(_STEP_TARGET)
        elif self._step == _STEP_PICK_PATH:
            self._advance(_STEP_FINDINGS)

    def action_cancel(self) -> None:
        self.dismiss(self._final_result)

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def step(self) -> str:
        return self._step

    @property
    def chosen_path(self) -> Optional[str]:
        return self._chosen_path


__all__ = [
    "RecoveryWizard",
    "_STEP_TARGET",
    "_STEP_DOCTOR",
    "_STEP_FINDINGS",
    "_STEP_PICK_PATH",
    "_STEP_BACKUP",
    "_STEP_INSTALL",
    "_STEP_VERIFY",
    "_STEP_DONE",
    "_PATH_FULL_RECOVERY",
    "_PATH_INSTALL_ONLY",
    "_PATH_VERIFY_ONLY",
]
