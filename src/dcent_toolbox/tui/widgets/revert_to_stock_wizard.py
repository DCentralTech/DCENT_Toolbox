# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""RevertToStockWizard — destructive revert with typed-acknowledgment gate.

Persona target: lab/bench techs that need to roll a unit back to stock
Bitmain firmware so it can be RMA'd or evaluated against vendor behaviour.

Hard safety contract:

* The operator MUST type the literal acknowledgment phrase
  ``REVERT TO STOCK <ip>`` (exact match, case-sensitive) before the
  destructive script can run.
* The destructive step runs through :class:`ProofLadderConfirm` even
  after the typed acknowledgment.

Steps:

1. Pick miner IP.
2. Fingerprint → board family (read-only).
3. Show available restore-verified artifacts for the family
   (scans ``~/.dcent/backups/`` and, when a DCENT_OS source checkout is
   available, its build ``output/``).
4. Operator picks artifact.
5. Operator types ``REVERT TO STOCK <ip>`` (exact match).
6. ProofLadderConfirm gate.
7. Run the per-family ``revert_to_stock_*.sh`` script via subprocess.
8. Verify miner is reachable post-revert.
"""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from typing import Any, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, RichLog, Static

from ..tools import ToolResult, ToolSpec
from .confirm import ProofLadderConfirm


_STEP_TARGET = "target"
_STEP_FINGERPRINT = "fingerprint"
_STEP_ARTIFACT = "artifact"
_STEP_ACKNOWLEDGE = "acknowledge"
_STEP_CONFIRM = "confirm"
_STEP_EXECUTE = "execute"
_STEP_VERIFY = "verify"
_STEP_DONE = "done"

_STEPS = (
    _STEP_TARGET,
    _STEP_FINGERPRINT,
    _STEP_ARTIFACT,
    _STEP_ACKNOWLEDGE,
    _STEP_CONFIRM,
    _STEP_EXECUTE,
    _STEP_VERIFY,
    _STEP_DONE,
)


# Map board family → revert script path, RELATIVE to a DCENT_OS source checkout.
# These per-family ``revert_to_stock_*.sh`` scripts ship with the companion
# DCENT_OS firmware repo (https://github.com/DCentralTech/DCENT_OS), not with
# this toolbox package, so they are resolved at runtime via _resolve_revert_script
# against a discovered DCENT_OS source tree (see _dcentos_source_root). When no
# source tree is available (e.g. a plain pip install) the wizard reports an
# honest "requires the DCENT_OS source tree" message instead of failing at exec.
_REVERT_SCRIPTS: dict[str, str] = {
    # BUG-P1 fix (Universal Deployment mission): the am1-s9 and am3-bb entries
    # previously named scripts that DO NOT EXIST (revert_to_stock_am1_s9.sh /
    # revert_to_stock_am3_bb_s19jpro.sh) -> the S9 and BeagleBone revert wizard
    # failed at exec. Mapped to the real on-disk script names. The
    # _every_mapped_script_exists regression test prevents this class of drift.
    "am1-s9": "scripts/revert_to_stock_s9.sh",
    "am2-s19jpro": "scripts/revert_to_stock_xil.sh",
    "am2-xil": "scripts/revert_to_stock_xil.sh",
    "am3-bb-s19jpro": "scripts/revert_to_stock_am335x_bb_s19jpro.sh",
    "am3-bb": "scripts/revert_to_stock_am335x_bb.sh",
    "am3-aml-s19jpro": "scripts/revert_to_stock_am3_aml_s19jpro.sh",
    "am3-aml-t21": "scripts/revert_to_stock_am3_aml_t21.sh",
    "am3-aml": "scripts/revert_to_stock_am3_aml_s19jpro.sh",
    "cv1835-s19jpro": "scripts/revert_to_stock_cv1835.sh",
    "cv1835": "scripts/revert_to_stock_cv1835.sh",
    "bcb100": "scripts/revert_to_stock_bcb100.sh",
}

_DCENT_OS_SOURCE_ENV = "DCENT_OS_SOURCE"


def _acknowledgment_phrase(target_ip: str) -> str:
    """The exact phrase the operator must type. Case-sensitive."""
    return f"REVERT TO STOCK {target_ip}"


def _dcentos_source_root() -> Optional[Path]:
    """Locate a DCENT_OS source checkout that provides the revert/SD scripts.

    The per-family ``revert_to_stock_*.sh`` scripts live in the companion
    DCENT_OS firmware repo, not in this toolbox package. Resolution order:

      1. ``$DCENT_OS_SOURCE`` — an explicit DCENT_OS checkout root.
      2. A DCENT_OS source tree discovered by walking up from this file
         (development monorepo layout, or a sibling ``DCENT_OS`` checkout).

    Returns ``None`` when no source tree is available (e.g. a plain pip install).
    """
    env = os.environ.get(_DCENT_OS_SOURCE_ENV)
    if env:
        root = Path(env).expanduser()
        if (root / "scripts").is_dir():
            return root
    here = Path(__file__).resolve()
    for cand in (here.parent, *here.parents):
        # Development monorepo: the DCENT_OS firmware tree lives beside this one.
        monorepo = cand / "projects" / "dcentos"
        if (monorepo / "scripts").is_dir():
            return monorepo
        # Sibling DCENT_OS checkout next to the toolbox checkout.
        sibling = cand / "DCENT_OS"
        if (sibling / "scripts").is_dir():
            return sibling
    return None


def _resolve_revert_script(rel: str) -> Optional[Path]:
    """Resolve a DCENT_OS-relative revert-script path to an on-disk file."""
    root = _dcentos_source_root()
    if root is None:
        return None
    cand = root / rel
    return cand if cand.is_file() else None


def _discover_artifacts(family: str) -> list[Path]:
    """Scan ``~/.dcent/backups/`` + (when present) the DCENT_OS source build
    ``output/`` dirs for artifacts matching the given board family."""
    candidates: list[Path] = []
    search_roots = [Path(os.path.expanduser("~/.dcent/backups"))]
    source_root = _dcentos_source_root()
    if source_root is not None:
        search_roots += [
            source_root / "output",
            source_root / "buildroot" / "output" / "images",
        ]
    # Family token used in artifact filenames.
    family_keys = {family.lower(), family.replace("-", "_").lower()}
    for root in search_roots:
        if not root.exists() or not root.is_dir():
            continue
        try:
            for entry in root.rglob("*"):
                if not entry.is_file():
                    continue
                name = entry.name.lower()
                if any(key in name for key in family_keys):
                    if entry.suffix in (".tar", ".gz", ".tgz", ".img", ".bin"):
                        candidates.append(entry)
        except Exception:  # noqa: BLE001
            continue
    return sorted(set(candidates))


class RevertToStockWizard(ModalScreen[Optional[ToolResult]]):
    """Revert-to-stock persona orchestrator with typed acknowledgment."""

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
        super().__init__(classes="revert-to-stock-wizard")
        self._step: str = _STEP_TARGET
        self._target_ip: Optional[str] = initial_target
        self._board_family: Optional[str] = None
        self._artifacts: list[Path] = []
        self._chosen_artifact: Optional[Path] = None
        self._acknowledgment_typed: bool = False
        self._final_result: Optional[ToolResult] = None
        # Widget refs.
        self._header: Static | None = None
        self._body: VerticalScroll | None = None
        self._log: RichLog | None = None
        self._footer: Static | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="revert-root", classes="revert-root"):
            self._header = Static(
                self._render_header(),
                classes="revert-header",
            )
            yield self._header
            self._body = VerticalScroll(
                id="revert-body",
                classes="revert-body",
            )
            yield self._body
            self._log = RichLog(
                id="revert-log",
                classes="revert-log",
                highlight=False,
                markup=True,
                wrap=True,
                max_lines=200,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="revert-footer",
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
            _STEP_FINGERPRINT: "Fingerprint",
            _STEP_ARTIFACT: "Pick artifact",
            _STEP_ACKNOWLEDGE: "Acknowledge",
            _STEP_CONFIRM: "Confirm",
            _STEP_EXECUTE: "Execute",
            _STEP_VERIFY: "Verify",
            _STEP_DONE: "Done",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold red]── REVERT TO STOCK ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold red]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_EXECUTE:
            return "[dim]running destructive script…[/dim]"
        if self._step == _STEP_VERIFY:
            return "[dim]checking reachability…[/dim]"
        if self._step == _STEP_DONE:
            return "Esc to close"
        return "Enter Next · Backspace Back · Esc Cancel"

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
        elif self._step == _STEP_FINGERPRINT:
            self._render_fingerprint_step()
        elif self._step == _STEP_ARTIFACT:
            self._render_artifact_step()
        elif self._step == _STEP_ACKNOWLEDGE:
            self._render_acknowledge_step()
        elif self._step == _STEP_CONFIRM:
            self._render_confirm_step()
        elif self._step == _STEP_DONE:
            self._render_done_step()

    # ------------------------------------------------------------------
    # Step 1 — target
    # ------------------------------------------------------------------

    def _render_target_step(self) -> None:
        assert self._body is not None
        # IP-context carry (V1-D X-9): a valid cursor-prefilled IP skips
        # the redundant Enter and advances to the (read-only) fingerprint
        # step. The destructive gates downstream — typed `REVERT TO STOCK
        # <ip>` acknowledgment, the lab unit evidence-gap gate, and the
        # ProofLadderConfirm — are entirely unchanged; this only saves
        # the target keystroke, never an authorization.
        from .ssh_enabler_wizard import is_valid_ipv4

        prefilled = (self._target_ip or "").strip()
        if prefilled and is_valid_ipv4(prefilled):
            self._target_ip = prefilled
            self._body.mount(
                Static(
                    "[bold red]DESTRUCTIVE OPERATION[/]\n\n"
                    f"Target [bold]{prefilled}[/] carried from the device "
                    "cursor.\n[dim]fingerprinting… (Esc to cancel; the "
                    "typed acknowledgment + confirm gates are still "
                    "required)[/]",
                    classes="revert-help",
                )
            )
            self.call_after_refresh(self._auto_advance_from_target)
            return
        self._body.mount(
            Static(
                "[bold red]DESTRUCTIVE OPERATION[/]\n\n"
                "This wizard reverts a unit to stock Bitmain firmware. "
                "Existing data will be lost.\n\nEnter the miner IP:",
                classes="revert-help",
            )
        )
        self._body.mount(
            Input(
                value=self._target_ip or "",
                placeholder="e.g. 192.168.1.42",
                id="revert-target-ip",
            )
        )

    def _auto_advance_from_target(self) -> None:
        """Carry a cursor-prefilled IP into the read-only fingerprint
        step. Does NOT touch the typed-ack / lab unit / ProofLadderConfirm
        gates — those remain downstream and mandatory."""
        if self._step != _STEP_TARGET or not self._target_ip:
            return
        self._advance(_STEP_FINGERPRINT)
        self._run_fingerprint()

    @on(Input.Submitted, "#revert-target-ip")
    def _on_target_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        ip = (event.value or "").strip()
        if not ip:
            return
        self._target_ip = ip
        self._advance(_STEP_FINGERPRINT)
        self._run_fingerprint()

    # ------------------------------------------------------------------
    # Step 2 — fingerprint to board family
    # ------------------------------------------------------------------

    def _render_fingerprint_step(self) -> None:
        assert self._body is not None
        if self._board_family is None:
            self._body.mount(
                Static(
                    f"[dim]fingerprinting {self._target_ip}…[/]",
                    classes="revert-help",
                )
            )
        else:
            self._body.mount(
                Static(
                    f"Board family: [bold]{self._board_family}[/]\n\n"
                    f"Press Enter to continue.",
                    classes="revert-help",
                )
            )

    @work(exclusive=True)
    async def _run_fingerprint(self) -> None:
        self._log_line(f"[cyan]fingerprinting {self._target_ip}…[/]")
        try:
            from ..tools import run_tool
            result = await run_tool(
                "fingerprint",
                [self._target_ip] if self._target_ip else [],
                {},
                plan_only=False,
                on_log=self._log_line,
            )
            board_family = None
            try:
                for row in (result.rows or []):
                    board_family = (
                        row.get("board_family")
                        or row.get("family")
                        or row.get("board_target")
                    )
                    if board_family:
                        break
            except Exception:  # noqa: BLE001
                pass
            self._board_family = board_family or "unknown"
            self._log_line(
                f"[green]board_family = {self._board_family}[/]"
            )
        except KeyError:
            self._log_line("[yellow]fingerprint tool not registered[/]")
            self._board_family = "unknown"
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]fingerprint failed: {exc}[/]")
            self._board_family = "unknown"
        # Re-render so the step body shows the family.
        self._render_step()

    # ------------------------------------------------------------------
    # Step 3 — artifact picker
    # ------------------------------------------------------------------

    def _render_artifact_step(self) -> None:
        assert self._body is not None
        family = self._board_family or "unknown"
        if not self._artifacts:
            self._artifacts = _discover_artifacts(family)
        if not self._artifacts:
            self._body.mount(
                Static(
                    f"[yellow]No restore-verified artifacts found for "
                    f"family '{family}'.[/]\n\n"
                    f"Searched: ~/.dcent/backups/ and the DCENT_OS source build "
                    f"output/ (set DCENT_OS_SOURCE to a DCENT_OS checkout).\n"
                    f"Type a path manually:",
                    classes="revert-help",
                )
            )
            self._body.mount(
                Input(
                    value="",
                    placeholder="/path/to/restore-verified-artifact",
                    id="revert-artifact-manual",
                )
            )
            return
        lines = [
            f"[bold]{len(self._artifacts)} artifact(s) found for '{family}':[/]"
        ]
        for i, p in enumerate(self._artifacts[:10]):
            lines.append(f"  [{i}] {p}")
        if len(self._artifacts) > 10:
            lines.append(f"  ... ({len(self._artifacts) - 10} more)")
        lines.append(
            "\nType an index (0-N) or a full path, then press Enter."
        )
        self._body.mount(Static("\n".join(lines), classes="revert-help"))
        self._body.mount(
            Input(
                value="0" if self._artifacts else "",
                placeholder="index or path",
                id="revert-artifact-pick",
            )
        )

    @on(Input.Submitted, "#revert-artifact-pick")
    def _on_artifact_pick(self, event: Input.Submitted) -> None:
        event.stop()
        val = (event.value or "").strip()
        if not val:
            return
        # Try index first.
        try:
            idx = int(val)
            if 0 <= idx < len(self._artifacts):
                self._chosen_artifact = self._artifacts[idx]
        except ValueError:
            self._chosen_artifact = Path(val)
        if self._chosen_artifact is None or not self._chosen_artifact.exists():
            self._log_line(
                f"[red]artifact not found: {self._chosen_artifact}[/]"
            )
            return
        self._log_line(f"[green]chosen artifact: {self._chosen_artifact}[/]")
        self._advance(_STEP_ACKNOWLEDGE)

    @on(Input.Submitted, "#revert-artifact-manual")
    def _on_artifact_manual(self, event: Input.Submitted) -> None:
        event.stop()
        val = (event.value or "").strip()
        if not val:
            return
        self._chosen_artifact = Path(val)
        if not self._chosen_artifact.exists():
            self._log_line(f"[red]path does not exist: {val}[/]")
            return
        self._advance(_STEP_ACKNOWLEDGE)

    # ------------------------------------------------------------------
    # Step 4 — typed acknowledgment phrase
    # ------------------------------------------------------------------

    def _render_acknowledge_step(self) -> None:
        assert self._body is not None
        phrase = _acknowledgment_phrase(self._target_ip or "<ip>")
        self._body.mount(
            Static(
                f"[bold red]REQUIRED ACKNOWLEDGMENT[/]\n\n"
                f"Type the following phrase EXACTLY (case-sensitive):\n\n"
                f"  [bold]{phrase}[/]\n\n"
                f"Anything else cancels the operation.",
                classes="revert-help",
            )
        )
        self._body.mount(
            Input(
                value="",
                placeholder=phrase,
                id="revert-ack-phrase",
            )
        )

    @on(Input.Submitted, "#revert-ack-phrase")
    def _on_ack_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        typed = (event.value or "").strip()
        expected = _acknowledgment_phrase(self._target_ip or "<ip>")
        if typed != expected:
            self._log_line(
                "[red]acknowledgment phrase does NOT match. Operation aborted.[/]"
            )
            self._final_result = ToolResult(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary="operator did not type the exact acknowledgment phrase",
                targets=[self._target_ip] if self._target_ip else [],
            )
            self._advance(_STEP_DONE)
            return
        self._acknowledgment_typed = True
        self._log_line("[green]✓ acknowledgment phrase matches[/]")
        self._advance(_STEP_CONFIRM)

    # ------------------------------------------------------------------
    # Step 5 — ProofLadderConfirm gate
    # ------------------------------------------------------------------

    def _render_confirm_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                f"[bold]About to revert to stock:[/]\n"
                f"  target:        {self._target_ip}\n"
                f"  board_family:  {self._board_family}\n"
                f"  artifact:      {self._chosen_artifact}\n\n"
                f"Press [bold]Enter[/] to open the ProofLadderConfirm gate.",
                classes="revert-help",
            )
        )

    def action_advance(self) -> None:
        if self._step != _STEP_CONFIRM:
            # On FINGERPRINT step, advance if family is known.
            if self._step == _STEP_FINGERPRINT and self._board_family:
                self._advance(_STEP_ARTIFACT)
            return
        if not self._acknowledgment_typed:
            self._log_line("[red]cannot proceed without acknowledgment[/]")
            return
        # Build a synthetic ToolSpec for the confirm gate.
        spec = ToolSpec(
            name="revert-to-stock",
            title=f"Revert {self._target_ip} to stock",
            risk="destructive",
            requires_target=True,
            supports_bulk=False,
            has_plan_mode=False,
            description=(
                "Run the per-family revert_to_stock_*.sh script with "
                "operator-acknowledged data loss."
            ),
        )
        targets = [self._target_ip] if self._target_ip else []
        args = {
            "board_family": self._board_family,
            "artifact": str(self._chosen_artifact),
        }
        confirm = ProofLadderConfirm(spec, targets, args)
        self.app.push_screen(confirm, self._after_confirm)

    def _after_confirm(self, result: Optional[ToolResult]) -> None:
        if result is None or not result.ok:
            self._log_line(
                "[yellow]operator cancelled at confirm gate; not running script[/]"
            )
            self._final_result = result or ToolResult(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary="cancelled at ProofLadderConfirm",
                targets=[self._target_ip] if self._target_ip else [],
            )
            self._advance(_STEP_DONE)
            return
        self._advance(_STEP_EXECUTE)
        self._run_revert_script()

    # ------------------------------------------------------------------
    # Step 6 — execute revert script
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_revert_script(self) -> None:
        family = self._board_family or "unknown"
        rel = _REVERT_SCRIPTS.get(family)
        if rel is None:
            self._log_line(
                f"[red]no revert_to_stock script known for family '{family}'[/]"
            )
            self._final_result = ToolResult(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary=f"no script for family {family}",
                targets=[self._target_ip] if self._target_ip else [],
            )
            self._advance(_STEP_DONE)
            return
        script = _resolve_revert_script(rel)
        if script is None:
            self._log_line(
                "[yellow]The per-family revert_to_stock scripts ship with the "
                "DCENT_OS firmware source, not this toolbox. Set "
                "DCENT_OS_SOURCE to a DCENT_OS checkout to enable this step.[/]"
            )
            self._final_result = ToolResult(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary=(
                    "DCENT_OS source tree not available; cannot resolve "
                    f"revert script {rel}"
                ),
                targets=[self._target_ip] if self._target_ip else [],
            )
            self._advance(_STEP_DONE)
            return
        argv = [
            "bash", str(script),
            "--target", str(self._target_ip),
            "--artifact", str(self._chosen_artifact),
            "--operator-acknowledged-data-loss",
        ]
        self._log_line(f"[cyan]$ {' '.join(argv)}[/]")
        rc = -1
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
            rc = proc.returncode if proc.returncode is not None else -1
        except FileNotFoundError:
            self._log_line(f"[yellow](script not found at {script})[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red](crashed: {exc})[/]")
        self._log_line(f"[dim](revert script exit={rc})[/]")
        # Move to verify regardless.
        self._advance(_STEP_VERIFY)
        await asyncio.sleep(0.01)
        await self._run_verify_reachable(rc)

    async def _run_verify_reachable(self, revert_rc: int) -> None:
        """Best-effort ICMP/TCP ping to confirm post-revert reachability."""
        self._log_line(
            f"[cyan]checking {self._target_ip} reachability post-revert…[/]"
        )
        reachable = False
        try:
            from ...utils.network import check_port
            reachable = await asyncio.wait_for(
                check_port(self._target_ip, 22, timeout=5.0),  # type: ignore
                timeout=10.0,
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[dim]port check skipped: {exc}[/]")
        if reachable:
            self._log_line("[green]✓ miner reachable on port 22[/]")
        else:
            self._log_line(
                "[yellow]not reachable yet — typical right after revert[/]"
            )
        self._final_result = ToolResult(
            ok=(revert_rc == 0),
            proof_ladder_state=(
                "completed" if revert_rc == 0 else "failed"
            ),
            proof_scope="execution_attempted_only",
            summary=(
                f"revert script exit={revert_rc}; post-revert "
                f"reachable={reachable}"
            ),
            targets=[self._target_ip] if self._target_ip else [],
        )
        self._advance(_STEP_DONE)

    # ------------------------------------------------------------------
    # Step 7 — done
    # ------------------------------------------------------------------

    def _render_done_step(self) -> None:
        assert self._body is not None
        r = self._final_result
        if r is None:
            verdict = "[yellow]Revert finished with no result.[/]"
        elif r.ok:
            verdict = (
                "[bold green]✓ Revert completed[/]\n"
                f"  state:     {r.proof_ladder_state}\n"
                f"  summary:   {r.summary or '(no summary)'}"
            )
        else:
            verdict = (
                "[bold red]✗ Revert did not complete cleanly[/]\n"
                f"  state:     {r.proof_ladder_state}\n"
                f"  summary:   {r.summary or '(no summary)'}\n"
                f"  error:     {r.error or '(no error)'}"
            )
        self._body.mount(Static(verdict, classes="revert-help"))

    # ------------------------------------------------------------------
    # Generic actions
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        # Once the operator has typed the ack, only Esc unwinds.
        if self._step in (_STEP_CONFIRM, _STEP_EXECUTE, _STEP_VERIFY, _STEP_DONE):
            return
        idx = _STEPS.index(self._step) if self._step in _STEPS else 0
        if idx <= 0:
            return
        self._advance(_STEPS[idx - 1])

    def action_cancel(self) -> None:
        self.dismiss(self._final_result)

    def _advance(self, to: str) -> None:
        self._step = to
        self._render_step()

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def step(self) -> str:
        return self._step

    @property
    def board_family(self) -> Optional[str]:
        return self._board_family

    @property
    def acknowledgment_typed(self) -> bool:
        return self._acknowledgment_typed

    @property
    def chosen_artifact(self) -> Optional[Path]:
        return self._chosen_artifact


__all__ = [
    "RevertToStockWizard",
    "_acknowledgment_phrase",
    "_discover_artifacts",
    "_REVERT_SCRIPTS",
    "_STEP_TARGET",
    "_STEP_FINGERPRINT",
    "_STEP_ARTIFACT",
    "_STEP_ACKNOWLEDGE",
    "_STEP_CONFIRM",
    "_STEP_EXECUTE",
    "_STEP_VERIFY",
    "_STEP_DONE",
]
