# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ReSessionWizard — orchestrate a reverse-engineering corpus capture.

Persona target: RE techs that want to capture every artifact they can
from a target unit in a single guided session.

Steps:

1. Pick target IP.
2. Fingerprint (read-only).
3. Extract BMU — operator provides a firmware bundle path, OR (when the
   bridge supports it) we SSH-pull the live container off the target.
4. Unpack analyze.
5. Read + XXTEA-decrypt every hashboard EEPROM.
6. Save full corpus to ``~/.dcent/re_corpus/<host>-<timestamp>/`` with
   a ``manifest.json`` mapping all collected artifacts.

The wizard is entirely read-only with respect to the target miner — it
never writes to NAND/eMMC, never reflashes, never tweaks voltage. The
only writes are to the local filesystem under
``~/.dcent/re_corpus/``.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, RichLog, Static

from ..tools import ToolResult


_STEP_TARGET = "target"
_STEP_FINGERPRINT = "fingerprint"
_STEP_EXTRACT_BMU = "extract_bmu"
_STEP_UNPACK = "unpack"
_STEP_EEPROM = "eeprom"
_STEP_SAVE = "save"
_STEP_DONE = "done"

_STEPS = (
    _STEP_TARGET,
    _STEP_FINGERPRINT,
    _STEP_EXTRACT_BMU,
    _STEP_UNPACK,
    _STEP_EEPROM,
    _STEP_SAVE,
    _STEP_DONE,
)


def _default_corpus_root() -> Path:
    return Path(os.path.expanduser("~/.dcent/re_corpus"))


def _session_dirname(host: str, when: Optional[datetime] = None) -> str:
    if when is None:
        when = datetime.now(timezone.utc)
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    safe_host = host.replace(":", "_").replace("/", "_")
    return f"{safe_host}-{stamp}"


class ReSessionWizard(ModalScreen[Optional[ToolResult]]):
    """Reverse-engineering corpus orchestrator."""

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
        corpus_root: Optional[Path] = None,
    ) -> None:
        super().__init__(classes="re-session-wizard")
        self._step: str = _STEP_TARGET
        self._target_ip: Optional[str] = initial_target
        self._firmware_bundle_path: Optional[Path] = None
        self._fingerprint_result: Optional[ToolResult] = None
        self._extract_result: Optional[ToolResult] = None
        self._unpack_result: Optional[ToolResult] = None
        self._eeprom_result: Optional[ToolResult] = None
        self._corpus_root: Path = corpus_root or _default_corpus_root()
        self._session_dir: Optional[Path] = None
        self._manifest: dict[str, Any] = {}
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
        with Vertical(id="re-session-root", classes="re-session-root"):
            self._header = Static(
                self._render_header(),
                classes="re-session-header",
            )
            yield self._header
            self._body = VerticalScroll(
                id="re-session-body",
                classes="re-session-body",
            )
            yield self._body
            self._log = RichLog(
                id="re-session-log",
                classes="re-session-log",
                highlight=False,
                markup=True,
                wrap=True,
                max_lines=300,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="re-session-footer",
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
            _STEP_EXTRACT_BMU: "Extract BMU",
            _STEP_UNPACK: "Unpack/analyze",
            _STEP_EEPROM: "EEPROM (XXTEA)",
            _STEP_SAVE: "Save corpus",
            _STEP_DONE: "Done",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold magenta]── RE SESSION ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold magenta]"
        )

    def _render_footer(self) -> str:
        if self._step in (_STEP_FINGERPRINT, _STEP_EXTRACT_BMU, _STEP_UNPACK,
                          _STEP_EEPROM, _STEP_SAVE):
            return "[dim]running…[/dim]"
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
        elif self._step == _STEP_EXTRACT_BMU:
            self._render_extract_bmu_step()
        elif self._step == _STEP_DONE:
            self._render_done_step()

    # ------------------------------------------------------------------
    # Step 1 — target
    # ------------------------------------------------------------------

    def _render_target_step(self) -> None:
        assert self._body is not None
        # IP-context carry (V1-D X-9): a valid cursor-prefilled IP skips
        # the redundant Enter. This wizard is read-only end-to-end, so
        # carrying straight into fingerprint changes nothing but the
        # keystroke. Mirrors the ssh_enabler positive model.
        from .ssh_enabler_wizard import is_valid_ipv4

        prefilled = (self._target_ip or "").strip()
        if prefilled and is_valid_ipv4(prefilled):
            self._target_ip = prefilled
            self._body.mount(
                Static(
                    "[bold]Reverse-engineering corpus[/] (read-only)\n\n"
                    "Corpus root: " + str(self._corpus_root) + "\n\n"
                    f"Target [bold]{prefilled}[/] carried from the device "
                    "cursor — [dim]fingerprinting… (Esc to cancel)[/]",
                    classes="re-session-help",
                )
            )
            self.call_after_refresh(self._auto_advance_from_target)
            return
        self._body.mount(
            Static(
                "[bold]Reverse-engineering corpus[/]: read-only capture of "
                "fingerprint + BMU + EEPROMs into a single session dir.\n\n"
                "Corpus root: " + str(self._corpus_root) + "\n\n"
                "Enter the miner IP:",
                classes="re-session-help",
            )
        )
        self._body.mount(
            Input(
                value=self._target_ip or "",
                placeholder="e.g. 192.168.1.42",
                id="re-target-ip",
            )
        )

    def _auto_advance_from_target(self) -> None:
        """Carry a cursor-prefilled IP straight into fingerprint
        (read-only wizard — no gates affected)."""
        if self._step != _STEP_TARGET or not self._target_ip:
            return
        self._advance(_STEP_FINGERPRINT)
        self._run_fingerprint()

    @on(Input.Submitted, "#re-target-ip")
    def _on_target_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        ip = (event.value or "").strip()
        if not ip:
            return
        self._target_ip = ip
        self._advance(_STEP_FINGERPRINT)
        self._run_fingerprint()

    # ------------------------------------------------------------------
    # Step 2 — fingerprint
    # ------------------------------------------------------------------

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
            self._fingerprint_result = result
            self._log_line(
                f"[green]fingerprint done: {result.proof_ladder_state}[/]"
            )
        except KeyError:
            self._log_line("[yellow]fingerprint tool not registered[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]fingerprint failed: {exc}[/]")
        self._advance(_STEP_EXTRACT_BMU)

    # ------------------------------------------------------------------
    # Step 3 — extract BMU
    # ------------------------------------------------------------------

    def _render_extract_bmu_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                "Optionally provide a local firmware bundle path "
                "(e.g. a .bmu / .tar.gz). Leave blank to attempt an SSH "
                "pull from the target (best-effort).",
                classes="re-session-help",
            )
        )
        self._body.mount(
            Input(
                value="",
                placeholder="/path/to/firmware-bundle (blank → SSH pull)",
                id="re-bmu-path",
            )
        )

    @on(Input.Submitted, "#re-bmu-path")
    def _on_bmu_path(self, event: Input.Submitted) -> None:
        event.stop()
        val = (event.value or "").strip()
        if val:
            self._firmware_bundle_path = Path(val)
            if not self._firmware_bundle_path.exists():
                self._log_line(
                    f"[red]path does not exist: {val}[/] — will try SSH pull"
                )
                self._firmware_bundle_path = None
        self._run_extract_bmu()

    @work(exclusive=True)
    async def _run_extract_bmu(self) -> None:
        path = self._firmware_bundle_path
        if path is None:
            self._log_line("[cyan]attempting SSH pull of BMU container…[/]")
        else:
            self._log_line(f"[cyan]parsing local BMU at {path}…[/]")
        try:
            from ..tools import run_tool
            args: dict[str, Any] = {}
            if path is not None:
                args["path"] = str(path)
            result = await run_tool(
                "extract-bmu",
                [self._target_ip] if self._target_ip else [],
                args,
                plan_only=False,
                on_log=self._log_line,
            )
            self._extract_result = result
            self._log_line(
                f"[green]extract-bmu done: {result.proof_ladder_state}[/]"
            )
        except KeyError:
            self._log_line("[yellow]extract-bmu not registered[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]extract-bmu failed: {exc}[/]")
        self._advance(_STEP_UNPACK)
        # Chain the remaining steps as plain awaits — all are non-@work
        # coroutines that run sequentially inside this worker's task.
        await self._run_unpack()

    # ------------------------------------------------------------------
    # Step 4 — unpack/analyze
    # ------------------------------------------------------------------

    async def _run_unpack(self) -> None:
        self._log_line("[cyan]running unpack analyze…[/]")
        try:
            from ..tools import run_tool
            args: dict[str, Any] = {}
            if self._firmware_bundle_path is not None:
                args["path"] = str(self._firmware_bundle_path)
            result = await run_tool(
                "unpack-analyze",
                [],
                args,
                plan_only=False,
                on_log=self._log_line,
            )
            self._unpack_result = result
            self._log_line(
                f"[green]unpack done: {result.proof_ladder_state}[/]"
            )
        except KeyError:
            self._log_line("[yellow]unpack-analyze not registered[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]unpack failed: {exc}[/]")
        self._advance(_STEP_EEPROM)
        await self._run_eeprom()

    # ------------------------------------------------------------------
    # Step 5 — XXTEA-decrypted EEPROM read
    # ------------------------------------------------------------------

    async def _run_eeprom(self) -> None:
        self._log_line("[cyan]reading + XXTEA-decrypting hashboard EEPROMs…[/]")
        try:
            from ..tools import run_tool
            result = await run_tool(
                "eeprom",
                [self._target_ip] if self._target_ip else [],
                {},
                plan_only=False,
                on_log=self._log_line,
            )
            self._eeprom_result = result
            self._log_line(
                f"[green]eeprom done: {result.proof_ladder_state}[/]"
            )
        except KeyError:
            self._log_line("[yellow]eeprom tool not registered[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]eeprom failed: {exc}[/]")
        self._advance(_STEP_SAVE)
        await self._run_save()

    # ------------------------------------------------------------------
    # Step 6 — save corpus + manifest
    # ------------------------------------------------------------------

    async def _run_save(self) -> None:
        host = self._target_ip or "unknown"
        session_name = _session_dirname(host)
        self._session_dir = self._corpus_root / session_name
        try:
            self._session_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]cannot create corpus dir: {exc}[/]")
            self._final_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=f"corpus dir create failed: {exc}",
                error=str(exc),
                targets=[self._target_ip] if self._target_ip else [],
            )
            self._advance(_STEP_DONE)
            return
        # Build manifest.
        def _result_summary(r: Optional[ToolResult]) -> dict[str, Any]:
            if r is None:
                return {"present": False}
            return {
                "present": True,
                "ok": r.ok,
                "proof_ladder_state": r.proof_ladder_state,
                "proof_scope": r.proof_scope,
                "summary": r.summary,
                "rows_count": len(r.rows or []),
                "raw_output_bytes": len(r.raw_output or ""),
            }
        self._manifest = {
            "target": self._target_ip,
            "session_dir": str(self._session_dir),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "firmware_bundle_path": (
                str(self._firmware_bundle_path)
                if self._firmware_bundle_path
                else None
            ),
            "fingerprint": _result_summary(self._fingerprint_result),
            "extract_bmu": _result_summary(self._extract_result),
            "unpack": _result_summary(self._unpack_result),
            "eeprom": _result_summary(self._eeprom_result),
        }
        # Dump manifest.
        manifest_path = self._session_dir / "manifest.json"
        try:
            with manifest_path.open("w", encoding="utf-8") as fh:
                json.dump(self._manifest, fh, indent=2, default=str)
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]manifest write failed: {exc}[/]")
        # Dump individual raw outputs.
        for label, result in (
            ("fingerprint.txt", self._fingerprint_result),
            ("extract_bmu.txt", self._extract_result),
            ("unpack.txt", self._unpack_result),
            ("eeprom.txt", self._eeprom_result),
        ):
            if result is None:
                continue
            try:
                (self._session_dir / label).write_text(
                    result.raw_output or "",
                    encoding="utf-8",
                )
            except Exception as exc:  # noqa: BLE001
                self._log_line(f"[red]write {label} failed: {exc}[/]")
        self._log_line(f"[green]corpus saved at {self._session_dir}[/]")
        self._final_result = ToolResult(
            ok=True,
            proof_ladder_state="local_artifact_only",
            proof_scope="not_target_contacted",
            summary=f"RE corpus saved at {self._session_dir}",
            rows=[
                {"step": k, **v} for k, v in self._manifest.items()
                if isinstance(v, dict)
            ],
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
            verdict = "[yellow]RE session finished with no final result.[/]"
        elif r.ok:
            verdict = (
                "[bold green]✓ RE corpus captured[/]\n"
                f"  session_dir: {self._session_dir}\n"
                f"  proof_state: {r.proof_ladder_state}\n"
                f"  summary:     {r.summary or '(no summary)'}\n"
                f"  manifest:    {self._session_dir}/manifest.json"
                if self._session_dir
                else f"  summary:     {r.summary or '(no summary)'}"
            )
        else:
            verdict = (
                "[bold red]✗ RE session failed[/]\n"
                f"  summary:     {r.summary or '(no summary)'}\n"
                f"  error:       {r.error or '(no error)'}"
            )
        self._body.mount(Static(verdict, classes="re-session-help"))

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_advance(self) -> None:
        # Most transitions are auto-driven by worker completion; this
        # is a no-op shortcut for the target step.
        return

    def action_back(self) -> None:
        # Once the worker chain has started, only Esc unwinds.
        return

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
    def session_dir(self) -> Optional[Path]:
        return self._session_dir

    @property
    def manifest(self) -> dict[str, Any]:
        return dict(self._manifest)


__all__ = [
    "ReSessionWizard",
    "_default_corpus_root",
    "_session_dirname",
    "_STEP_TARGET",
    "_STEP_FINGERPRINT",
    "_STEP_EXTRACT_BMU",
    "_STEP_UNPACK",
    "_STEP_EEPROM",
    "_STEP_SAVE",
    "_STEP_DONE",
]
