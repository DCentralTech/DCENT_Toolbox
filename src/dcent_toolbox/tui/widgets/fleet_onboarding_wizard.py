# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetOnboardingWizard — discover, unlock, harden, save a fleet in one flow.

Persona target: fleet operators bringing a batch of new units online.

Steps:

1. Discover neighbour-first (ARP/UDP, optional CIDR as port-80 presence
   fallback). Never a 6-port /24 identify.
2. Show table of discovered miners with firmware + fingerprint hints.
3. Multi-select which miners to onboard (Space to toggle, A to select-all).
4. Bulk unlock (parallel; uses ``unlock`` ToolSpec via the registry, or
   ``SshEnablerWizard`` sub-modal if available).
5. Bulk harden (uses ``harden`` ToolSpec via the registry).
6. Save fleet config to ``~/.dcent/fleet.toml``.

Dismiss value: final summary :class:`ToolResult` or ``None`` on cancel.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, RichLog, Static

from ..tools import ToolResult


_STEP_CIDR = "cidr"
_STEP_DISCOVER = "discover"
_STEP_PICK = "pick"
_STEP_UNLOCK = "unlock"
_STEP_HARDEN = "harden"
_STEP_SAVE = "save"
_STEP_DONE = "done"

_STEPS = (
    _STEP_CIDR,
    _STEP_DISCOVER,
    _STEP_PICK,
    _STEP_UNLOCK,
    _STEP_HARDEN,
    _STEP_SAVE,
    _STEP_DONE,
)


def _default_fleet_config_path() -> Path:
    return Path(os.path.expanduser("~/.dcent/fleet.toml"))


class FleetOnboardingWizard(ModalScreen[Optional[ToolResult]]):
    """Fleet-onboarding persona orchestrator."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
        Binding("space", "toggle_pick", "Toggle pick", show=False),
        Binding("a", "select_all", "All", show=False),
    ]

    DEFAULT_CSS = ""

    def __init__(
        self,
        *,
        initial_cidr: Optional[str] = None,
        fleet_config_path: Optional[Path] = None,
    ) -> None:
        super().__init__(classes="fleet-onboarding-wizard")
        self._step: str = _STEP_CIDR
        self._cidr: str = initial_cidr or ""
        self._discovered: list[dict[str, Any]] = []
        # Set of selected IPs.
        self._selected_ips: set[str] = set()
        self._fleet_config_path: Path = (
            fleet_config_path or _default_fleet_config_path()
        )
        self._final_result: Optional[ToolResult] = None
        # Widget refs.
        self._header: Static | None = None
        self._body: VerticalScroll | None = None
        self._log: RichLog | None = None
        self._footer: Static | None = None
        self._table: DataTable | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="fleet-onboard-root", classes="fleet-onboard-root"):
            self._header = Static(
                self._render_header(),
                classes="fleet-onboard-header",
            )
            yield self._header
            self._body = VerticalScroll(
                id="fleet-onboard-body",
                classes="fleet-onboard-body",
            )
            yield self._body
            self._log = RichLog(
                id="fleet-onboard-log",
                classes="fleet-onboard-log",
                highlight=False,
                markup=True,
                wrap=True,
                max_lines=300,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="fleet-onboard-footer",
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
            _STEP_CIDR: "CIDR",
            _STEP_DISCOVER: "Discover",
            _STEP_PICK: "Pick miners",
            _STEP_UNLOCK: "Unlock",
            _STEP_HARDEN: "Harden",
            _STEP_SAVE: "Save fleet",
            _STEP_DONE: "Done",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold cyan]── FLEET ONBOARDING ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold cyan]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_CIDR:
            return "Enter Next · Esc Cancel"
        if self._step == _STEP_DISCOVER:
            return "[dim]Scanning…[/dim]"
        if self._step == _STEP_PICK:
            return "Space toggle · A select-all · Enter Next · Esc Cancel"
        if self._step in (_STEP_UNLOCK, _STEP_HARDEN, _STEP_SAVE):
            return "[dim]running…[/dim]"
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
        if self._step == _STEP_CIDR:
            self._render_cidr_step()
        elif self._step == _STEP_PICK:
            self._render_pick_step()
        elif self._step == _STEP_DONE:
            self._render_done_step()

    # ------------------------------------------------------------------
    # Step 1 — CIDR input
    # ------------------------------------------------------------------

    def _render_cidr_step(self) -> None:
        if self._body is None:
            return
        self._body.mount(
            Static(
                "[bold]Fleet onboarding[/]: discover → unlock → harden → save.\n\n"
                "Leave blank for neighbour-first (ARP/UDP). Optional CIDR is a "
                "port-80 presence fallback, not a 6-port identify sweep.",
                classes="fleet-onboard-help",
            )
        )
        self._body.mount(
            Input(
                value=self._cidr,
                placeholder="(empty = neighbours)",
                id="fleet-onboard-cidr",
            )
        )

    @on(Input.Submitted, "#fleet-onboard-cidr")
    def _on_cidr_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._cidr = (event.value or "").strip()
        self._advance(_STEP_DISCOVER)
        self._run_discovery()

    # ------------------------------------------------------------------
    # Step 2 — discovery
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_discovery(self) -> None:
        self._log_line(
            "[cyan]neighbour-first: ARP/UDP, then presence-probe responders only…[/]"
        )
        try:
            from ...core.fleet_discovery import enrich_fleet_row
            from ...core.lan_discovery import neighbour_first_identify
            from ...utils.network import local_default_cidr

            miners, found = await neighbour_first_identify(
                fallback_cidr=self._cidr or local_default_cidr(),
                timeout=1.0,
            )
            self._discovered = []
            for m in miners or []:
                ip = getattr(m, "ip", str(m))
                model = getattr(m, "model", "") or ""
                firmware = str(
                    getattr(getattr(m, "firmware_type", None), "value", "")
                    or getattr(m, "firmware", "")
                    or ""
                )
                row = enrich_fleet_row(ip, model=model, firmware=firmware)
                row["name"] = getattr(m, "name", "")
                self._discovered.append(row)
            self._log_line(
                f"[dim]{found.reason}[/]"
            )
            self._log_line(
                f"[green]discovered {len(self._discovered)} miner(s)[/]"
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]scan failed: {exc}[/]")
            self._discovered = []
        self._advance(_STEP_PICK)

    # ------------------------------------------------------------------
    # Step 3 — pick miners (multi-select)
    # ------------------------------------------------------------------

    def _render_pick_step(self) -> None:
        if self._body is None:
            return
        if not self._discovered:
            self._body.mount(
                Static(
                    "[yellow]No miners discovered.[/] Press Backspace to retry.",
                    classes="fleet-onboard-help",
                )
            )
            return
        self._body.mount(
            Static(
                f"[bold]{len(self._discovered)} miners found.[/] "
                "Space toggle · A select all · Enter Next.",
                classes="fleet-onboard-help",
            )
        )
        table = DataTable(
            id="fleet-onboard-pick-table",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
        )
        table.add_columns("✓", "IP", "Firmware", "Model")
        for d in self._discovered:
            ip = d.get("ip", "?")
            sel = "✓" if ip in self._selected_ips else " "
            table.add_row(sel, ip, d.get("firmware", ""), d.get("model", ""))
        self._table = table
        self._body.mount(table)

    def action_toggle_pick(self) -> None:
        if self._step != _STEP_PICK or self._table is None:
            return
        try:
            row = int(self._table.cursor_row)
        except Exception:  # noqa: BLE001
            return
        if not (0 <= row < len(self._discovered)):
            return
        ip = self._discovered[row].get("ip")
        if ip is None:
            return
        if ip in self._selected_ips:
            self._selected_ips.discard(ip)
        else:
            self._selected_ips.add(ip)
        self._refresh_pick_table()

    def action_select_all(self) -> None:
        if self._step != _STEP_PICK:
            return
        if self._selected_ips == {d.get("ip") for d in self._discovered}:
            self._selected_ips.clear()
        else:
            self._selected_ips = {
                d.get("ip") for d in self._discovered if d.get("ip")
            }
        self._refresh_pick_table()

    def _refresh_pick_table(self) -> None:
        if self._table is None:
            return
        from textual.coordinate import Coordinate
        for idx, d in enumerate(self._discovered):
            ip = d.get("ip")
            mark = "✓" if ip in self._selected_ips else " "
            try:
                self._table.update_cell_at(Coordinate(idx, 0), mark)
            except Exception:  # noqa: BLE001
                continue

    # ------------------------------------------------------------------
    # Step 4-6 — bulk unlock, harden, save
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_unlock(self) -> None:
        targets = sorted(self._selected_ips)
        if not targets:
            self._log_line("[yellow]no targets selected; skipping unlock[/]")
            self._advance(_STEP_HARDEN)
            await asyncio.sleep(0.01)
            self._run_harden()
            return
        self._log_line(f"[cyan]bulk unlocking {len(targets)} miner(s)…[/]")
        try:
            from ..tools import run_tool
            # Step-3's multi-select confirm is the operator authorization,
            # so forward yes=True. The unlock wrapper still routes it
            # through the CLI --yes/confirmation_required gate (it reads
            # args["yes"]); without it the gate fail-closes and the step
            # is a silent no-op.
            result = await run_tool(
                "unlock",
                targets,
                {"yes": True},
                plan_only=False,
                on_log=self._log_line,
            )
            self._log_line(f"[dim]unlock done: {result.proof_ladder_state}[/]")
        except KeyError:
            self._log_line("[yellow]'unlock' not registered — CLI fallback[/]")
            await self._cli_fallback(["dcent", "unlock", *targets])
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]unlock failed: {exc}[/]")
        self._advance(_STEP_HARDEN)
        await asyncio.sleep(0.01)
        self._run_harden()

    @work(exclusive=True)
    async def _run_harden(self) -> None:
        targets = sorted(self._selected_ips)
        if not targets:
            self._advance(_STEP_SAVE)
            self._run_save()
            return
        self._log_line(f"[cyan]bulk hardening {len(targets)} miner(s)…[/]")
        try:
            from ..tools import run_tool
            # Forward yes=True (Step-3's multi-select confirm is the
            # operator authorization). The harden wrapper still enforces
            # the --yes/confirmation_required write gate via args["yes"];
            # without it harden returns confirmation_required and the step
            # is a silent no-op.
            result = await run_tool(
                "harden",
                targets,
                {"yes": True},
                plan_only=False,
                on_log=self._log_line,
            )
            self._log_line(f"[dim]harden done: {result.proof_ladder_state}[/]")
        except KeyError:
            self._log_line("[yellow]'harden' not registered — CLI fallback[/]")
            await self._cli_fallback(["dcent", "harden", *targets])
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]harden failed: {exc}[/]")
        self._advance(_STEP_SAVE)
        await asyncio.sleep(0.01)
        self._run_save()

    @work(exclusive=True)
    async def _run_save(self) -> None:
        self._log_line(
            f"[cyan]saving fleet config to {self._fleet_config_path}…[/]"
        )
        try:
            path = self._fleet_config_path
            path.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# DCENT fleet config (auto-generated)\n"]
            for d in self._discovered:
                ip = d.get("ip")
                if ip not in self._selected_ips:
                    continue
                lines.append("\n[[miner]]\n")
                lines.append(f'ip = "{ip}"\n')
                fw = d.get("firmware", "")
                if fw:
                    lines.append(f'firmware = "{fw}"\n')
                model = d.get("model", "")
                if model:
                    lines.append(f'model = "{model}"\n')
            with path.open("w", encoding="utf-8") as fh:
                fh.writelines(lines)
            self._log_line(f"[green]saved {len(self._selected_ips)} miner(s)[/]")
            self._final_result = ToolResult(
                ok=True,
                proof_ladder_state="local_artifact_only",
                proof_scope="not_target_contacted",
                summary=(
                    f"onboarded {len(self._selected_ips)} miners; "
                    f"config at {path}"
                ),
                targets=sorted(self._selected_ips),
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]save failed: {exc}[/]")
            self._final_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="not_target_contacted",
                summary=f"fleet config save failed: {exc}",
                error=str(exc),
                targets=sorted(self._selected_ips),
            )
        self._advance(_STEP_DONE)

    async def _cli_fallback(self, argv: list[str]) -> None:
        self._log_line(f"[dim]$ {' '.join(argv)}[/]")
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
        except FileNotFoundError:
            self._log_line("[yellow](dcent CLI not on PATH)[/]")
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red](crashed: {exc})[/]")

    # ------------------------------------------------------------------
    # Step 7 — done
    # ------------------------------------------------------------------

    def _render_done_step(self) -> None:
        if self._body is None:
            return
        r = self._final_result
        if r is None:
            verdict = "[yellow]Fleet onboarding finished with no result.[/]"
        elif r.ok:
            verdict = (
                "[bold green]✓ Fleet onboarded[/]\n"
                f"  miners:    {len(r.targets)}\n"
                f"  config:    {self._fleet_config_path}\n"
                f"  state:     {r.proof_ladder_state}\n"
                f"  summary:   {r.summary or '(no summary)'}"
            )
        else:
            verdict = (
                "[bold red]✗ Fleet onboarding failed[/]\n"
                f"  summary:   {r.summary or '(no summary)'}\n"
                f"  error:     {r.error or '(no error)'}"
            )
        self._body.mount(Static(verdict, classes="fleet-onboard-help"))

    # ------------------------------------------------------------------
    # Generic actions
    # ------------------------------------------------------------------

    def action_advance(self) -> None:
        if self._step == _STEP_PICK:
            if not self._selected_ips:
                self._log_line("[yellow]select at least one miner first[/]")
                return
            self._advance(_STEP_UNLOCK)
            self._run_unlock()

    def action_back(self) -> None:
        if self._step == _STEP_PICK:
            self._advance(_STEP_CIDR)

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
    def selected_ips(self) -> set[str]:
        return set(self._selected_ips)

    @property
    def fleet_config_path(self) -> Path:
        return self._fleet_config_path


__all__ = [
    "FleetOnboardingWizard",
    "_STEP_CIDR",
    "_STEP_DISCOVER",
    "_STEP_PICK",
    "_STEP_UNLOCK",
    "_STEP_HARDEN",
    "_STEP_SAVE",
    "_STEP_DONE",
    "_default_fleet_config_path",
]
