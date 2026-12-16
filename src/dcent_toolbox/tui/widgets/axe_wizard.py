# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""AxeInstallWizard — multi-step modal for DCENT_axe install flow.

Six steps:

1. **Target type** — pick USB serial first-flash or OTA over network.
2. **Source picker** — port dropdown (USB path) or target picker
   (OTA path; filters the live device list to ``make=bitaxe`` and
   accepts manual IP entry).
3. **Firmware** — file-path entry for a DCENT_OS-for-ESP update/factory
   ``.bin`` with its companion manifest in the same directory. (No bundled
   catalog yet; a future wave can fold in a catalog browser.)
4. **Plan** — runs the relevant wrapper (``axe-flash-usb`` or
   ``axe-ota``) with ``plan_only=True`` and shows the captured plan +
   proof_ladder_state.
5. **Execute** — on authorise, runs for real, streams output line by
   line, and shows the final ToolResult.
6. **Verify** — for OTA only, surfaces the final reported version. For
   USB, surfaces the reminder that boot validation is a
   separate (power-cycle) step.

Dismiss value: the final :class:`ToolResult` from step 5, or ``None`` if
the user cancelled.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional, Sequence

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, RichLog, Select, Static

from dcent_toolbox.core.firmware_validator import candidate_dcentaxe_manifest_path

from ..tools import ToolResult, run_tool, stream_tool
from ..tools.wrappers.axe import discover_esp_ports

# Sentinel IP — flagged in the project docs as evidence-gap install target.
# SINGLE SOURCE: imported from confirm (the canonical owner) rather than
# re-declared. axe_wizard's copy gates a real miner-IP OTA push, so a
# stale local literal would silently re-open lab unit — this import makes
# that drift impossible. Re-exported below for back-compat.
from .confirm import EVIDENCE_GAP_TARGETS


_STEP_TARGET = "target"
_STEP_SOURCE = "source"
_STEP_FIRMWARE = "firmware"
_STEP_PLAN = "plan"
_STEP_EXECUTE = "execute"
_STEP_VERIFY = "verify"

_STEPS = (
    _STEP_TARGET,
    _STEP_SOURCE,
    _STEP_FIRMWARE,
    _STEP_PLAN,
    _STEP_EXECUTE,
    _STEP_VERIFY,
)


_MODE_USB = "usb"
_MODE_OTA = "ota"


class AxeInstallWizard(ModalScreen[Optional[ToolResult]]):
    """Multi-step modal for installing DCENT_axe / AxeOS on a BitAxe.

    Parameters
    ----------
    available_targets:
        Optional list of pre-filtered BitAxe IPs from MainScreen's live
        device list. The OTA step shows these as a dropdown + a manual
        IP entry. Empty list disables the dropdown — operator must type
        an IP.
    """

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
        Binding("ctrl+r", "rescan_ports", "Rescan ports", show=False),
        Binding("m", "review_mining", "Review mining consent", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .axe-wizard*.

    def __init__(
        self,
        *,
        available_targets: Sequence[str] | None = None,
    ) -> None:
        super().__init__(classes="axe-wizard")
        self._available_targets: list[str] = list(available_targets or [])
        self._step: str = _STEP_TARGET

        # Selections collected as the operator walks the steps.
        self._mode: Optional[str] = None  # _MODE_USB / _MODE_OTA
        self._port: Optional[str] = None
        self._chip: str = "esp32s3"
        self._baud: int = 921600
        self._erase: bool = False
        self._target_ip: Optional[str] = None
        self._expected_version: Optional[str] = None
        self._wait_for_reboot: bool = True
        self._firmware_path: Optional[str] = None
        self._password: Optional[str] = None

        # Widget refs — filled in compose / step transitions.
        self._step_label: Static | None = None
        self._body: VerticalScroll | None = None
        self._footer: Static | None = None
        self._log: RichLog | None = None

        # Results.
        self._plan_result: Optional[ToolResult] = None
        self._final_result: Optional[ToolResult] = None
        self._ds4432u_scopes: list[str] = []
        self._crossgrade_origin: Optional[str] = None
        self._crossgrade_risk_accepted: bool = False

        # lab unit evidence-gap double-Y counter. When the OTA target is the
        # 203.0.113.78 evidence-gap host the destructive Execute step
        # requires a second explicit Y before the canonical
        # ProofLadderConfirm even opens. Not bypassable. Mirrors the
        # inline ssh_enabler_wizard double-Y idiom.
        self._double_y_count: int = 0

        # Cached port list (refreshed on rescan).
        self._ports: list[dict[str, str]] = []

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="axe-wizard-root", classes="axe-wizard-root"):
            self._step_label = Static(
                self._render_step_header(),
                id="axe-wizard-header",
                classes="axe-wizard-header",
            )
            yield self._step_label

            self._body = VerticalScroll(
                id="axe-wizard-body",
                classes="axe-wizard-body",
            )
            yield self._body

            self._footer = Static(
                self._render_footer(),
                id="axe-wizard-footer",
                classes="axe-wizard-footer",
            )
            yield self._footer

    def on_mount(self) -> None:
        self._render_step()

    # ------------------------------------------------------------------
    # Step machine
    # ------------------------------------------------------------------

    def _render_step_header(self) -> str:
        try:
            idx = _STEPS.index(self._step) + 1
        except ValueError:
            idx = 1
        labels = {
            _STEP_TARGET: "Target type",
            _STEP_SOURCE: "Source",
            _STEP_FIRMWARE: "Firmware",
            _STEP_PLAN: "Plan",
            _STEP_EXECUTE: "Execute",
            _STEP_VERIFY: "Verify",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold magenta]── Install DCENT_axe ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold magenta]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_TARGET:
            return "Pick a target type · Esc cancel"
        if self._step == _STEP_SOURCE:
            extra = "Ctrl+R rescan ports · " if self._mode == _MODE_USB else ""
            return f"Tab between fields · Back to change target type · Enter Next · {extra}Esc cancel"
        if self._step == _STEP_FIRMWARE:
            return "Enter Next · Esc cancel"
        if self._step == _STEP_PLAN:
            return "Y authorise · B back · Esc cancel"
        if self._step == _STEP_EXECUTE:
            return "[dim]running…[/dim]"
        if self._step == _STEP_VERIFY:
            return "Press [bold]Esc[/] to close"
        return ""

    def _refresh_labels(self) -> None:
        if self._step_label is not None:
            self._step_label.update(self._render_step_header())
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

    def _render_step(self) -> None:
        """Re-render the body for the current step."""
        self._refresh_labels()
        if self._body is None:
            return
        self._clear_body()
        if self._step == _STEP_TARGET:
            self._render_target_step()
        elif self._step == _STEP_SOURCE:
            self._render_source_step()
        elif self._step == _STEP_FIRMWARE:
            self._render_firmware_step()
        elif self._step == _STEP_PLAN:
            self._render_plan_step()
        elif self._step == _STEP_EXECUTE:
            self._render_execute_step()
        elif self._step == _STEP_VERIFY:
            self._render_verify_step()

    def _advance(self, to: str) -> None:
        self._step = to
        self._render_step()

    # ------------------------------------------------------------------
    # Step 1 — Target type
    # ------------------------------------------------------------------

    def _render_target_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                "Choose how to install:\n\n"
                "  [bold cyan]USB[/]: first-flash a fresh ESP32-S3 (esptool over serial)\n"
                "  [bold cyan]OTA[/]: update a BitAxe already running AxeOS/DCENT_axe (HTTP POST)",
                classes="axe-wizard-help",
            )
        )
        self._body.mount(
            Horizontal(
                Button("USB serial (first-flash)", id="axe-pick-usb", variant="primary"),
                Button("OTA (network)", id="axe-pick-ota", variant="primary"),
                classes="axe-wizard-row",
            )
        )

    @on(Button.Pressed, "#axe-pick-usb")
    def _pick_usb(self, event: Button.Pressed) -> None:
        event.stop()
        self._mode = _MODE_USB
        self._advance(_STEP_SOURCE)

    @on(Button.Pressed, "#axe-pick-ota")
    def _pick_ota(self, event: Button.Pressed) -> None:
        event.stop()
        self._mode = _MODE_OTA
        self._advance(_STEP_SOURCE)

    # ------------------------------------------------------------------
    # Step 2 — Source picker (port for USB, IP for OTA)
    # ------------------------------------------------------------------

    def _render_source_step(self) -> None:
        if self._mode == _MODE_USB:
            self._render_port_picker()
        else:
            self._render_ota_target_picker()

    def _render_port_picker(self) -> None:
        assert self._body is not None
        self._ports = discover_esp_ports()
        if self._ports:
            options = [
                (
                    f"{p['port']}  ·  {p['description']} "
                    f"(VID={p['vid']} PID={p['pid']})",
                    p["port"],
                )
                for p in self._ports
            ]
            self._body.mount(
                Static(
                    f"Detected {len(self._ports)} ESP32 USB serial port(s):",
                    classes="axe-wizard-help",
                )
            )
            self._body.mount(
                Select(
                    options=options,
                    id="axe-port-select",
                    classes="axe-wizard-select",
                    value=self._port or options[0][1],
                )
            )
        else:
            self._body.mount(
                Static(
                    "[yellow]No ESP32 USB serial ports detected.[/]\n"
                    "Hints: install drivers (CP210x / CH340), plug the BitAxe in, "
                    "and on some boards hold BOOT while pressing RESET. Then Ctrl+R "
                    "to rescan, or type the port manually below.",
                    classes="axe-wizard-help",
                )
            )
            self._body.mount(
                Input(
                    placeholder="COM6 or /dev/ttyUSB0",
                    id="axe-port-input",
                    value=self._port or "",
                    classes="axe-wizard-input",
                )
            )
        self._body.mount(
            Horizontal(
                Label("Chip:", classes="axe-wizard-label"),
                Select(
                    options=[("esp32s3", "esp32s3"), ("esp32", "esp32")],
                    id="axe-chip-select",
                    value=self._chip,
                    allow_blank=False,
                    classes="axe-wizard-select-small",
                ),
                Label("Baud:", classes="axe-wizard-label"),
                Input(
                    placeholder="921600",
                    id="axe-baud-input",
                    value=str(self._baud),
                    classes="axe-wizard-input-small",
                ),
                Checkbox(
                    label="Erase chip first",
                    value=self._erase,
                    id="axe-erase-check",
                ),
                classes="axe-wizard-row",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="axe-source-back"),
                Button("Rescan ports", id="axe-rescan-btn"),
                Button("Next", id="axe-source-next", variant="primary"),
                classes="axe-wizard-row",
            )
        )

    def _render_ota_target_picker(self) -> None:
        assert self._body is not None
        if self._available_targets:
            opts = [(ip, ip) for ip in self._available_targets]
            self._body.mount(
                Static(
                    f"Pick one of {len(self._available_targets)} discovered BitAxe(s), "
                    "or enter an IP manually.",
                    classes="axe-wizard-help",
                )
            )
            self._body.mount(
                Select(
                    options=opts,
                    id="axe-target-select",
                    value=self._target_ip or opts[0][1],
                    classes="axe-wizard-select",
                )
            )
        else:
            self._body.mount(
                Static(
                    "[dim]No BitAxes discovered yet — enter an IP manually.[/dim]",
                    classes="axe-wizard-help",
                )
            )
        self._body.mount(
            Input(
                placeholder="192.168.1.42",
                id="axe-target-input",
                value=self._target_ip or "",
                classes="axe-wizard-input",
            )
        )
        self._body.mount(
            Horizontal(
                Label("Owner password (optional):", classes="axe-wizard-label"),
                Input(
                    placeholder="leave blank if no auth",
                    id="axe-password-input",
                    password=True,
                    value=self._password or "",
                    classes="axe-wizard-input",
                ),
                classes="axe-wizard-row",
            )
        )
        self._body.mount(
            Horizontal(
                Label("Expected version (optional):", classes="axe-wizard-label"),
                Input(
                    placeholder="e.g. 0.4.2 — for expected_version_observed",
                    id="axe-version-input",
                    value=self._expected_version or "",
                    classes="axe-wizard-input",
                ),
                Checkbox(
                    label="Wait + verify after upload",
                    value=self._wait_for_reboot,
                    id="axe-wait-check",
                ),
                classes="axe-wizard-row",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="axe-source-back"),
                Button("Next", id="axe-source-next", variant="primary"),
                classes="axe-wizard-row",
            )
        )

    @on(Button.Pressed, "#axe-source-back")
    def _source_back(self, event: Button.Pressed) -> None:
        # Back to Target type — lets the operator change USB↔OTA mode instead
        # of being locked into the choice made on step 1.
        event.stop()
        self._advance(_STEP_TARGET)

    @on(Button.Pressed, "#axe-rescan-btn")
    def _rescan_ports_btn(self, event: Button.Pressed) -> None:
        event.stop()
        self.action_rescan_ports()

    def action_rescan_ports(self) -> None:
        if self._step != _STEP_SOURCE or self._mode != _MODE_USB:
            return
        self._render_step()

    @on(Button.Pressed, "#axe-source-next")
    def _source_next(self, event: Button.Pressed) -> None:
        event.stop()
        if self._mode == _MODE_USB:
            self._collect_usb_source()
        else:
            self._collect_ota_source()

    def _collect_usb_source(self) -> None:
        # Port: prefer the dropdown, fall back to the manual input.
        port_widget = self.query_one_safe("#axe-port-select")
        port_input = self.query_one_safe("#axe-port-input")
        port: Optional[str] = None
        if isinstance(port_widget, Select):
            value = port_widget.value
            if value not in (None, Select.BLANK):
                port = str(value)
        if port is None and isinstance(port_input, Input):
            port = (port_input.value or "").strip() or None
        if not port:
            self._show_inline_error("Pick or type a serial port to continue.")
            return
        self._port = port

        chip_widget = self.query_one_safe("#axe-chip-select")
        if isinstance(chip_widget, Select) and chip_widget.value not in (None, Select.BLANK):
            self._chip = str(chip_widget.value)
        baud_widget = self.query_one_safe("#axe-baud-input")
        if isinstance(baud_widget, Input):
            try:
                self._baud = int((baud_widget.value or "921600").strip())
            except ValueError:
                self._baud = 921600
        erase_widget = self.query_one_safe("#axe-erase-check")
        if isinstance(erase_widget, Checkbox):
            self._erase = bool(erase_widget.value)
        self._advance(_STEP_FIRMWARE)

    def _collect_ota_source(self) -> None:
        target_select = self.query_one_safe("#axe-target-select")
        target_input = self.query_one_safe("#axe-target-input")
        ip: Optional[str] = None
        if isinstance(target_input, Input):
            ip = (target_input.value or "").strip() or None
        if ip is None and isinstance(target_select, Select):
            value = target_select.value
            if value not in (None, Select.BLANK):
                ip = str(value)
        if not ip:
            self._show_inline_error("Pick or type a target IP to continue.")
            return
        self._target_ip = ip
        password_widget = self.query_one_safe("#axe-password-input")
        if isinstance(password_widget, Input):
            self._password = (password_widget.value or "").strip() or None
        version_widget = self.query_one_safe("#axe-version-input")
        if isinstance(version_widget, Input):
            self._expected_version = (version_widget.value or "").strip() or None
        wait_widget = self.query_one_safe("#axe-wait-check")
        if isinstance(wait_widget, Checkbox):
            self._wait_for_reboot = bool(wait_widget.value)
        self._advance(_STEP_FIRMWARE)

    # ------------------------------------------------------------------
    # Step 3 — Firmware
    # ------------------------------------------------------------------

    def _render_firmware_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                "Path to a DCENT_OS-for-ESP update or factory .bin. Keep the "
                "companion -manifest.json next to it so Toolbox can verify the "
                "board target, payload hashes, and factory flash map before "
                "contacting a device.\n"
                "Get firmware: no published HTTPS URL. Place the signed local "
                ".bin and its companion -manifest.json next to it "
                "(OTA/USB .bin needs DCENT_OTA_PUBLIC_KEY_HEX).",
                classes="axe-wizard-help",
            )
        )
        self._body.mount(
            Input(
                placeholder="C:/.../bitaxe.bin or /home/.../bitaxe.bin",
                id="axe-firmware-input",
                value=self._firmware_path or "",
                classes="axe-wizard-input",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="axe-firmware-back"),
                Button("Plan", id="axe-firmware-plan", variant="primary"),
                classes="axe-wizard-row",
            )
        )

    @on(Button.Pressed, "#axe-firmware-back")
    def _firmware_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._advance(_STEP_SOURCE)

    @on(Button.Pressed, "#axe-firmware-plan")
    def _firmware_to_plan(self, event: Button.Pressed) -> None:
        event.stop()
        fw_widget = self.query_one_safe("#axe-firmware-input")
        if isinstance(fw_widget, Input):
            value = (fw_widget.value or "").strip()
        else:
            value = ""
        if not value:
            self._show_inline_error("Pick a firmware .bin to continue.")
            return
        if not Path(value).exists():
            self._show_inline_error(f"Firmware not found: {value}")
            return
        # Fast companion-manifest presence check. A DCENT_OS-for-ESP
        # update/factory .bin needs its signed -manifest.json sibling so the
        # toolbox can verify the board target + payload hashes before
        # contacting a device. Surface the missing-manifest error HERE (cheap
        # path check, no parse) instead of letting it fail later at plan time.
        manifest_err = self._missing_companion_manifest(value)
        if manifest_err:
            self._show_inline_error(manifest_err)
            return
        self._firmware_path = value
        self._advance(_STEP_PLAN)

    @staticmethod
    def _missing_companion_manifest(firmware_path: str) -> Optional[str]:
        """Return an error string when ``firmware_path`` is a conventionally
        named DCENT_OS-for-ESP ``-update.bin`` / ``-factory.bin`` whose signed
        ``-manifest.json`` sibling is absent; otherwise ``None``.

        Pure path check (no parse) so the firmware step can surface the
        missing-manifest error early. A ``.bin`` that does not follow the
        update/factory naming convention is not hard-blocked here.
        """
        manifest_path = candidate_dcentaxe_manifest_path(firmware_path)
        if manifest_path is not None and not manifest_path.exists():
            return (
                f"Companion manifest not found: {manifest_path.name} — keep the "
                "signed -manifest.json next to the .bin (it carries the board "
                "target + payload hashes Toolbox verifies before flashing)."
            )
        return None

    # ------------------------------------------------------------------
    # Step 4 — Plan
    # ------------------------------------------------------------------

    def _render_plan_step(self) -> None:
        assert self._body is not None
        log = RichLog(
            id="axe-plan-log",
            classes="axe-wizard-log",
            highlight=False,
            markup=True,
            wrap=True,
        )
        self._log = log
        self._body.mount(log)
        self._body.mount(
            Horizontal(
                Button("Back", id="axe-plan-back"),
                Button("Authorise", id="axe-plan-authorise", variant="primary"),
                classes="axe-wizard-row",
            )
        )
        # run_worker ties the coroutine lifetime to this widget — if the
        # operator dismisses the modal while the plan call is in flight,
        # Textual cancels it cleanly instead of letting it run as an orphan.
        self.run_worker(self._do_plan(), exclusive=True, name="axe-plan")

    async def _do_plan(self) -> None:
        log = self._log
        tool_name, args, targets = self._build_invocation()
        if log is not None:
            log.write(
                f"[dim]Running {tool_name} (plan_only=True) targets={targets} "
                f"args={ {k: ('***' if k == 'password' else v) for k, v in args.items()} }"
                "[/dim]"
            )
        try:
            result = await run_tool(
                tool_name,
                targets,
                args,
                plan_only=True,
                on_log=lambda line: log.write(line) if log is not None else None,
            )
        except Exception as exc:  # noqa: BLE001
            if log is not None:
                log.write(f"[red]plan failed: {exc}[/red]")
            return
        self._plan_result = result
        scopes = [r["risk_scope"] for r in result.rows if r.get("risk_scope")]
        if result.ok and scopes:
            self._body.mount(Checkbox("I acknowledge the DS4432U electrical risk for this device and image",
                                      id="axe-ds4432u-ack"))
            if log is not None:
                log.write(str(next(row["risk_warning"] for row in result.rows if row.get("risk_scope"))))
        crossgrade_rows = [
            r for r in result.rows
            if r.get("crossgrade_maturity") == "Experimental" and not r.get("risk_acknowledged")
        ]
        self._crossgrade_origin = next(
            (str(r.get("crossgrade_origin")) for r in result.rows if r.get("crossgrade_origin")),
            None,
        )
        if result.ok and crossgrade_rows:
            self._body.mount(
                Checkbox(
                    "I acknowledge the Experimental stock AxeOS crossgrade risk for this target and image",
                    id="axe-crossgrade-ack",
                )
            )
            if log is not None:
                warn_obj = crossgrade_rows[0].get("crossgrade_warning") or crossgrade_rows[0].get("risk_warning")
                warn_text = (
                    warn_obj.get("summary") if isinstance(warn_obj, dict) else str(warn_obj)
                )
                log.write(
                    f"[bold yellow]Experimental stock AxeOS crossgrade warning:[/bold yellow] {warn_text}"
                )
        if log is not None:
            log.write("")
            log.write(
                f"[bold cyan]proof_ladder_state[/]: {result.proof_ladder_state}"
            )
            log.write(f"[bold cyan]proof_scope[/]: {result.proof_scope}")
            log.write(f"[bold cyan]summary[/]: {result.summary}")

    @on(Button.Pressed, "#axe-plan-back")
    def _plan_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._ds4432u_scopes = []
        self._crossgrade_origin = None
        self._crossgrade_risk_accepted = False
        self._plan_result = None
        self._advance(_STEP_FIRMWARE)

    @on(Button.Pressed, "#axe-plan-authorise")
    def _plan_authorise(self, event: Button.Pressed) -> None:
        event.stop()
        self._authorise_if_plan_ok()

    def action_authorise(self) -> None:
        """Y-key handler for the plan step."""
        if self._step == _STEP_PLAN:
            self._authorise_if_plan_ok()

    @property
    def has_evidence_gap_target(self) -> bool:
        return (self._target_ip or "") in EVIDENCE_GAP_TARGETS

    def _authorise_if_plan_ok(self) -> None:
        """Wave-4 audit MED-1 gate + H1 canonicalisation.

        MED-1: only proceed into Execute if the plan succeeded. Failed
        plans (unreachable host, missing firmware file, port not
        present, etc.) would otherwise flow straight into the
        subprocess / POST and hit the same prerequisite failure for
        real. Stay on the Plan step with a footer hint so the operator
        can fix prerequisites and re-plan.

        H1: instead of inlining ``self._advance(_STEP_EXECUTE)``, the
        Execute step is now gated behind the canonical two-phase
        :class:`ProofLadderConfirm` modal (per the
        ``install_wizard.py`` / ``bmu_wizard.py`` idiom). The modal
        owns plan→operator-Y→execute and the SAFETY double-execute
        guard; the Execute step is entered only on the modal's
        positive dismiss.

        lab unit gate: when the OTA target is the 203.0.113.78
        evidence-gap host, an extra explicit Y is required before the
        ProofLadderConfirm even opens (double-Y, mirrors the inline
        ssh_enabler_wizard idiom). Not bypassable.
        """
        if self._plan_result is None or not self._plan_result.ok:
            if self._log is not None:
                self._log.write("")
                self._log.write(
                    "[bold red]Plan failed — fix prerequisites and re-plan"
                    " (Back) before authorising[/bold red]"
                )
            return

        scopes = [r["risk_scope"] for r in self._plan_result.rows if r.get("risk_scope")]
        if scopes:
            box = self.query_one_safe("#axe-ds4432u-ack")
            if not isinstance(box, Checkbox) or not box.value:
                self._show_inline_error("Acknowledge the DS4432U electrical risk for this device and image first.")
                return
        self._ds4432u_scopes = scopes

        crossgrade_pending = any(
            r.get("crossgrade_maturity") == "Experimental" and not r.get("risk_acknowledged")
            for r in self._plan_result.rows
        )
        if crossgrade_pending:
            cg_box = self.query_one_safe("#axe-crossgrade-ack")
            if not isinstance(cg_box, Checkbox) or not cg_box.value:
                self._show_inline_error(
                    "Acknowledge the Experimental stock AxeOS crossgrade risk for this target and image first."
                )
                return
            self._crossgrade_risk_accepted = True
        else:
            self._crossgrade_risk_accepted = False
        # lab unit evidence-gap host requires double-Y before we even open
        # the canonical confirm modal. Never bypassable.
        if self.has_evidence_gap_target:
            self._double_y_count += 1
            if self._double_y_count < 2:
                if self._log is not None:
                    self._log.write("")
                    self._log.write(
                        "[bold red]⚠ 203.0.113.78 is flagged as "
                        "evidence-gap install target in the project docs — press "
                        "Y again to confirm[/bold red]"
                    )
                return

        self._open_execute_confirm()

    def _open_execute_confirm(self) -> None:
        """Synthesise a local ToolSpec for the Execute step and push the
        canonical :class:`ProofLadderConfirm` modal.

        The spec is local — NOT registered in the global registry —
        exactly like ``bmu_wizard._authorise_save``. The modal collects
        the operator's Y/Esc decision; the Execute step (and its
        ``stream_tool`` flash/POST) runs only on a positive dismiss.
        """
        from ..tools import ToolSpec
        from .confirm import ProofLadderConfirm

        tool_name, args, targets = self._build_invocation()
        if self._mode == _MODE_USB:
            title = (
                f"USB first-flash {self._firmware_path} → "
                f"{self._port or '(port)'}"
            )
            description = (
                "esptool serial write to a fresh ESP32. Image written "
                "by the local serial tool only; boot/app-valid/rollback "
                "proof remains pending after the write."
            )
        else:
            title = (
                f"OTA push {self._firmware_path} → "
                f"{self._target_ip or '(target)'}"
            )
            description = (
                "HTTP OTA upload to a BitAxe running AxeOS/DCENT_axe. "
                "Upload acceptance is not boot/version proof "
                "until reboot evidence is observed."
            )
        spec = ToolSpec(
            name="axe-wizard-execute",
            title=title,
            risk="destructive",
            requires_target=bool(targets),
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description=description,
            category="install",
            applies_to_firmware=("bitaxe",),
        )
        confirm = ProofLadderConfirm(spec, targets, {})

        try:
            self.app.push_screen(confirm, self._after_execute_confirm)
        except Exception:  # noqa: BLE001
            # No App attached (e.g. pure unit test) — do NOT advance
            # into Execute. The destructive flash/POST must never run
            # without the modal returning a positive dismiss.
            pass

    def _after_execute_confirm(
        self, result: Optional[ToolResult]
    ) -> None:
        """ProofLadderConfirm returned — enter Execute iff authorised.

        ProofLadderConfirm only emits a non-None final result after the
        operator pressed Y. A None result means the operator cancelled
        — stay on the Plan step.
        """
        if result is None:
            return
        self._advance(_STEP_EXECUTE)

    # ------------------------------------------------------------------
    # Step 5 — Execute
    # ------------------------------------------------------------------

    def _render_execute_step(self) -> None:
        assert self._body is not None
        log = RichLog(
            id="axe-execute-log",
            classes="axe-wizard-log",
            highlight=False,
            markup=True,
            wrap=True,
        )
        self._log = log
        self._body.mount(log)
        # Same pattern as _do_plan: run_worker cancels on unmount so
        # execute cannot proceed after the operator has dismissed the modal.
        self.run_worker(self._do_execute(), exclusive=True, name="axe-execute")

    async def _do_execute(self) -> None:
        log = self._log
        tool_name, args, targets = self._build_invocation()
        if log is not None:
            log.write(f"[dim]Executing {tool_name} targets={targets}[/dim]")
        try:
            async for line in stream_tool(
                tool_name, targets, args, plan_only=False,
            ):
                if line.startswith("__tool_result__:"):
                    import json
                    try:
                        payload = json.loads(line.split(":", 1)[1])
                    except Exception:  # noqa: BLE001
                        payload = {}
                    self._final_result = ToolResult(
                        ok=bool(payload.get("ok", False)),
                        proof_ladder_state=str(payload.get("proof_ladder_state", "")),
                        proof_scope=str(payload.get("proof_scope", "")),
                        summary=str(payload.get("summary", "")),
                        rows=list(payload.get("rows", [])),
                        raw_output=str(payload.get("raw_output", "")),
                        error=payload.get("error"),
                        device_contact=payload.get("device_contact", "none"),
                        targets=list(payload.get("targets", [])),
                    )
                    continue
                if log is not None:
                    log.write(line)
        except Exception as exc:  # noqa: BLE001
            if log is not None:
                log.write(f"[red]execute failed: {exc}[/red]")
        if log is not None and self._final_result is not None:
            r = self._final_result
            log.write("")
            log.write(f"[bold cyan]proof_ladder_state[/]: {r.proof_ladder_state}")
            log.write(f"[bold cyan]proof_scope[/]: {r.proof_scope}")
            log.write(f"[bold cyan]summary[/]: {r.summary}")
        self._advance(_STEP_VERIFY)

    # ------------------------------------------------------------------
    # Step 6 — Verify
    # ------------------------------------------------------------------

    def action_review_mining(self) -> None:
        if self._step == _STEP_VERIFY and self._target_ip and getattr(self._final_result, "ok", False):
            from ..install.mining_consent import review_mining_consent
            self.run_worker(review_mining_consent(self, self._target_ip, run_tool),
                            group="mining-consent", exclusive=True)

    def _render_verify_step(self) -> None:
        assert self._body is not None
        if self._final_result is None:
            self._body.mount(
                Static(
                    "[red]No result captured.[/red]",
                    classes="axe-wizard-help",
                )
            )
            return
        r = self._final_result
        if self._mode == _MODE_USB:
            note = (
                "[yellow]Image written.[/] Boot validation requires a "
                "power-cycle + boot-log check - that is a separate step. "
                "Boot/app-valid/rollback/thermal/mining proof remain pending."
            )
        else:
            obs_rows = [row for row in r.rows if row.get("observed_version")]
            if r.proof_ladder_state == "expected_version_observed":
                note = (
                    "[green]expected_version_observed[/] - observed version + model match. "
                    "Proof scope: expected_version_board_model_only; rollback/mining proof pending."
                )
            elif r.proof_ladder_state == "device_online_after_upload":
                note = (
                    "[yellow]device_online_after_upload[/] - device reachable after upload, "
                    "but expected version was not provided or did not match. "
                    "OTA proof remains limited to device-online."
                )
            else:
                note = (
                    f"[red]Final state: {r.proof_ladder_state}[/]. See log for details."
                )
            if obs_rows:
                note += "\n\nObserved per target:\n"
                for row in obs_rows:
                    note += (
                        f"  • {row.get('ip')}: version={row.get('observed_version')}"
                        f"  model={row.get('observed_model')}\n"
                    )
        if self._target_ip and r.ok:
            note += "\nPress M to review mining consent for the running device and image."
        elif self._mode == _MODE_USB and r.ok:
            note += "\nOnce this controller has an address, run dcent fleet rail --device <ip> --plan."
        self._body.mount(
            Static(
                f"[bold cyan]Final state[/]: {r.proof_ladder_state}\n"
                f"[bold cyan]Proof scope[/]: {r.proof_scope}\n"
                f"[bold cyan]Summary[/]: {r.summary}\n\n"
                f"{note}",
                classes="axe-wizard-help",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Close", id="axe-verify-close", variant="primary"),
                classes="axe-wizard-row",
            )
        )

    @on(Button.Pressed, "#axe-verify-close")
    def _verify_close(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(self._final_result)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _build_invocation(self) -> tuple[str, dict[str, Any], list[str]]:
        """Return ``(tool_name, args, targets)`` for the current selection."""
        if self._mode == _MODE_USB:
            args: dict[str, Any] = {
                "port": self._port or "",
                "firmware": self._firmware_path or "",
                "baud": int(self._baud),
                "chip": str(self._chip),
                "erase": bool(self._erase),
            }
            if getattr(self, "_ds4432u_scopes", None):
                args["accept_ds4432u_risk"] = self._ds4432u_scopes
            return "axe-flash-usb", args, []
        # OTA
        args = {
            "firmware": self._firmware_path or "",
            "wait": bool(self._wait_for_reboot),
        }
        if self._expected_version:
            args["expected_version"] = self._expected_version
        if self._password:
            args["password"] = self._password
        targets = [self._target_ip] if self._target_ip else []
        if getattr(self, "_ds4432u_scopes", None):
            args["accept_ds4432u_risk"] = self._ds4432u_scopes
        if getattr(self, "_crossgrade_origin", None):
            args["crossgrade_origin"] = self._crossgrade_origin
        if getattr(self, "_crossgrade_risk_accepted", False):
            args["accept_risk"] = True
        return "axe-ota", args, targets

    def query_one_safe(self, selector: str):
        try:
            return self.query_one(selector)
        except Exception:  # noqa: BLE001
            return None

    def _show_inline_error(self, message: str) -> None:
        if self._body is None:
            return
        try:
            self._body.mount(
                Static(f"[red]{message}[/red]", classes="axe-wizard-error")
            )
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Testing surface
    # ------------------------------------------------------------------

    @property
    def step(self) -> str:
        return self._step

    @property
    def mode(self) -> Optional[str]:
        return self._mode

    @property
    def plan_result(self) -> Optional[ToolResult]:
        return self._plan_result

    @property
    def final_result(self) -> Optional[ToolResult]:
        return self._final_result


__all__ = ["AxeInstallWizard", "EVIDENCE_GAP_TARGETS"]
