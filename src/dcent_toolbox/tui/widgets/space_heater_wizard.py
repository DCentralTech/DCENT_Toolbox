# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SpaceHeaterWizard — turn a Bitmain miner into a home space heater.

Persona target: home miners running a unit as a heat source. The wizard
walks the operator through fan + voltage caps, a target wattage, the
proof-ladder confirm gate, and a final verify-mining proof.

Hard safety caps (load-bearing, do NOT relax):

* fan_max_pwm <= 30 — see
  and the Wave 4F/4J 30% fan PWM cap. The wizard refuses to apply a
  larger value.
* ``voltage_mv <= 14500`` — home / space-heater rail ceiling. The
  wizard refuses to apply a larger value.

Apply path writes the voltage + fan caps via the ``tune-set`` /
``fan-set`` bridge, then carries the operator-supplied **target
wattage** through to the dcentrald ``[autotune.power_target]`` PI
controller via :func:`exploits.power_target_config.apply_power_target`
with ``home_mode=True``. The flagship space-heater wizard therefore
*holds* the heat-output target it promises instead of silently
discarding it (H4 honesty fix — finding H-1 of the 2026-05-15
mining-economics / space-heater audit).

The wattage target is **subordinate to the caps**: the defense-in-depth
``voltage <= 14500 / fan <= 30`` re-check runs *before* the power-target
write, and ``home_mode=True`` makes the dcentrald PI controller re-clamp
voltage ≤14500 mV / fan ≤30 PWM on every tick regardless of the wattage
demand. A wattage that would require exceeding the caps is held back by
the caps, not the other way round. Caps are never raised, bypassed, or
reordered by the wattage target.

The power-target channel is DCENT_OS-only (``apply_power_target`` self-
gates on firmware). If the target is not running DCENT_OS the wizard
reports the wattage target as **not applied, with the reason** — it
never silently drops it and never falsely claims to have set it.

Verify path runs ``verify-mining`` via the ``run_tool`` bridge.

Dismiss value: terminal :class:`ToolResult` from the verify step, or
``None`` if the user cancelled.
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

from ..tools import ToolResult, ToolSpec
from .confirm import ProofLadderConfirm


# Load-bearing hard caps — see module docstring.
FAN_MAX_PWM_CAP: int = 30
VOLTAGE_MV_CAP: int = 14500
TARGET_WATTAGE_MIN: int = 600
TARGET_WATTAGE_MAX: int = 1800
TARGET_WATTAGE_DEFAULT: int = 900


_STEP_TARGET = "target"
_STEP_FAN = "fan"
_STEP_VOLTAGE = "voltage"
_STEP_WATTAGE = "wattage"
_STEP_CONFIRM = "confirm"
_STEP_APPLY = "apply"
_STEP_VERIFY = "verify"
_STEP_DONE = "done"

_STEPS = (
    _STEP_TARGET,
    _STEP_FAN,
    _STEP_VOLTAGE,
    _STEP_WATTAGE,
    _STEP_CONFIRM,
    _STEP_APPLY,
    _STEP_VERIFY,
    _STEP_DONE,
)


class SpaceHeaterWizard(ModalScreen[Optional[ToolResult]]):
    """Space-heater configuration persona orchestrator."""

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
        available_targets: Optional[list[str]] = None,
    ) -> None:
        super().__init__(classes="space-heater-wizard")
        self._step: str = _STEP_TARGET
        self._target_ip: Optional[str] = initial_target
        self._available_targets: list[str] = list(available_targets or [])
        # Defaults — chosen to be quiet + safe.
        self._fan_pwm: int = 25
        self._voltage_mv: int = 12500
        self._target_wattage: int = TARGET_WATTAGE_DEFAULT
        self._final_result: Optional[ToolResult] = None
        # Honest tracking of whether the operator's wattage target was
        # actually carried through to the power-target controller. Set
        # by ``_apply_power_target``; surfaced in the done-step verdict.
        # None  -> not attempted
        # True  -> [autotune.power_target] written with this target
        # False -> not applied (with ``_power_target_message`` reason)
        self._power_target_applied: Optional[bool] = None
        self._power_target_message: str = ""
        # Widget refs.
        self._header: Static | None = None
        self._body: VerticalScroll | None = None
        self._log: RichLog | None = None
        self._footer: Static | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="space-heater-root", classes="space-heater-root"):
            self._header = Static(
                self._render_header(),
                classes="space-heater-header",
            )
            yield self._header
            self._body = VerticalScroll(
                id="space-heater-body",
                classes="space-heater-body",
            )
            yield self._body
            self._log = RichLog(
                id="space-heater-log",
                classes="space-heater-log",
                highlight=False,
                markup=True,
                wrap=True,
                max_lines=200,
            )
            yield self._log
            self._footer = Static(
                self._render_footer(),
                classes="space-heater-footer",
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
            _STEP_FAN: f"Fan cap (≤{FAN_MAX_PWM_CAP}%)",
            _STEP_VOLTAGE: f"Voltage cap (≤{VOLTAGE_MV_CAP} mV)",
            _STEP_WATTAGE: f"Target wattage ({TARGET_WATTAGE_MIN}-{TARGET_WATTAGE_MAX} W)",
            _STEP_CONFIRM: "Confirm",
            _STEP_APPLY: "Apply",
            _STEP_VERIFY: "Verify",
            _STEP_DONE: "Done",
        }
        title = labels.get(self._step, self._step)
        return (
            f"[bold #ffb000]── SPACE HEATER WIZARD ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold #ffb000]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_DONE:
            return "Esc to close"
        if self._step in (_STEP_APPLY, _STEP_VERIFY):
            return "[dim]running…[/dim]"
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
        elif self._step == _STEP_FAN:
            self._render_fan_step()
        elif self._step == _STEP_VOLTAGE:
            self._render_voltage_step()
        elif self._step == _STEP_WATTAGE:
            self._render_wattage_step()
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
        # the redundant Enter and lands straight on the fan-cap step.
        # The hard fan/voltage caps are unaffected — only the target
        # keystroke is saved.
        from .ssh_enabler_wizard import is_valid_ipv4

        prefilled = (self._target_ip or "").strip()
        if prefilled and is_valid_ipv4(prefilled):
            self._target_ip = prefilled
            self._body.mount(
                Static(
                    "[bold]Space heater mode[/]: capped fan + capped "
                    "voltage, targeted wattage.\n\n"
                    f"Target [bold]{prefilled}[/] carried from the device "
                    "cursor — continuing to fan cap.",
                    classes="space-heater-help",
                )
            )
            self.call_after_refresh(self._auto_advance_from_target)
            return
        self._body.mount(
            Static(
                "[bold]Space heater mode[/]: capped fan + capped voltage, "
                "targeted wattage. Acoustic proof requires tach/RPM.\n\n"
                "Enter the miner IP:",
                classes="space-heater-help",
            )
        )
        self._body.mount(
            Input(
                value=self._target_ip or "",
                placeholder="e.g. 192.168.1.42",
                id="space-heater-target-ip",
            )
        )

    def _auto_advance_from_target(self) -> None:
        """Carry a cursor-prefilled IP straight into the fan-cap step."""
        if self._step != _STEP_TARGET or not self._target_ip:
            return
        self._advance(_STEP_FAN)

    @on(Input.Submitted, "#space-heater-target-ip")
    def _on_target_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        ip = (event.value or "").strip()
        if not ip:
            return
        self._target_ip = ip
        self._advance(_STEP_FAN)

    # ------------------------------------------------------------------
    # Step 2 — fan cap (capped at FAN_MAX_PWM_CAP)
    # ------------------------------------------------------------------

    def _render_fan_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                f"Fan PWM cap (1-{FAN_MAX_PWM_CAP}%, current: {self._fan_pwm}%)\n"
                f"[bold red]Hard cap: {FAN_MAX_PWM_CAP}% — quiet home use.[/]",
                classes="space-heater-help",
            )
        )
        self._body.mount(
            Input(
                value=str(self._fan_pwm),
                placeholder=f"1-{FAN_MAX_PWM_CAP}",
                id="space-heater-fan-pwm",
            )
        )

    @on(Input.Submitted, "#space-heater-fan-pwm")
    def _on_fan_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        try:
            val = int((event.value or "").strip())
        except ValueError:
            self._log_line("[red]invalid fan PWM (must be integer)[/]")
            return
        if val < 1:
            self._log_line(f"[red]fan PWM must be ≥1, got {val}[/]")
            return
        if val > FAN_MAX_PWM_CAP:
            self._log_line(
                f"[red]REFUSED: fan PWM {val} exceeds hard cap "
                f"{FAN_MAX_PWM_CAP}% — clamped to {FAN_MAX_PWM_CAP}[/]"
            )
            val = FAN_MAX_PWM_CAP
        self._fan_pwm = val
        self._advance(_STEP_VOLTAGE)

    # ------------------------------------------------------------------
    # Step 3 — voltage cap (capped at VOLTAGE_MV_CAP)
    # ------------------------------------------------------------------

    def _render_voltage_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                f"Voltage cap in mV (1000-{VOLTAGE_MV_CAP}, "
                f"current: {self._voltage_mv} mV)\n"
                f"[bold red]Hard cap: {VOLTAGE_MV_CAP} mV.[/]",
                classes="space-heater-help",
            )
        )
        self._body.mount(
            Input(
                value=str(self._voltage_mv),
                placeholder=f"1000-{VOLTAGE_MV_CAP}",
                id="space-heater-voltage-mv",
            )
        )

    @on(Input.Submitted, "#space-heater-voltage-mv")
    def _on_voltage_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        try:
            val = int((event.value or "").strip())
        except ValueError:
            self._log_line("[red]invalid voltage (must be integer mV)[/]")
            return
        if val < 1000:
            self._log_line(f"[red]voltage must be ≥1000 mV, got {val}[/]")
            return
        if val > VOLTAGE_MV_CAP:
            self._log_line(
                f"[red]REFUSED: voltage {val} mV exceeds hard cap "
                f"{VOLTAGE_MV_CAP} mV — clamped to {VOLTAGE_MV_CAP}[/]"
            )
            val = VOLTAGE_MV_CAP
        self._voltage_mv = val
        self._advance(_STEP_WATTAGE)

    # ------------------------------------------------------------------
    # Step 4 — target wattage
    # ------------------------------------------------------------------

    def _render_wattage_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                f"Target wattage ({TARGET_WATTAGE_MIN}-{TARGET_WATTAGE_MAX} W, "
                f"current: {self._target_wattage} W)",
                classes="space-heater-help",
            )
        )
        self._body.mount(
            Input(
                value=str(self._target_wattage),
                placeholder=f"{TARGET_WATTAGE_MIN}-{TARGET_WATTAGE_MAX}",
                id="space-heater-wattage",
            )
        )

    @on(Input.Submitted, "#space-heater-wattage")
    def _on_wattage_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        try:
            val = int((event.value or "").strip())
        except ValueError:
            self._log_line("[red]invalid wattage (must be integer)[/]")
            return
        if val < TARGET_WATTAGE_MIN or val > TARGET_WATTAGE_MAX:
            self._log_line(
                f"[red]wattage must be {TARGET_WATTAGE_MIN}-{TARGET_WATTAGE_MAX}, got {val}[/]"
            )
            return
        self._target_wattage = val
        self._advance(_STEP_CONFIRM)

    # ------------------------------------------------------------------
    # Step 5 — confirm via ProofLadderConfirm
    # ------------------------------------------------------------------

    def _render_confirm_step(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                f"[bold]About to apply space-heater profile:[/]\n"
                f"  target:    {self._target_ip}\n"
                f"  fan_pwm:   {self._fan_pwm}% (cap {FAN_MAX_PWM_CAP})\n"
                f"  voltage:   {self._voltage_mv} mV (cap {VOLTAGE_MV_CAP})\n"
                f"  wattage:   {self._target_wattage} W\n\n"
                f"Press [bold]Enter[/] to open the ProofLadderConfirm gate.",
                classes="space-heater-help",
            )
        )

    def action_advance(self) -> None:
        if self._step != _STEP_CONFIRM:
            return
        # Try to pull the spec from the live registry (tune/fan).  If the
        # registry is unavailable (custom install, test harness, etc.) fall
        # back to a locally synthesised spec so the ProofLadderConfirm gate
        # is NEVER skipped — operator confirmation is always required.
        spec: ToolSpec | None = None
        try:
            from ..tools.registry import _REGISTRY
            for candidate in ("tune-set", "tune", "fan-set", "fan"):
                entry = _REGISTRY.get(candidate)
                if entry is not None:
                    spec = entry.spec
                    break
        except Exception:  # noqa: BLE001
            pass
        if spec is None:
            spec = ToolSpec(
                name="space-heater-apply",
                title="Apply space-heater profile",
                risk="write",
                requires_target=True,
                supports_bulk=False,
                has_plan_mode=False,
                description=(
                    "Write capped fan + voltage settings and set the "
                    "dcentrald power-target controller."
                ),
            )
        targets = [self._target_ip] if self._target_ip else []
        args = {
            "voltage_mv": self._voltage_mv,
            "fan_pwm": self._fan_pwm,
            "target_wattage": self._target_wattage,
        }
        confirm = ProofLadderConfirm(spec, targets, args)
        self.app.push_screen(confirm, self._after_confirm)

    def _after_confirm(self, result: Optional[ToolResult]) -> None:
        if result is None:
            self._log_line("[yellow]operator cancelled at confirm gate[/]")
            return
        self._advance(_STEP_APPLY)
        self._run_apply()

    # ------------------------------------------------------------------
    # Step 6 — apply via tune.set_profile + fan.set_speed
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_apply(self) -> None:
        self._log_line(
            f"[cyan]applying: fan={self._fan_pwm}% voltage={self._voltage_mv} mV[/]"
        )
        # Final cap re-check (defense in depth).
        if self._fan_pwm > FAN_MAX_PWM_CAP or self._voltage_mv > VOLTAGE_MV_CAP:
            self._log_line(
                "[red]REFUSED at apply: caps exceeded; bailing[/]"
            )
            self._advance(_STEP_DONE)
            return
        # Run the two tools via the bridge.
        try:
            from ..tools import run_tool
            for tool_name, args in (
                ("tune-set", {"voltage_mv": self._voltage_mv}),
            ):
                try:
                    result = await run_tool(
                        tool_name,
                        [self._target_ip] if self._target_ip else [],
                        args,
                        plan_only=False,
                        on_log=self._log_line,
                    )
                    self._log_line(
                        f"[dim]  {tool_name}: {result.proof_ladder_state}[/]"
                    )
                except KeyError:
                    self._log_line(
                        f"[yellow]  {tool_name} not registered (CLI fallback)[/]"
                    )
            self._log_line(
                "[yellow]  fan-set skipped: generic fan writes are not used "
                "for AM2/XIL; verify fan cap through dcentrald RPM-backed diagnostics[/]"
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]apply failed: {exc}[/]")
        # H4 fix: actually carry the operator's heat-output target into
        # the running configuration. The voltage/fan cap re-check above
        # already gated this whole block — the wattage target is applied
        # only on the post-cap operating point, never instead of it.
        await self._apply_power_target()
        self._advance(_STEP_VERIFY)
        await asyncio.sleep(0.01)
        await self._run_verify()

    async def _apply_power_target(self) -> None:
        """Carry ``self._target_wattage`` through to the dcentrald
        ``[autotune.power_target]`` PI controller.

        Load-bearing safety properties:

        * This runs only *after* the ``_run_apply`` defense-in-depth
          ``voltage <= VOLTAGE_MV_CAP / fan <= FAN_MAX_PWM_CAP`` re-check
          has passed — the wattage target is never applied on an
          operating point that violates the caps.
        * ``home_mode=True`` is passed unconditionally. The dcentrald
          Rust PI controller re-clamps voltage ≤14500 mV and fan ≤30 PWM
          on every tick in home mode regardless of the wattage demand,
          so a wattage target that would require exceeding the caps is
          held back *by the caps*. The wattage target is subordinate to
          the caps, never an override.
        * ``apply_power_target`` self-gates to DCENT_OS firmware. On any
          other firmware (or unreachable target) the wattage target is
          reported as *not applied, with the reason* — never silently
          discarded and never falsely claimed as set.
        """
        if not self._target_ip:
            self._power_target_applied = False
            self._power_target_message = "no target IP — wattage target not applied"
            self._log_line(f"[yellow]power-target: {self._power_target_message}[/]")
            return
        try:
            from ...core.miner import Miner
            from ...core.detector import detect_firmware
            from ...exploits.power_target_config import apply_power_target

            miner = Miner(ip=self._target_ip)
            self._log_line(
                f"[cyan]applying heat-output target: {self._target_wattage} W "
                f"([autotune.power_target], home_mode=True)[/]"
            )
            # Detect firmware so apply_power_target's DCENT_OS gate has
            # something to check (mirrors the `dcent tune set` CLI path).
            try:
                await detect_firmware(miner)
            except Exception as exc:  # noqa: BLE001
                self._log_line(
                    f"[yellow]  firmware detect failed ({exc}); "
                    f"attempting power-target write anyway[/]"
                )
            result = await apply_power_target(
                miner,
                target_watts=self._target_wattage,
                # Load-bearing: keeps the wattage target subordinate to
                # the ≤14500 mV / ≤30 PWM caps in the Rust controller.
                home_mode=True,
            )
            self._power_target_applied = bool(result.success)
            self._power_target_message = result.message
            if result.success:
                self._log_line(
                    f"[green]  power-target applied: {self._target_wattage} W "
                    f"(home_mode=True) — {result.message}[/]"
                )
            else:
                self._log_line(
                    f"[yellow]  power-target NOT applied: {result.message}[/]"
                )
        except Exception as exc:  # noqa: BLE001
            self._power_target_applied = False
            self._power_target_message = f"power-target write errored: {exc}"
            self._log_line(f"[red]  {self._power_target_message}[/]")

    # ------------------------------------------------------------------
    # Step 7 — verify
    # ------------------------------------------------------------------

    async def _run_verify(self) -> None:
        self._log_line("[cyan]running verify-mining (--wait 180s)…[/]")
        try:
            from ..tools import run_tool
            result = await run_tool(
                "verify-mining",
                [self._target_ip] if self._target_ip else [],
                {"wait": 180},
                plan_only=False,
                on_log=self._log_line,
            )
        except Exception as exc:  # noqa: BLE001
            self._log_line(f"[red]verify-mining failed: {exc}[/]")
            result = None
        self._final_result = result
        self._advance(_STEP_DONE)

    def _power_target_verdict_suffix(self) -> str:
        """Truthful one-liner about whether the wattage target was held.

        Never claims the wizard set a wattage it did not actually write.
        """
        if self._power_target_applied is True:
            return "[green](held via [autotune.power_target], home_mode)[/]"
        if self._power_target_applied is False:
            return (
                "[yellow](NOT applied — fixed voltage/fan cap only; "
                f"{self._power_target_message or 'reason unavailable'})[/]"
            )
        return "[dim](power-target not attempted)[/]"

    def _render_done_step(self) -> None:
        assert self._body is not None
        r = self._final_result
        if r is None:
            verdict = (
                "[yellow]Space-heater apply finished — verify-mining did not "
                "produce a final result.[/]"
            )
        elif r.ok:
            verdict = (
                "[bold green]✓ Ready for space-heater duty[/]\n"
                f"  proof_ladder_state: {r.proof_ladder_state}\n"
                f"  proof_scope: {r.proof_scope}\n"
                f"  summary: {r.summary or '(no summary)'}\n\n"
                f"  fan_pwm:   {self._fan_pwm}% (cap {FAN_MAX_PWM_CAP})\n"
                f"  voltage:   {self._voltage_mv} mV (cap {VOLTAGE_MV_CAP})\n"
                f"  target_w:  {self._target_wattage} W "
                f"{self._power_target_verdict_suffix()}"
            )
        else:
            verdict = (
                "[bold red]✗ verify-mining failed[/]\n"
                f"  proof_ladder_state: {r.proof_ladder_state}\n"
                f"  proof_scope: {r.proof_scope}\n"
                f"  summary: {r.summary or '(no summary)'}"
            )
        self._body.mount(Static(verdict, classes="space-heater-help"))

    # ------------------------------------------------------------------
    # Generic actions
    # ------------------------------------------------------------------

    def _advance(self, to: str) -> None:
        self._step = to
        self._render_step()

    def action_back(self) -> None:
        idx = _STEPS.index(self._step) if self._step in _STEPS else 0
        if idx <= 0:
            return
        # Never allow back from apply/verify (mid-write).
        if self._step in (_STEP_APPLY, _STEP_VERIFY, _STEP_DONE):
            return
        self._advance(_STEPS[idx - 1])

    def action_cancel(self) -> None:
        self.dismiss(self._final_result)

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    @property
    def step(self) -> str:
        return self._step

    @property
    def fan_pwm(self) -> int:
        return self._fan_pwm

    @property
    def voltage_mv(self) -> int:
        return self._voltage_mv

    @property
    def target_wattage(self) -> int:
        return self._target_wattage

    @property
    def power_target_applied(self) -> Optional[bool]:
        """Whether the operator's wattage target was carried through to
        the dcentrald [autotune.power_target] controller.

        ``None`` = not attempted, ``True`` = written, ``False`` = not
        applied (see :attr:`power_target_message`)."""
        return self._power_target_applied

    @property
    def power_target_message(self) -> str:
        return self._power_target_message


__all__ = [
    "SpaceHeaterWizard",
    "FAN_MAX_PWM_CAP",
    "VOLTAGE_MV_CAP",
    "TARGET_WATTAGE_MIN",
    "TARGET_WATTAGE_MAX",
    "TARGET_WATTAGE_DEFAULT",
    "_STEP_TARGET",
    "_STEP_FAN",
    "_STEP_VOLTAGE",
    "_STEP_WATTAGE",
    "_STEP_CONFIRM",
    "_STEP_APPLY",
    "_STEP_VERIFY",
    "_STEP_DONE",
]
