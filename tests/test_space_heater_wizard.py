"""Tests for the SpaceHeaterWizard H4 honesty fix + cap preservation.

H4 (finding H-1 of the 2026-05-15 mining-economics / space-heater
audit): the wizard collected a ``target_wattage``, echoed it at the
confirm gate, then the apply path wrote only voltage + fan and silently
discarded the wattage. These tests pin the fix:

* the operator's wattage IS now carried through to
  :func:`apply_power_target` (the dcentrald ``[autotune.power_target]``
  PI controller) with ``home_mode=True``;
* the wattage target is **subordinate** to the load-bearing
  ``voltage <= 14500 mV`` / ``fan <= 30 PWM`` caps — a cap violation
  bails *before* any power-target write;
* the caps themselves are unchanged (exactly 14500 / 30);
* when the target is not DCENT_OS the wizard reports the wattage as
  *not applied with the reason* — no silent discard, no false claim.

The apply worker is normally a Textual ``@work`` coroutine; we drive
the underlying coroutine directly via ``_run_apply.__wrapped__`` (the
decorator preserves it) so no Pilot/App harness is needed.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.exploits.power_target_config import PowerTargetResult
from dcent_toolbox.tui.widgets.space_heater_wizard import (
    FAN_MAX_PWM_CAP,
    VOLTAGE_MV_CAP,
    SpaceHeaterWizard,
    _STEP_DONE,
    _STEP_VERIFY,
)


def _make_wizard(ip: str = "192.168.1.42") -> SpaceHeaterWizard:
    """Construct a wizard with the side-effecting Textual hooks stubbed
    out so the pure step machine + apply worker can run headless."""
    w = SpaceHeaterWizard(initial_target=ip)
    w._log_line = MagicMock()  # type: ignore[method-assign]
    w._advance = MagicMock()  # type: ignore[method-assign]
    # _run_verify is the next step after apply; stub it so the apply
    # worker terminates cleanly without a verify-mining round trip.
    w._run_verify = AsyncMock()  # type: ignore[method-assign]
    return w


async def _drive_apply(w: SpaceHeaterWizard) -> None:
    """Run the apply worker's underlying coroutine without Textual."""
    # Textual's @work decorator keeps the original coroutine reachable.
    coro_fn = getattr(w._run_apply, "__wrapped__", None)
    if coro_fn is None:  # pragma: no cover - defensive
        await w._run_apply()  # type: ignore[func-returns-value]
        return
    await coro_fn(w)


# ---------------------------------------------------------------------------
# Caps are unchanged (regression pins — do NOT relax)
# ---------------------------------------------------------------------------


def test_voltage_cap_is_exactly_14500():
    assert VOLTAGE_MV_CAP == 14500


def test_fan_cap_is_exactly_30():
    assert FAN_MAX_PWM_CAP == 30


def test_defaults_are_within_caps():
    w = SpaceHeaterWizard()
    assert w.voltage_mv <= VOLTAGE_MV_CAP
    assert w.fan_pwm <= FAN_MAX_PWM_CAP


# ---------------------------------------------------------------------------
# H4: the wattage is actually applied (not silently discarded)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wattage_is_carried_to_power_target_controller():
    w = _make_wizard()
    w._target_wattage = 1500

    fake_apply = AsyncMock(
        return_value=PowerTargetResult(
            ip=w._target_ip, success=True,
            message="[autotune.power_target] written", target_watts=1500,
            home_mode=True,
        )
    )
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        fake_apply,
    ), patch(
        "dcent_toolbox.core.detector.detect_firmware",
        AsyncMock(),
    ), patch(
        "dcent_toolbox.tui.tools.run_tool",
        AsyncMock(return_value=MagicMock(proof_ladder_state="config_written")),
    ):
        await _drive_apply(w)

    # The collected wattage reached apply_power_target — not discarded.
    assert fake_apply.await_count == 1
    _, kwargs = fake_apply.call_args
    assert kwargs["target_watts"] == 1500
    # Load-bearing: home_mode=True keeps the wattage subordinate to the
    # ≤14500 mV / ≤30 PWM clamp in the Rust controller.
    assert kwargs["home_mode"] is True
    assert w.power_target_applied is True


@pytest.mark.asyncio
async def test_apply_power_target_passes_the_miner_ip():
    w = _make_wizard("10.0.0.5")
    w._target_wattage = 900
    fake_apply = AsyncMock(
        return_value=PowerTargetResult(
            ip="10.0.0.5", success=True, message="ok", target_watts=900,
            home_mode=True,
        )
    )
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        fake_apply,
    ), patch(
        "dcent_toolbox.core.detector.detect_firmware", AsyncMock()
    ), patch(
        "dcent_toolbox.tui.tools.run_tool",
        AsyncMock(return_value=MagicMock(proof_ladder_state="config_written")),
    ):
        await _drive_apply(w)
    miner_arg = fake_apply.call_args.args[0]
    assert miner_arg.ip == "10.0.0.5"


# ---------------------------------------------------------------------------
# H4: honest reporting when the channel is unavailable / non-DCENT_OS
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_non_dcentos_reports_not_applied_with_reason_no_false_claim():
    w = _make_wizard()
    w._target_wattage = 1200
    # apply_power_target self-gates on firmware; emulate its refusal.
    fake_apply = AsyncMock(
        return_value=PowerTargetResult(
            ip=w._target_ip, success=False,
            message="power-target controller is DCENT_OS-only (this target reports luxos)",
            target_watts=1200, home_mode=True,
        )
    )
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        fake_apply,
    ), patch(
        "dcent_toolbox.core.detector.detect_firmware", AsyncMock()
    ), patch(
        "dcent_toolbox.tui.tools.run_tool",
        AsyncMock(return_value=MagicMock(proof_ladder_state="config_written")),
    ):
        await _drive_apply(w)

    # Not silently discarded — explicitly marked NOT applied + reason.
    assert w.power_target_applied is False
    assert "DCENT_OS-only" in w.power_target_message
    # The truthful verdict suffix must NOT claim the wattage was held.
    suffix = w._power_target_verdict_suffix()
    assert "NOT applied" in suffix
    assert "held" not in suffix.lower()


@pytest.mark.asyncio
async def test_missing_ip_does_not_falsely_claim_wattage_applied():
    w = SpaceHeaterWizard(initial_target=None)
    w._log_line = MagicMock()  # type: ignore[method-assign]
    w._target_wattage = 800
    await w._apply_power_target()
    assert w.power_target_applied is False
    assert w.power_target_message
    assert "held" not in w._power_target_verdict_suffix().lower()


def test_verdict_suffix_truthful_for_each_state():
    w = SpaceHeaterWizard()
    # Not attempted.
    assert "not attempted" in w._power_target_verdict_suffix()
    # Applied -> may say "held"; must not say "NOT applied".
    w._power_target_applied = True
    s = w._power_target_verdict_suffix()
    assert "held" in s.lower()
    assert "NOT applied" not in s
    # Not applied -> must surface the reason, must not claim "held".
    w._power_target_applied = False
    w._power_target_message = "some reason"
    s = w._power_target_verdict_suffix()
    assert "NOT applied" in s
    assert "some reason" in s
    assert "held" not in s.lower()


# ---------------------------------------------------------------------------
# Cap subordination: a cap violation bails BEFORE any power-target write
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cap_violation_bails_before_power_target_write():
    """If voltage/fan somehow exceed the caps at apply time, the worker
    must bail at the defense-in-depth re-check WITHOUT ever reaching the
    wattage/power-target write. The wattage target can never override a
    cap."""
    w = _make_wizard()
    # Force an out-of-cap operating point past the input validators.
    w._voltage_mv = VOLTAGE_MV_CAP + 100
    w._fan_pwm = 20
    w._target_wattage = 1500

    fake_apply = AsyncMock()
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        fake_apply,
    ), patch(
        "dcent_toolbox.tui.tools.run_tool", AsyncMock()
    ):
        await _drive_apply(w)

    # Bailed: power-target NEVER called, verify never reached.
    fake_apply.assert_not_awaited()
    w._run_verify.assert_not_awaited()
    w._advance.assert_called_with(_STEP_DONE)
    assert w.power_target_applied is None  # never attempted


@pytest.mark.asyncio
async def test_fan_cap_violation_also_bails_before_power_target():
    w = _make_wizard()
    w._voltage_mv = 12500
    w._fan_pwm = FAN_MAX_PWM_CAP + 5
    w._target_wattage = 1500
    fake_apply = AsyncMock()
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        fake_apply,
    ), patch(
        "dcent_toolbox.tui.tools.run_tool", AsyncMock()
    ):
        await _drive_apply(w)
    fake_apply.assert_not_awaited()
    w._advance.assert_called_with(_STEP_DONE)


@pytest.mark.asyncio
async def test_within_cap_apply_advances_to_verify():
    """Sanity: the normal in-cap path still flows apply -> verify."""
    w = _make_wizard()
    w._voltage_mv = 12500
    w._fan_pwm = 25
    w._target_wattage = 1000
    with patch(
        "dcent_toolbox.exploits.power_target_config.apply_power_target",
        AsyncMock(return_value=PowerTargetResult(
            ip=w._target_ip, success=True, message="ok",
            target_watts=1000, home_mode=True,
        )),
    ), patch(
        "dcent_toolbox.core.detector.detect_firmware", AsyncMock()
    ), patch(
        "dcent_toolbox.tui.tools.run_tool",
        AsyncMock(return_value=MagicMock(proof_ladder_state="config_written")),
    ):
        await _drive_apply(w)
    w._advance.assert_called_with(_STEP_VERIFY)
    w._run_verify.assert_awaited_once()
