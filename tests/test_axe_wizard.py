"""Tests for :class:`AxeInstallWizard` and the screen-mixin launcher.

We avoid spinning up a full Textual App. The wizard's step machine and
``_build_invocation`` helper are pure-Python and can be exercised in
isolation; the screen-mixin's BitAxe target filter is similarly pure.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock

import pytest

from dcent_toolbox.tui.widgets.axe_wizard import (
    AxeInstallWizard,
    _MODE_OTA,
    _MODE_USB,
    _STEP_EXECUTE,
    _STEP_FIRMWARE,
    _STEP_PLAN,
    _STEP_SOURCE,
    _STEP_TARGET,
    _STEP_VERIFY,
)
from dcent_toolbox.tui.wave4_axe_screen_mixin import WizardLauncherMixin


# ---------------------------------------------------------------------------
# Step transitions / invocation building
# ---------------------------------------------------------------------------


def test_wizard_initial_step_is_target():
    w = AxeInstallWizard()
    assert w.step == _STEP_TARGET
    assert w.mode is None


def test_wizard_source_back_returns_to_target():
    # Source step (step 2) must offer a Back path so the operator is not
    # locked into the USB↔OTA mode picked on step 1.
    w = AxeInstallWizard()
    w._mode = _MODE_USB
    w._step = _STEP_SOURCE
    w._advance = MagicMock()  # type: ignore[method-assign]
    event = MagicMock()
    w._source_back(event)
    event.stop.assert_called_once()
    w._advance.assert_called_once_with(_STEP_TARGET)


def test_wizard_firmware_step_requires_companion_manifest(tmp_path):
    # A conventionally named update .bin without its signed -manifest.json
    # sibling must surface the missing-manifest error early.
    bin_path = tmp_path / "bitaxe-gamma-update.bin"
    bin_path.write_bytes(b"x")
    err = AxeInstallWizard._missing_companion_manifest(str(bin_path))
    assert err is not None
    assert "manifest" in err.lower()

    # Add the companion manifest → no error.
    (tmp_path / "bitaxe-gamma-manifest.json").write_text("{}", encoding="utf-8")
    assert AxeInstallWizard._missing_companion_manifest(str(bin_path)) is None


def test_wizard_firmware_step_unconventional_name_not_blocked(tmp_path):
    # A .bin that doesn't follow the -update/-factory.bin convention is not
    # hard-blocked on a companion manifest.
    bin_path = tmp_path / "custom.bin"
    bin_path.write_bytes(b"x")
    assert AxeInstallWizard._missing_companion_manifest(str(bin_path)) is None


def test_wizard_build_invocation_usb_mode():
    w = AxeInstallWizard()
    w._mode = _MODE_USB
    w._port = "COM7"
    w._chip = "esp32s3"
    w._baud = 460800
    w._erase = True
    w._firmware_path = "C:/builds/axe.bin"
    tool, args, targets = w._build_invocation()
    assert tool == "axe-flash-usb"
    assert targets == []
    assert args == {
        "port": "COM7",
        "firmware": "C:/builds/axe.bin",
        "baud": 460800,
        "chip": "esp32s3",
        "erase": True,
    }


def test_wizard_build_invocation_ota_mode_with_expected_version():
    w = AxeInstallWizard()
    w._mode = _MODE_OTA
    w._target_ip = "192.168.1.42"
    w._firmware_path = "/tmp/axe.bin"
    w._wait_for_reboot = True
    w._expected_version = "0.4.2"
    w._password = "hunter2"
    tool, args, targets = w._build_invocation()
    assert tool == "axe-ota"
    assert targets == ["192.168.1.42"]
    assert args["firmware"] == "/tmp/axe.bin"
    assert args["wait"] is True
    assert args["expected_version"] == "0.4.2"
    assert args["password"] == "hunter2"


def test_wizard_build_invocation_ota_omits_blank_optional_fields():
    w = AxeInstallWizard()
    w._mode = _MODE_OTA
    w._target_ip = "192.168.1.42"
    w._firmware_path = "/tmp/axe.bin"
    tool, args, targets = w._build_invocation()
    assert "expected_version" not in args
    assert "password" not in args


# ---------------------------------------------------------------------------
# Wave-4 audit MED-1 — failed plan must NOT proceed to Execute
# H1 canonicalisation — Execute is gated behind ProofLadderConfirm
# ---------------------------------------------------------------------------


def test_axe_wizard_authorise_blocked_when_plan_failed():
    """Y press at Plan step must NOT open the confirm modal nor advance
    if plan_result.ok is False.

    Failed plans (unreachable host, missing firmware file, port not
    present, etc.) must not flow into the destructive subprocess/POST.
    H1: the destructive Execute is gated behind ProofLadderConfirm —
    a failed plan must not even open that modal.
    """
    from dcent_toolbox.tui.tools import ToolResult

    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    # Failed plan result.
    w._plan_result = ToolResult(
        ok=False,
        proof_ladder_state="failed_before_upload",
        proof_scope="not_target_contacted",
        summary="firmware file not found",
        error="firmware path missing",
        targets=[],
    )
    w._open_execute_confirm = MagicMock()  # type: ignore[method-assign]
    w._advance = MagicMock()  # type: ignore[method-assign]
    # Y key fires the helper.
    w.action_authorise()
    assert not w._open_execute_confirm.called, (
        "Failed plan must not open the ProofLadderConfirm modal (MED-1)"
    )
    assert not w._advance.called
    assert w._step == _STEP_PLAN  # still on Plan


def test_ds4432u_warning_requires_its_own_acknowledgement():
    from textual.widgets import Checkbox
    from dcent_toolbox.tui.tools import ToolResult

    wizard = AxeInstallWizard()
    wizard._step = _STEP_PLAN
    wizard._plan_result = ToolResult(ok=True, proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted", summary="DS4432U electrical risk",
        rows=[{"risk_scope": "COM7@bitaxe-max@102@digest", "risk_warning": "DS4432U electrical risk"}])
    wizard._open_execute_confirm = MagicMock()
    wizard._show_inline_error = MagicMock()
    box = MagicMock(spec=Checkbox)
    box.value = False
    wizard.query_one_safe = MagicMock(return_value=box)
    wizard.action_authorise()
    wizard._open_execute_confirm.assert_not_called()
    box.value = True
    wizard.action_authorise()
    wizard._open_execute_confirm.assert_called_once()
    assert wizard._build_invocation()[1]["accept_ds4432u_risk"] == ["COM7@bitaxe-max@102@digest"]


def test_axe_wizard_authorise_opens_confirm_when_plan_ok():
    """Plan with ok=True opens the canonical ProofLadderConfirm modal
    (H1) — it does NOT inline-advance straight into Execute."""
    from dcent_toolbox.tui.tools import ToolResult

    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    w._plan_result = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=[],
    )
    w._open_execute_confirm = MagicMock()  # type: ignore[method-assign]
    w._advance = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    w._open_execute_confirm.assert_called_once_with()
    # The keypress itself must NOT advance — only the modal callback does.
    assert not w._advance.called


def test_axe_wizard_execute_entered_only_on_positive_modal_dismiss():
    """The Execute step is entered only when ProofLadderConfirm returns
    a non-None result (operator pressed Y in the modal). A None dismiss
    (operator cancelled) must keep the wizard on the Plan step."""
    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    w._advance = MagicMock()  # type: ignore[method-assign]

    # Operator cancelled the modal → None → stay put.
    w._after_execute_confirm(None)
    assert not w._advance.called

    # Operator authorised in the modal → non-None → advance to Execute.
    from dcent_toolbox.tui.tools import ToolResult

    w._after_execute_confirm(
        ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="execution_attempted_only",
            summary="done",
            targets=[],
        )
    )
    w._advance.assert_called_once_with(_STEP_EXECUTE)


def test_axe_wizard_dot78_requires_double_y_before_confirm():
    """OTA against the lab unit evidence-gap host requires a SECOND explicit
    Y before the ProofLadderConfirm modal even opens. Not bypassable."""
    from dcent_toolbox.tui.tools import ToolResult

    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    w._mode = _MODE_OTA
    w._target_ip = "203.0.113.78"
    w._firmware_path = "/tmp/axe.bin"
    w._plan_result = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=["203.0.113.78"],
    )
    assert w.has_evidence_gap_target is True
    w._open_execute_confirm = MagicMock()  # type: ignore[method-assign]

    # First Y — gate fires, modal NOT opened yet.
    w.action_authorise()
    assert not w._open_execute_confirm.called
    assert w._double_y_count == 1

    # Second Y — gate satisfied, modal opens.
    w.action_authorise()
    w._open_execute_confirm.assert_called_once_with()


def test_axe_wizard_non_dot78_target_opens_confirm_on_first_y():
    """A normal (non-lab unit) OTA target opens the confirm on the first Y —
    the double-Y gate is lab unit-scoped, not a blanket extra prompt."""
    from dcent_toolbox.tui.tools import ToolResult

    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    w._mode = _MODE_OTA
    w._target_ip = "192.168.1.42"
    w._plan_result = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan ok",
        targets=["192.168.1.42"],
    )
    assert w.has_evidence_gap_target is False
    w._open_execute_confirm = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    w._open_execute_confirm.assert_called_once_with()


def test_axe_wizard_authorise_blocked_when_plan_result_none():
    """No plan yet → cannot authorise. Operator must run plan first."""
    w = AxeInstallWizard()
    w._step = _STEP_PLAN
    w._plan_result = None
    w._open_execute_confirm = MagicMock()  # type: ignore[method-assign]
    w._advance = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    assert not w._open_execute_confirm.called
    assert not w._advance.called


# ---------------------------------------------------------------------------
# Screen-mixin BitAxe target filtering
# ---------------------------------------------------------------------------


class _FakeMiner:
    def __init__(self, ip, name, make, firmware="", backend_id=""):
        self.ip = ip
        self.name = name
        self.make = make
        self.firmware = firmware
        self.backend_id = backend_id


class _FakeDataSource:
    def __init__(self, devices):
        self._devices = devices

    def devices(self):
        return list(self._devices)


class _FakeScreen(WizardLauncherMixin):
    """Minimal stand-in for ``MainScreen`` that satisfies the mixin's
    ``self._resolved_targets()`` / ``self._data`` contract."""

    def __init__(self, devices, selected):
        self._data = _FakeDataSource(devices)
        self._selected = list(selected)
        self.app = MagicMock()
        self._output_panel = MagicMock()

    def _resolved_targets(self):
        return list(self._selected)

    def _start_output_panel(self, spec, targets):
        return None


def test_bitaxe_filter_keeps_bitaxe_and_drops_others():
    devices = [
        _FakeMiner("192.168.1.42", "axe-1", make="bitaxe", firmware="AxeOS"),
        _FakeMiner("192.168.1.43", "axe-2", make="bitaxe", firmware="DCENT_axe"),
        _FakeMiner("192.168.1.10", "s9", make="bitmain", firmware="DCENT_OS"),
    ]
    screen = _FakeScreen(devices, ["192.168.1.42", "192.168.1.10"])
    keep = screen.bitaxe_targets()
    assert keep == ["192.168.1.42"]


def test_bitaxe_filter_handles_enum_make_value():
    """A MinerMake enum surfaces via ``.value`` — make sure we still match."""
    fake_enum = MagicMock()
    fake_enum.value = "bitaxe"
    devices = [_FakeMiner("192.168.1.50", "axe-3", make=fake_enum)]
    screen = _FakeScreen(devices, ["192.168.1.50"])
    assert screen.bitaxe_targets() == ["192.168.1.50"]


def test_bitaxe_filter_uses_backend_id_when_make_missing():
    devices = [
        _FakeMiner("192.168.1.51", "axe-4", make=None, backend_id="bitaxe"),
    ]
    screen = _FakeScreen(devices, ["192.168.1.51"])
    assert screen.bitaxe_targets() == ["192.168.1.51"]


# ---------------------------------------------------------------------------
# Wizard launcher invokes app.push_screen
# ---------------------------------------------------------------------------


def test_launcher_pushes_axe_install_wizard():
    devices = [_FakeMiner("192.168.1.42", "axe-1", make="bitaxe")]
    screen = _FakeScreen(devices, ["192.168.1.42"])
    screen.open_axe_install_wizard()
    assert screen.app.push_screen.called
    args, _ = screen.app.push_screen.call_args
    wizard = args[0]
    assert isinstance(wizard, AxeInstallWizard)
    assert wizard._available_targets == ["192.168.1.42"]


def test_launcher_with_explicit_targets_respects_filter():
    devices = [
        _FakeMiner("192.168.1.42", "axe-1", make="bitaxe"),
        _FakeMiner("192.168.1.10", "s9", make="bitmain"),
    ]
    screen = _FakeScreen(devices, [])
    screen.open_axe_install_wizard(targets=["192.168.1.42", "192.168.1.10"])
    wizard = screen.app.push_screen.call_args[0][0]
    assert wizard._available_targets == ["192.168.1.42"]


# ---------------------------------------------------------------------------
# Wizard launcher swallows push_screen failures (e.g. headless test env)
# ---------------------------------------------------------------------------


def test_launcher_swallows_push_screen_errors():
    devices = [_FakeMiner("192.168.1.42", "axe-1", make="bitaxe")]
    screen = _FakeScreen(devices, ["192.168.1.42"])
    screen.app.push_screen.side_effect = RuntimeError("no app loop")
    # Should not raise.
    screen.open_axe_install_wizard()


# ---------------------------------------------------------------------------
# Bindings module is import-clean
# ---------------------------------------------------------------------------


def test_axe_bindings_module_exports_bindings_and_action():
    from dcent_toolbox.tui import wave4_axe_bindings

    assert wave4_axe_bindings.AXE_BINDINGS
    keys = {b.key for b in wave4_axe_bindings.AXE_BINDINGS}
    # Wave-4 audit MED-6: Ctrl+I is REMOVED (it's ASCII \t and was
    # eating Tab navigation in every modal). Only Ctrl+Shift+A remains.
    assert "ctrl+i" not in keys
    assert "ctrl+shift+a" in keys
    assert callable(wave4_axe_bindings.action_open_axe_wizard)


def test_app_bindings_do_not_intercept_tab():
    """Regression for wave-4 audit MED-6.

    No App-level binding should claim ``ctrl+i`` (== ASCII Tab) with
    ``priority=True`` — otherwise Tab navigation in modal forms breaks.
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI

    offenders = []
    for raw in DcentToolboxTUI.BINDINGS:
        # BINDINGS may contain either Binding objects or tuples.
        key = getattr(raw, "key", None)
        if key is None and isinstance(raw, tuple) and len(raw) >= 1:
            key = raw[0]
        if key == "ctrl+i":
            offenders.append(raw)
    assert not offenders, (
        f"Ctrl+I is still bound; will eat Tab. offenders={offenders}"
    )


def test_action_open_axe_wizard_calls_screen_hook():
    from dcent_toolbox.tui.wave4_axe_bindings import action_open_axe_wizard

    app = MagicMock()
    app.screen.open_axe_install_wizard = MagicMock()
    action_open_axe_wizard(app)
    assert app.screen.open_axe_install_wizard.called


def test_action_open_axe_wizard_safe_when_screen_lacks_hook():
    from dcent_toolbox.tui.wave4_axe_bindings import action_open_axe_wizard

    app = MagicMock()
    # No open_axe_install_wizard attribute — must not raise.
    del app.screen.open_axe_install_wizard
    action_open_axe_wizard(app)


# ---------------------------------------------------------------------------
# Registry integration (verifies wave4_axe_registry stays self-contained)
# ---------------------------------------------------------------------------


def test_wave4_axe_registry_is_fully_spliced():
    """Wave-4 audit TEST-3 refresh.

    Originally this test asserted no overlap between AXE_ENTRIES and
    the main registry. After the wave-4 splice, the axe entries ARE in
    the main registry by design — so the original premise is inverted.
    The correct invariant is: every AXE_ENTRY name appears in the
    spliced registry.
    """
    from dcent_toolbox.tui.tools import list_tools
    from dcent_toolbox.tui.tools.wave4_axe_registry import AXE_ENTRIES

    main_names = {s.name for s in list_tools()}
    axe_names = {e.spec.name for e in AXE_ENTRIES}
    assert axe_names.issubset(main_names), (
        f"axe entries missing from main registry: {axe_names - main_names}"
    )


def test_wave4_axe_registry_all_destructive_have_plan_mode():
    """Every destructive entry must support plan mode per RALPH 9G."""
    from dcent_toolbox.tui.tools.wave4_axe_registry import AXE_ENTRIES

    for entry in AXE_ENTRIES:
        if entry.spec.risk == "destructive":
            assert entry.spec.has_plan_mode, (
                f"{entry.spec.name} is destructive but missing plan mode"
            )
