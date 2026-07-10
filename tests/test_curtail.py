"""Tests for `dcent curtail|sleep|wake` — core dispatch + CLI contract.

Coverage:
* per-vendor dispatch (WhatsMiner power_off / Avalon workmode / cgminer
  disablepool synthesis / LuxOS native verbs),
* unsupported-vendor honesty (DCENT_OS / BitAxe / unknown → `unsupported`,
  never a faked success),
* dry-run plan (no miner contact),
* JSON/CSV `confirmation_required` fail-closed (no --yes, no contact),
* batch over multiple targets,
* the curtail → state-saved → wake-restores round-trip (state file under
  a temp ~/.dcent honored via DCENT_HOME).

No live miners or PDUs are contacted: backends and the cgminer transport
are mocked; the state store is redirected to a temp dir.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import curtail as curtail_cmd
from dcent_toolbox.core import curtail as core
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------
class _FakeOpOutcome:
    """Mimics the backend OpOutcome (WhatsMiner/Avalon) shape."""

    def __init__(self, status: str, message: str = "", device_contact: bool = True):
        self.status = status
        self.message = message
        self.device_contact = device_contact

    @property
    def ok(self) -> bool:
        return self.status == "success"


class _FakeCgResult:
    """Mimics a cgminer CgResult (status is an enum-like with .value)."""

    class _Status:
        def __init__(self, value: str):
            self.value = value

    def __init__(self, value: str, message: str = ""):
        self.status = self._Status(value)
        self.message = message

    @property
    def ok(self) -> bool:
        return self.status.value == "success"


class _FakeWhatsMinerBackend:
    def __init__(self):
        self.calls: list[str] = []

    async def power_off_op(self, miner, *, respbefore: bool = True):
        self.calls.append("power_off")
        return _FakeOpOutcome("success", "power_off ok")

    async def power_on_op(self, miner):
        self.calls.append("power_on")
        return _FakeOpOutcome("success", "power_on ok")

    async def set_power_mode_op(self, miner, mode):
        self.calls.append(f"set_power_mode:{mode}")
        return _FakeOpOutcome("success", f"set_power_mode {mode} ok")


class _FakeAvalonBackend:
    def __init__(self, prior_workmode: str | None = "2"):
        self.calls: list[str] = []
        self._prior = prior_workmode

    async def get_config(self, miner, key):
        return self._prior

    async def set_workmode_op(self, miner, mode):
        self.calls.append(f"set_workmode:{mode}")
        return _FakeOpOutcome("success", f"workmode {mode} ok")


_LUXOS_DEFAULT_REPLY = {"STATUS": [{"STATUS": "S"}]}


class _FakeLuxOSBackend:
    def __init__(self, reply=_LUXOS_DEFAULT_REPLY):
        # `reply=None` is a real test case (API returned nothing → fallback).
        self.calls: list[str] = []
        self._reply = reply

    async def _api_command(self, miner, command, parameter=None, timeout: float = 5.0):
        self.calls.append(command)
        return self._reply


class _FakeUnsupportedBackend:
    """A backend with no power ops (e.g. DCENT_OS / generic)."""


def _miner(ip="192.168.1.10", fw=FirmwareType.STOCK_WHATSMINER) -> Miner:
    return Miner(ip=ip, firmware=fw)


@pytest.fixture(autouse=True)
def _isolate_state(monkeypatch, tmp_path):
    """Redirect ~/.dcent to a temp dir so no real state file is touched."""
    monkeypatch.setenv("DCENT_HOME", str(tmp_path))
    yield


# ---------------------------------------------------------------------------
# Core dispatch — per vendor
# ---------------------------------------------------------------------------
def test_whatsminer_curtail_calls_power_off_and_records_state(monkeypatch):
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.ok
    assert outcome.status == core.CURTAIL_SUCCESS
    assert outcome.op == "power_off"
    assert backend.calls == ["power_off"]
    # State recorded for wake.
    state = core.get_pre_curtail_state(miner.ip)
    assert state is not None
    assert state["verb"] == core.VERB_CURTAIL


def test_whatsminer_sleep_uses_low_power_mode(monkeypatch):
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_SLEEP))

    assert outcome.ok
    assert "set_power_mode" in outcome.op
    assert backend.calls == ["set_power_mode:low"]


def test_avalon_curtail_uses_low_workmode_and_reads_prior(monkeypatch):
    backend = _FakeAvalonBackend(prior_workmode="2")
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_CANAAN)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.ok
    assert backend.calls == ["set_workmode:0"]
    # The prior workmode (2) was captured so wake can restore it.
    state = core.get_pre_curtail_state(miner.ip)
    assert state["prior_mode"] == "2"


def test_cgminer_synthesis_disables_pool_for_braiins(monkeypatch):
    backend = _FakeUnsupportedBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)

    disable_calls: list[Any] = []
    restart_calls: list[str] = []

    async def fake_disable(ip, pool_id):
        disable_calls.append((ip, pool_id))
        return _FakeCgResult("success", "disabled")

    async def fake_restart(ip):
        restart_calls.append(ip)
        return _FakeCgResult("success")

    from dcent_toolbox.transport import cgminer_api

    monkeypatch.setattr(cgminer_api, "disable_pool", fake_disable)
    monkeypatch.setattr(cgminer_api, "restart", fake_restart)

    miner = _miner(fw=FirmwareType.BRAIINSOS)
    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.ok
    assert outcome.op == "disablepool|0"
    assert disable_calls == [(miner.ip, 0)]
    assert restart_calls == [miner.ip]  # best-effort restart fired


def test_luxos_uses_native_curtail_verb(monkeypatch):
    backend = _FakeLuxOSBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.LUXOS)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.ok
    assert outcome.op == "luxminer:curtail"
    assert backend.calls == ["curtail"]


def test_luxos_falls_back_to_cgminer_when_native_unavailable(monkeypatch):
    backend = _FakeLuxOSBackend(reply=None)  # API returns nothing
    monkeypatch.setattr(core, "get_backend", lambda m: backend)

    from dcent_toolbox.transport import cgminer_api

    async def fake_disable(ip, pool_id):
        return _FakeCgResult("success")

    async def fake_restart(ip):
        return _FakeCgResult("success")

    monkeypatch.setattr(cgminer_api, "disable_pool", fake_disable)
    monkeypatch.setattr(cgminer_api, "restart", fake_restart)

    miner = _miner(fw=FirmwareType.LUXOS)
    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.ok
    assert "cgminer" in outcome.op  # fell back


# ---------------------------------------------------------------------------
# Unsupported-vendor honesty
# ---------------------------------------------------------------------------
def test_dcentos_is_unsupported_not_faked(monkeypatch):
    monkeypatch.setattr(core, "get_backend", lambda m: _FakeUnsupportedBackend())
    miner = _miner(fw=FirmwareType.DCENTOS)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert not outcome.ok
    assert outcome.status == core.CURTAIL_UNSUPPORTED
    assert outcome.device_contact is False
    assert "dcentrald" in outcome.message.lower()


def test_bitaxe_is_unsupported(monkeypatch):
    monkeypatch.setattr(core, "get_backend", lambda m: _FakeUnsupportedBackend())
    miner = _miner(fw=FirmwareType.BITAXE)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_SLEEP))

    assert outcome.status == core.CURTAIL_UNSUPPORTED


def test_unknown_firmware_is_unsupported(monkeypatch):
    monkeypatch.setattr(core, "get_backend", lambda m: _FakeUnsupportedBackend())
    miner = _miner(fw=FirmwareType.UNKNOWN)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.status == core.CURTAIL_UNSUPPORTED


def test_backend_op_failure_maps_to_failed(monkeypatch):
    class _FailingWM(_FakeWhatsMinerBackend):
        async def power_off_op(self, miner, *, respbefore: bool = True):
            return _FakeOpOutcome("api-error", "device refused", device_contact=True)

    monkeypatch.setattr(core, "get_backend", lambda m: _FailingWM())
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert not outcome.ok
    assert outcome.status == core.CURTAIL_FAILED
    assert outcome.device_contact is True


def test_auth_denied_maps_through(monkeypatch):
    class _DeniedWM(_FakeWhatsMinerBackend):
        async def power_off_op(self, miner, *, respbefore: bool = True):
            return _FakeOpOutcome("auth-denied", "needs write API")

    monkeypatch.setattr(core, "get_backend", lambda m: _DeniedWM())
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.status == core.CURTAIL_AUTH_DENIED


def test_backend_exception_maps_to_unreachable(monkeypatch):
    class _Boom(_FakeWhatsMinerBackend):
        async def power_off_op(self, miner, *, respbefore: bool = True):
            raise OSError("connection refused")

    monkeypatch.setattr(core, "get_backend", lambda m: _Boom())
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    outcome = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))

    assert outcome.status == core.CURTAIL_UNREACHABLE
    assert outcome.device_contact is False


# ---------------------------------------------------------------------------
# Round-trip: curtail -> state saved -> wake restores
# ---------------------------------------------------------------------------
def test_whatsminer_curtail_then_wake_round_trip(monkeypatch):
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    curtailed = asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))
    assert curtailed.ok
    assert core.get_pre_curtail_state(miner.ip) is not None

    woke = asyncio.run(core.execute_curtail(miner, core.VERB_WAKE))
    assert woke.ok
    assert woke.op == "power_on"  # curtail used power_off → wake = power_on
    # State cleared after a successful wake.
    assert core.get_pre_curtail_state(miner.ip) is None


def test_whatsminer_sleep_then_wake_restores_normal_power(monkeypatch):
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_WHATSMINER)

    asyncio.run(core.execute_curtail(miner, core.VERB_SLEEP))
    woke = asyncio.run(core.execute_curtail(miner, core.VERB_WAKE))

    assert woke.ok
    # Slept via low power mode → wake restores normal power.
    assert woke.op == "set_power_mode(normal)"


def test_avalon_curtail_then_wake_restores_recorded_workmode(monkeypatch):
    backend = _FakeAvalonBackend(prior_workmode="3")
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(fw=FirmwareType.STOCK_CANAAN)

    asyncio.run(core.execute_curtail(miner, core.VERB_CURTAIL))
    woke = asyncio.run(core.execute_curtail(miner, core.VERB_WAKE))

    assert woke.ok
    # Restored the workmode captured at curtail time (3), not a default.
    assert backend.calls[-1] == "set_workmode:3"
    assert woke.restored_from == "3"


def test_wake_with_no_recorded_state_uses_vendor_resume(monkeypatch):
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    miner = _miner(ip="192.168.1.55", fw=FirmwareType.STOCK_WHATSMINER)

    # No prior curtail recorded → wake should still resume (power_on).
    woke = asyncio.run(core.execute_curtail(miner, core.VERB_WAKE))

    assert woke.ok
    assert woke.op == "power_on"


def test_state_file_path_honors_dcent_home(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_HOME", str(tmp_path))
    assert core.state_file_path() == tmp_path / ".dcent" / "curtail-state.json"


# ---------------------------------------------------------------------------
# CLI command: registration + dry-run + confirmation + batch
# ---------------------------------------------------------------------------
def test_register_adds_all_three_verbs():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    curtail_cmd.register(sub)
    for verb in ("curtail", "sleep", "wake"):
        assert verb in sub.choices


def _args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        target_list=None,
        dry_run=False,
        yes=True,
        output_format="json",
        password=None,
        concurrency=10,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def test_cli_dry_run_does_not_contact_miner(monkeypatch, capsys):
    monkeypatch.setattr(
        curtail_cmd, "get_targets", lambda args: [_miner(fw=FirmwareType.STOCK_WHATSMINER)]
    )

    def _boom(*a, **k):
        raise AssertionError("dry-run must not contact the miner")

    monkeypatch.setattr(curtail_cmd, "execute_curtail", _boom)
    monkeypatch.setattr(curtail_cmd, "detect_firmware", _boom)

    curtail_cmd._run_verb(_args(dry_run=True), core.VERB_CURTAIL)

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["status"] == core.CURTAIL_DRY_RUN
    assert row["proof_ladder_state"] == "dry_run_ready"
    assert row["device_contact"] is False


def test_cli_json_without_yes_is_confirmation_required(monkeypatch, capsys):
    monkeypatch.setattr(
        curtail_cmd, "get_targets", lambda args: [_miner(fw=FirmwareType.STOCK_WHATSMINER)]
    )

    def _boom(*a, **k):
        raise AssertionError("confirmation_required must not contact the miner")

    monkeypatch.setattr(curtail_cmd, "execute_curtail", _boom)
    monkeypatch.setattr(curtail_cmd, "detect_firmware", _boom)

    curtail_cmd._run_verb(_args(yes=False), core.VERB_CURTAIL)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["status"] == core.CURTAIL_CONFIRMATION_REQUIRED
    assert row["success"] is False
    assert row["device_contact"] is False


def test_cli_no_targets_emits_empty_envelope(monkeypatch, capsys):
    monkeypatch.setattr(curtail_cmd, "get_targets", lambda args: [])
    curtail_cmd._run_verb(_args(), core.VERB_CURTAIL)
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"results": []}


def test_cli_batch_executes_per_target(monkeypatch, capsys):
    miners = [
        _miner(ip="192.168.1.10", fw=FirmwareType.STOCK_WHATSMINER),
        _miner(ip="192.168.1.11", fw=FirmwareType.DCENTOS),
    ]
    monkeypatch.setattr(curtail_cmd, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        return miner

    monkeypatch.setattr(curtail_cmd, "detect_firmware", fake_detect)

    async def fake_exec(miner, verb):
        if miner.firmware == FirmwareType.STOCK_WHATSMINER:
            return core.CurtailOutcome(
                ip=miner.ip, verb=verb, status=core.CURTAIL_SUCCESS,
                firmware="stock_whatsminer", op="power_off", device_contact=True,
            )
        return core.CurtailOutcome(
            ip=miner.ip, verb=verb, status=core.CURTAIL_UNSUPPORTED,
            firmware="dcentos", message="out of scope",
        )

    monkeypatch.setattr(curtail_cmd, "execute_curtail", fake_exec)

    curtail_cmd._run_verb(_args(targets=["192.168.1.10", "192.168.1.11"]), core.VERB_CURTAIL)

    payload = json.loads(capsys.readouterr().out)
    rows = {r["ip"]: r for r in payload["results"]}
    assert rows["192.168.1.10"]["status"] == core.CURTAIL_SUCCESS
    assert rows["192.168.1.11"]["status"] == core.CURTAIL_UNSUPPORTED
    # Honest: the unsupported target is NOT reported as success.
    assert rows["192.168.1.11"]["success"] is False


def test_cli_csv_output_has_all_fields(monkeypatch, capsys):
    monkeypatch.setattr(
        curtail_cmd, "get_targets", lambda args: [_miner(fw=FirmwareType.STOCK_WHATSMINER)]
    )

    async def fake_detect(miner, password=None):
        return miner

    async def fake_exec(miner, verb):
        return core.CurtailOutcome(
            ip=miner.ip, verb=verb, status=core.CURTAIL_SUCCESS,
            firmware="stock_whatsminer", op="power_off", device_contact=True,
        )

    monkeypatch.setattr(curtail_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(curtail_cmd, "execute_curtail", fake_exec)

    curtail_cmd._run_verb(_args(output_format="csv"), core.VERB_CURTAIL)

    out = capsys.readouterr().out
    reader = list(csv.DictReader(io.StringIO(out)))
    assert len(reader) == 1
    assert reader[0]["status"] == core.CURTAIL_SUCCESS
    assert set(curtail_cmd._FIELDNAMES).issubset(reader[0].keys())


def test_cli_wake_round_trip_through_command_layer(monkeypatch, capsys):
    """End-to-end: curtail then wake through _run_verb with the real core."""
    backend = _FakeWhatsMinerBackend()
    monkeypatch.setattr(core, "get_backend", lambda m: backend)
    monkeypatch.setattr(
        curtail_cmd, "get_targets",
        lambda args: [_miner(fw=FirmwareType.STOCK_WHATSMINER)],
    )

    async def fake_detect(miner, password=None):
        return miner

    monkeypatch.setattr(curtail_cmd, "detect_firmware", fake_detect)

    # curtail
    curtail_cmd._run_verb(_args(), core.VERB_CURTAIL)
    curtail_payload = json.loads(capsys.readouterr().out)
    assert curtail_payload["results"][0]["status"] == core.CURTAIL_SUCCESS
    assert core.get_pre_curtail_state("192.168.1.10") is not None

    # wake
    curtail_cmd._run_verb(_args(), core.VERB_WAKE)
    wake_payload = json.loads(capsys.readouterr().out)
    assert wake_payload["results"][0]["status"] == core.CURTAIL_SUCCESS
    assert core.get_pre_curtail_state("192.168.1.10") is None
