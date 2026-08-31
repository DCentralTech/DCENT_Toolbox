"""Tests for `dcent tune` CLI structured output and proof scope.

Four subcommands:
- `tune get` — read-only; target_observed_tuning / target_unreachable.
- `tune profile` and `tune set` — write; tune_command_acknowledged /
  tune_command_failed / target_unreachable.
- `tune profiles` — local-only listing, no network.

verification_state is always not_attempted for both write subcommands —
the live on-chip frequency/voltage is never read back, so backend ACK
cannot be promoted to "the chip is now running at the requested
frequency".
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import tune
from dcent_toolbox.core.miner import Miner


class _FakeTuneResult:
    def __init__(
        self,
        ip: str,
        success: bool,
        message: str,
        profile: str = "",
        applied: dict | None = None,
        needs_restart: bool = False,
    ):
        self.ip = ip
        self.success = success
        self.message = message
        self.profile = profile
        self.previous = {}
        self.applied = applied or {}
        self.needs_restart = needs_restart

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "success": self.success,
            "message": self.message,
            "profile": self.profile,
            "previous": self.previous,
            "applied": self.applied,
            "needs_restart": self.needs_restart,
        }


def _get_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _profile_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        profile="eco",
        restart=False,
        dry_run=False,
        yes=True,
        output_format="json",
        power_target=None,
        power_target_home_mode=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _set_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        freq="500",
        voltage="0850",
        restart=False,
        dry_run=False,
        yes=True,
        output_format="json",
        power_target=None,
        power_target_home_mode=False,
        tuner_mode=None,
        target_watts=None,
        target_ths=None,
        freq_min_mhz=400,
        freq_max_mhz=800,
        hashrate_quota=None,
        quota_fraction=None,
        quota_absolute_ths=None,
        rated_max_ths=None,
        rated_max_watts=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# tune get
# ---------------------------------------------------------------------------


def test_run_get_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(tune, "get_targets", lambda args: [])

    tune.run_get(_get_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_get_dry_run_does_not_contact_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)

    async def fail_get(*args, **kwargs):
        raise AssertionError("get_current_tuning must not run during --dry-run")

    monkeypatch.setattr(tune, "get_current_tuning", fail_get)

    tune.run_get(_get_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["tune_get_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert "auto-tuners" in row["detail"]


def test_run_get_tuning_read_emits_tuning_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_get(miner, password=None):
        return {"frequency": "650", "voltage": "0900"}

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "get_current_tuning", fake_get)

    tune.run_get(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["tune_get_state"] == "tuning_read"
    assert row["proof_scope"] == "target_observed_tuning"
    assert row["frequency"] == "650"
    assert row["voltage"] == "0900"
    assert "tuning" in row
    assert row["tuning"] == {"frequency": "650", "voltage": "0900"}


def test_run_get_target_unreachable_emits_failure_row(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_get(miner, password=None):
        raise RuntimeError("SSH timeout")

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "get_current_tuning", fake_get)

    tune.run_get(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_get_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "tuning" not in row


# ---------------------------------------------------------------------------
# tune profile
# ---------------------------------------------------------------------------


def test_run_profile_dry_run_does_not_write(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)

    async def fail_apply(*args, **kwargs):
        raise AssertionError("apply_profile must not run during --dry-run")

    monkeypatch.setattr(tune, "apply_profile", fail_apply)

    tune.run_profile(_profile_args(dry_run=True, restart=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["tune_write_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["operation"] == "profile"
    assert row["profile"] == "eco"
    assert "and restart mining daemon" in row["detail"]


def test_run_profile_acknowledged_emits_command_acknowledged(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply(miner, profile, password=None, restart=False):
        return _FakeTuneResult(
            "192.168.1.10",
            True,
            "profile applied",
            profile=profile.value,
            applied={"freq": "500", "voltage": "0850"},
            needs_restart=True,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_profile", fake_apply)

    tune.run_profile(_profile_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["tune_write_state"] == "command_acknowledged"
    assert row["proof_scope"] == "tune_command_acknowledged"
    assert row["verification_state"] == "not_attempted"
    assert row["operation"] == "profile"
    assert row["profile"] == "eco"
    assert row["requested_frequency"] == "500"
    assert row["requested_voltage"] == "0850"
    assert row["needs_restart"] is True
    assert "Backend wrote tuning config" in row["detail"]


def test_run_profile_rejected_emits_command_failed(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply(miner, profile, password=None, restart=False):
        return _FakeTuneResult(
            "192.168.1.10",
            False,
            "Profile 'eco' not available for unknown",
            profile=profile.value,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_profile", fake_apply)

    tune.run_profile(_profile_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"
    assert row["proof_scope"] == "tune_command_failed"


def test_run_profile_target_unreachable_emits_target_unreachable(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("conn refused")

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)

    tune.run_profile(_profile_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["tune_write_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"


# ---------------------------------------------------------------------------
# tune set
# ---------------------------------------------------------------------------


def test_run_set_without_freq_or_voltage_emits_failure(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)

    tune.run_set(_set_args(freq=None, voltage=None))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "failed"
    assert "--freq, --voltage, --power-target, and/or --tuner-mode" in row["detail"]


def test_run_set_dry_run_does_not_write(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)

    async def fail_apply(*args, **kwargs):
        raise AssertionError("apply_custom must not run during --dry-run")

    monkeypatch.setattr(tune, "apply_custom", fail_apply)

    tune.run_set(_set_args(dry_run=True, freq="600", voltage="0900", restart=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["tune_write_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["operation"] == "set"
    assert row["profile"] == "custom"
    assert row["requested_frequency"] == "600"
    assert row["requested_voltage"] == "0900"
    assert "with restart" in row["detail"]


def test_run_set_acknowledged_uses_not_attempted_verification(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply(miner, frequency=None, voltage=None, password=None, restart=False):
        return _FakeTuneResult(
            "192.168.1.10",
            True,
            "custom tuning written",
            applied={"freq": frequency, "voltage": voltage},
            needs_restart=False,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_custom", fake_apply)

    tune.run_set(_set_args(freq="600", voltage="0875"))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["tune_write_state"] == "command_acknowledged"
    assert row["proof_scope"] == "tune_command_acknowledged"
    # CRITICAL — automation cannot promote ACK to "running at requested freq".
    assert row["verification_state"] == "not_attempted"
    assert row["requested_frequency"] == "600"
    assert row["requested_voltage"] == "0875"


# ---------------------------------------------------------------------------
# tune profiles (local-only)
# ---------------------------------------------------------------------------


def test_run_list_profiles_json_emits_envelope_with_profiles(capsys):
    args = argparse.Namespace(model="s9", output_format="json")

    tune.run_list_profiles(args)

    payload = json.loads(capsys.readouterr().out)
    assert payload["model"] == "s9"
    assert payload["model_key"] == "s9"
    assert any(p["profile"] == "silent" for p in payload["profiles"])
    assert any(p["profile"] == "turbo" for p in payload["profiles"])
    silent = next(p for p in payload["profiles"] if p["profile"] == "silent")
    assert "Home mining" in silent["use_case"]


def test_run_list_profiles_unknown_model_falls_back_to_s9(capsys):
    """`get_model_key` defaults to "s9" for any unknown model — the
    listing surfaces that model_key so automation knows which profile
    set actually applies (rather than silently believing it got profiles
    for the requested model).
    """
    args = argparse.Namespace(model="nonsense-model", output_format="json")

    tune.run_list_profiles(args)

    payload = json.loads(capsys.readouterr().out)
    assert payload["model"] == "nonsense-model"
    assert payload["model_key"] == "s9"
    # Profiles are still populated — they're the s9 fallback set.
    profiles = {p["profile"] for p in payload["profiles"]}
    assert {"silent", "eco", "stock", "turbo"} <= profiles


def test_run_list_profiles_s21xp_refuses_base_s21_inheritance(capsys):
    args = argparse.Namespace(model="Antminer S21 XP", output_format="json")

    tune.run_list_profiles(args)

    payload = json.loads(capsys.readouterr().out)
    assert payload["model_key"] == "s21xp"
    assert payload["profiles"] == []
    assert "No profiles available" in payload["detail"]


@pytest.mark.parametrize(
    ("model", "model_key"),
    [("Antminer S19 XP", "s19xp"), ("Antminer S19j XP", "s19jxp")],
)
def test_run_list_profiles_x19xp_refuses_s19_inheritance(capsys, model, model_key):
    args = argparse.Namespace(model=model, output_format="json")

    tune.run_list_profiles(args)

    payload = json.loads(capsys.readouterr().out)
    assert payload["model_key"] == model_key
    assert payload["profiles"] == []
    assert "No profiles available" in payload["detail"]


def test_run_list_profiles_csv_emits_csv_table(capsys):
    args = argparse.Namespace(model="s9", output_format="csv")

    tune.run_list_profiles(args)

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) >= 4  # silent / eco / stock / turbo
    profiles = {row["profile"] for row in parsed}
    assert {"silent", "eco", "stock", "turbo"} <= profiles


# ---------------------------------------------------------------------------
# Supremacy S5-02 — --tuner-mode happy-path + rejection coverage
# ---------------------------------------------------------------------------


class _FakeTunerModeResult:
    def __init__(self, ip: str, success: bool, message: str, mode: str = ""):
        self.ip = ip
        self.success = success
        self.message = message
        self.mode = mode
        self.needs_restart = True


def _patch_for_tuner_mode(
    monkeypatch,
    *,
    tm_result: _FakeTunerModeResult | None = None,
    custom_result: _FakeTuneResult | None = None,
):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply_custom(miner, frequency=None, voltage=None, password=None, restart=False):
        return custom_result or _FakeTuneResult(
            "192.168.1.10",
            True,
            "custom tuning written",
            applied={"freq": frequency, "voltage": voltage},
        )

    async def fake_apply_tuner_mode(miner, mode, **kwargs):
        return tm_result or _FakeTunerModeResult(
            "192.168.1.10",
            True,
            f"[autotune] mode written: {mode}",
            mode=mode,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_custom", fake_apply_custom)
    monkeypatch.setattr(tune, "apply_tuner_mode", fake_apply_tuner_mode)
    return miner


def test_tuner_mode_performance_happy_path(capsys, monkeypatch):
    _patch_for_tuner_mode(monkeypatch)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="performance",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["tune_write_state"] == "command_acknowledged"
    assert "tuner_mode" in row["detail"]
    assert "performance" in row["detail"]


def test_tuner_mode_performance_rejected_by_apply(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "TunerMode is DCENT_OS-only",
            mode="performance",
        ),
    )
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="performance",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"


# ---------------------------------------------------------------------------
# ePIC UMC OS V1.18.2 analog — `--hashrate-quota` / `--quota-*` surface
# ---------------------------------------------------------------------------


def test_hashrate_quota_sugar_auto_selects_mode_and_passes_fraction(capsys, monkeypatch):
    """`--hashrate-quota 0.6` (no explicit --tuner-mode) must auto-select
    mode=hashrate-quota and forward the fraction to apply_tuner_mode."""
    captured: dict[str, Any] = {}
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply_tuner_mode(miner, mode, **kwargs):
        captured["mode"] = mode
        captured.update(kwargs)
        return _FakeTunerModeResult(
            "192.168.1.10",
            True,
            f"[autotune] mode written: {mode}",
            mode=mode,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_tuner_mode", fake_apply_tuner_mode)

    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode=None,
            hashrate_quota=0.6,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["success"] is True
    # Sugar must have auto-selected the mode...
    assert captured["mode"] == "hashrate-quota"
    # ...and forwarded the fraction (NOT as target_watts — proving it
    # is the quota knob, delegated daemon-side to the PI controller).
    assert captured["quota_fraction"] == 0.6
    assert captured["quota_absolute_ths"] is None


def test_hashrate_quota_absolute_ths_passthrough(capsys, monkeypatch):
    captured: dict[str, Any] = {}
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(tune, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_apply_tuner_mode(miner, mode, **kwargs):
        captured["mode"] = mode
        captured.update(kwargs)
        return _FakeTunerModeResult(
            "192.168.1.10",
            True,
            "ok",
            mode=mode,
        )

    monkeypatch.setattr(tune, "detect_firmware", fake_detect)
    monkeypatch.setattr(tune, "apply_tuner_mode", fake_apply_tuner_mode)

    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode=None,
            quota_absolute_ths=42.5,
            rated_max_ths=110.0,
            rated_max_watts=3250,
        )
    )
    json.loads(capsys.readouterr().out)
    assert captured["mode"] == "hashrate-quota"
    assert captured["quota_absolute_ths"] == 42.5
    assert captured["rated_max_ths"] == 110.0
    assert captured["rated_max_watts"] == 3250


def test_tuner_mode_power_target_happy_path(capsys, monkeypatch):
    monkeypatch.setattr(
        tune,
        "apply_power_target",
        # Pretend the [autotune.power_target] block was also written
        # so the chained call doesn't downgrade success.
        lambda *a, **kw: _async_ok_power_target(),
    )
    _patch_for_tuner_mode(monkeypatch)
    # Need the helper to be awaitable.

    async def fake_pt(miner, target_watts=0, home_mode=False, password=None):
        from dcent_toolbox.unlocks.power_target_config import PowerTargetResult

        return PowerTargetResult(
            ip=miner.ip,
            success=True,
            message="pt ok",
            target_watts=target_watts,
            home_mode=home_mode,
        )

    monkeypatch.setattr(tune, "apply_power_target", fake_pt)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="power-target",
            target_watts=1000,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["tune_write_state"] == "command_acknowledged"
    assert "power-target" in row["detail"]


def _async_ok_power_target():
    """Sentinel used only in monkeypatch debug — real fake is below."""
    return None


def test_tuner_mode_power_target_rejected(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "power-target requires --target-watts >= 0",
            mode="power-target",
        ),
    )

    async def fake_pt(miner, target_watts=0, home_mode=False, password=None):
        from dcent_toolbox.unlocks.power_target_config import PowerTargetResult

        return PowerTargetResult(
            ip=miner.ip,
            success=True,
            message="pt ok",
            target_watts=target_watts,
            home_mode=home_mode,
        )

    monkeypatch.setattr(tune, "apply_power_target", fake_pt)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="power-target",
            target_watts=1000,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"


def test_tuner_mode_hashrate_target_happy_path(capsys, monkeypatch):
    _patch_for_tuner_mode(monkeypatch)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="hashrate-target",
            target_ths=14.0,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert "hashrate-target" in row["detail"]


def test_tuner_mode_hashrate_target_rejected(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "hashrate-target requires --target-ths > 0",
            mode="hashrate-target",
        ),
    )
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="hashrate-target",
            target_ths=14.0,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"


def test_tuner_mode_manual_happy_path(capsys, monkeypatch):
    _patch_for_tuner_mode(monkeypatch)
    tune.run_set(
        _set_args(
            freq="525",
            voltage="13500",
            tuner_mode="manual",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert "manual" in row["detail"]


def test_tuner_mode_manual_rejected(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "manual requires --freq > 0",
            mode="manual",
        ),
    )
    tune.run_set(
        _set_args(
            freq="525",
            voltage="13500",
            tuner_mode="manual",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"


def test_tuner_mode_efficiency_happy_path(capsys, monkeypatch):
    _patch_for_tuner_mode(monkeypatch)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="efficiency",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert "efficiency" in row["detail"]


def test_tuner_mode_efficiency_rejected(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "TunerMode is DCENT_OS-only",
            mode="efficiency",
        ),
    )
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="efficiency",
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False


def test_tuner_mode_heater_happy_path(capsys, monkeypatch):
    _patch_for_tuner_mode(monkeypatch)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="heater",
            target_watts=800,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert "heater" in row["detail"]


def test_tuner_mode_heater_rejected(capsys, monkeypatch):
    _patch_for_tuner_mode(
        monkeypatch,
        tm_result=_FakeTunerModeResult(
            "192.168.1.10",
            False,
            "heater requires --target-watts > 0",
            mode="heater",
        ),
    )
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode="heater",
            target_watts=800,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["tune_write_state"] == "command_failed"


def test_tuner_mode_dry_run_does_not_write(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)

    async def fail_apply(*args, **kwargs):
        raise AssertionError("apply_tuner_mode must not run during --dry-run")

    monkeypatch.setattr(tune, "apply_tuner_mode", fail_apply)

    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            dry_run=True,
            tuner_mode="efficiency",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["tune_write_state"] == "dry_run_ready"
    assert "tuner-mode=efficiency" in row["detail"]


def test_run_set_no_freq_voltage_power_or_tuner_mode_fails(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(tune, "get_targets", lambda args: miners)
    tune.run_set(
        _set_args(
            freq=None,
            voltage=None,
            tuner_mode=None,
            power_target=None,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert "--tuner-mode" in row["detail"]
