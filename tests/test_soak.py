"""Wave I Lane C — tests for ``dcent soak`` (per-FSM live-soak harness).

All tests are offline: the pure plan/SLA/sample functions need no network,
and the observe-loop test monkeypatches ``httpx.get`` + ``time.sleep`` so no
live miner is contacted and runtime stays negligible.
"""

from __future__ import annotations

import argparse

import httpx as _httpx
import pytest

from dcent_toolbox.cli.commands import soak as soak_cmd


# ---------------------------------------------------------------------------
# FSM registry
# ---------------------------------------------------------------------------


def test_registry_has_six_fsms_sv2_last():
    names = soak_cmd.fsm_names()
    assert len(names) == 6
    # Matrix §8 enable order: supervisor first, SV2 last.
    assert names[0] == "thermal_supervisor"
    assert names[-1] == "sv2"


# ---------------------------------------------------------------------------
# build_plan
# ---------------------------------------------------------------------------


def test_build_plan_all_when_no_filter():
    plan = soak_cmd.build_plan("")
    assert [p["fsm"] for p in plan] == soak_cmd.fsm_names()
    # sv2 row points operators at a pool URL, not "true".
    assert plan[-1]["toml"].endswith("<sv2 pool url>")


def test_build_plan_filters_and_preserves_order():
    plan = soak_cmd.build_plan("sv2,thermal_supervisor")
    # Order follows the registry, not the filter string.
    assert [p["fsm"] for p in plan] == ["thermal_supervisor", "sv2"]


def test_build_plan_ignores_unknown_names():
    plan = soak_cmd.build_plan("not_a_real_fsm,bad_chip")
    assert [p["fsm"] for p in plan] == ["bad_chip"]


# ---------------------------------------------------------------------------
# status_sample
# ---------------------------------------------------------------------------


def test_status_sample_extracts_max_temp():
    payload = {
        "hashrate_ghs": 13500.0,
        "accepted": 50,
        "rejected": 1,
        "chains": [{"temp_c": 55.0}, {"temp_c": 61.5}, {"temp_c": 48.0}],
    }
    s = soak_cmd.status_sample(payload)
    assert s["hashrate_ghs"] == 13500.0
    assert s["max_temp_c"] == 61.5
    assert s["rejected"] == 1.0


def test_status_sample_tolerates_missing_fields():
    s = soak_cmd.status_sample({})
    assert s["hashrate_ghs"] == 0.0
    assert s["max_temp_c"] == 0.0


# ---------------------------------------------------------------------------
# evaluate_sla
# ---------------------------------------------------------------------------


def _sample(hr: float, temp: float, rej: float = 0.0) -> dict[str, float]:
    return {"hashrate_ghs": hr, "max_temp_c": temp, "rejected": rej}


def test_sla_pass_when_stable():
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 55.0), _sample(99.0, 58.0)])
    assert v["verdict"] == "PASS"
    assert v["reasons"] == []


def test_sla_fail_on_hashrate_drop():
    # 100 -> 80 is a 20% drop, past the 5% tolerance.
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 55.0), _sample(80.0, 55.0)])
    assert v["verdict"] == "FAIL"
    assert v["hashrate_ok"] is False


def test_sla_fail_on_hot_temp():
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 70.0)], hot_temp_c=65.0)
    assert v["verdict"] == "FAIL"
    assert v["temps_ok"] is False


def test_sla_fail_on_new_rejects():
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 55.0, rej=2.0), _sample(100.0, 55.0, rej=9.0)])
    assert v["verdict"] == "FAIL"
    assert v["rejects_ok"] is False


def test_sla_fail_on_no_samples():
    v = soak_cmd.evaluate_sla(100.0, [])
    assert v["verdict"] == "FAIL"


def test_sla_insufficient_data_on_zero_baseline():
    # S5-1: unit not mining at the first poll -> baseline 0 -> the old code's
    # hashrate floor was 0.0 so ANY reading trivially passed and the soak
    # returned PASS on a unit that never mined. Must now fail closed.
    v = soak_cmd.evaluate_sla(0.0, [_sample(0.0, 55.0), _sample(0.0, 55.0)])
    assert v["verdict"] == "INSUFFICIENT_DATA"
    assert v["hashrate_ok"] is False


def test_sla_insufficient_data_on_all_zero_temps():
    # S5-1: empty `chains` -> every max_temp_c is 0 -> the temp SLA was vacuous
    # (0 < hot_threshold always) so the old code passed with no thermal proof.
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 0.0), _sample(100.0, 0.0)])
    assert v["verdict"] == "INSUFFICIENT_DATA"
    assert v["temps_ok"] is False


def test_sla_insufficient_data_on_zero_final_hashrate():
    # S5-1: unit stopped mining by the end of the window.
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 55.0), _sample(0.0, 55.0)])
    assert v["verdict"] == "INSUFFICIENT_DATA"


def test_sla_pass_not_false_tripped_by_guard():
    # Real data (positive baseline + final + temps) still PASSes — the S5-1
    # data-adequacy guard must not false-trip on a genuinely healthy soak.
    v = soak_cmd.evaluate_sla(100.0, [_sample(100.0, 55.0), _sample(100.0, 58.0)])
    assert v["verdict"] == "PASS"


# ---------------------------------------------------------------------------
# run() — plan mode contacts nothing; observe mode is GET-only
# ---------------------------------------------------------------------------


def _args(**kw) -> argparse.Namespace:
    base = dict(
        miner_ip=None, fsm="", minutes=10, interval=0.001, port=8080,
        timeout=5.0, observe=False, max_iterations=0, output_format="json",
    )
    base.update(kw)
    return argparse.Namespace(func=soak_cmd.run, **base)


def test_plan_mode_exits_zero_and_contacts_nothing(monkeypatch, capsys):
    # Any httpx call in plan mode would be a bug — make it explode.
    def _boom(*a, **k):
        raise AssertionError("plan mode must not contact the miner")
    monkeypatch.setattr(_httpx, "get", _boom)
    with pytest.raises(SystemExit) as exc:
        soak_cmd.run(_args(observe=False))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert '"device_contact": "none"' in out


def test_observe_pass_verdict(monkeypatch):
    # CE-380: PASS now requires BOTH the SLA PASS AND proof the FSM is enabled.
    # Soak just thermal_supervisor and carry `configured_enabled: True` in the
    # payload (the same dict serves the /api/status poll and the enable-fetch,
    # since _fake_get ignores the url) so the enable-proof gate is satisfied.
    payloads = [
        {"hashrate_ghs": 100.0, "accepted": 10, "rejected": 0,
         "configured_enabled": True, "chains": [{"temp_c": 55.0}]},
        {"hashrate_ghs": 99.0, "accepted": 20, "rejected": 0,
         "configured_enabled": True, "chains": [{"temp_c": 57.0}]},
    ]
    calls = {"i": 0}

    class _Resp:
        def __init__(self, p): self._p = p
        def raise_for_status(self): pass
        def json(self): return self._p

    def _fake_get(url, timeout=None):
        p = payloads[min(calls["i"], len(payloads) - 1)]
        calls["i"] += 1
        return _Resp(p)

    monkeypatch.setattr(_httpx, "get", _fake_get)
    monkeypatch.setattr(soak_cmd.time, "sleep", lambda *_: None)
    with pytest.raises(SystemExit) as exc:
        soak_cmd.run(_args(miner_ip="203.0.113.36", fsm="thermal_supervisor",
                           observe=True, max_iterations=2))
    assert exc.value.code == 0  # PASS


# ---------------------------------------------------------------------------
# CE-380 — enable-proof gate (pure helpers + fail-closed wiring)
# ---------------------------------------------------------------------------


def test_enable_state_bool_str_int():
    assert soak_cmd.enable_state({"e": True}, "e") is True
    assert soak_cmd.enable_state({"e": False}, "e") is False
    assert soak_cmd.enable_state({"e": "on"}, "e") is True
    assert soak_cmd.enable_state({"e": "   "}, "e") is False
    assert soak_cmd.enable_state({"e": 1}, "e") is True
    assert soak_cmd.enable_state({"e": 0}, "e") is False
    assert soak_cmd.enable_state({}, "e") is None
    assert soak_cmd.enable_state(None, "e") is None


def test_enable_proof_pass_when_configured_enabled_true():
    plan = soak_cmd.build_plan("thermal_supervisor")
    proof = soak_cmd.evaluate_enable_proof(
        plan, {"/api/thermal/supervisor": {"configured_enabled": True}})
    assert proof["all_enabled"] is True


def test_enable_proof_fail_closed_when_field_absent():
    plan = soak_cmd.build_plan("thermal_supervisor")
    proof = soak_cmd.evaluate_enable_proof(
        plan, {"/api/thermal/supervisor": {"something_else": True}})
    assert proof["all_enabled"] is False
    assert any("not observable" in r for r in proof["reasons"])


def test_enable_proof_fail_closed_when_disabled():
    plan = soak_cmd.build_plan("thermal_supervisor")
    proof = soak_cmd.evaluate_enable_proof(
        plan, {"/api/thermal/supervisor": {"configured_enabled": False}})
    assert proof["all_enabled"] is False


def test_enable_proof_fail_closed_when_endpoint_none():
    plan = soak_cmd.build_plan("thermal_supervisor")
    proof = soak_cmd.evaluate_enable_proof(plan, {"/api/thermal/supervisor": None})
    assert proof["all_enabled"] is False


def test_combine_verdict_fsm_not_enabled_overrides_sla_pass():
    sla = {"verdict": "PASS", "reasons": []}
    proof = {"all_enabled": False, "fsm": {}, "reasons": ["x: not enabled"]}
    combined = soak_cmd.combine_observe_verdict(sla, proof)
    assert combined["verdict"] == "FSM_NOT_ENABLED"
    assert combined["enable_proof"] is proof


def test_combine_verdict_pass_requires_both():
    sla = {"verdict": "PASS", "reasons": []}
    proof = {"all_enabled": True, "fsm": {}, "reasons": []}
    combined = soak_cmd.combine_observe_verdict(sla, proof)
    assert combined["verdict"] == "PASS"
    assert combined["enable_proof"] is proof


def test_observe_fails_closed_when_fsm_not_enabled(monkeypatch):
    # CE-380: healthy telemetry but the supervisor payload lacks
    # `configured_enabled` → enable-proof fails closed → exit code 1.
    payloads = [
        {"hashrate_ghs": 100.0, "accepted": 10, "rejected": 0, "chains": [{"temp_c": 55.0}]},
        {"hashrate_ghs": 99.0, "accepted": 20, "rejected": 0, "chains": [{"temp_c": 57.0}]},
    ]
    calls = {"i": 0}

    class _Resp:
        def __init__(self, p): self._p = p
        def raise_for_status(self): pass
        def json(self): return self._p

    def _fake_get(url, timeout=None):
        p = payloads[min(calls["i"], len(payloads) - 1)]
        calls["i"] += 1
        return _Resp(p)

    monkeypatch.setattr(_httpx, "get", _fake_get)
    monkeypatch.setattr(soak_cmd.time, "sleep", lambda *_: None)
    with pytest.raises(SystemExit) as exc:
        soak_cmd.run(_args(miner_ip="203.0.113.36", fsm="thermal_supervisor",
                           observe=True, max_iterations=2))
    assert exc.value.code == 1  # fail closed


def test_observe_requires_miner_ip(monkeypatch):
    with pytest.raises(SystemExit) as exc:
        soak_cmd.run(_args(miner_ip=None, observe=True))
    assert exc.value.code == 2
