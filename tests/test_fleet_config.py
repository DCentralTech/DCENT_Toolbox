# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fleet remote-config plan tests (the E5 tuning/cooling/export tail lane).

Planner unit tests for :mod:`dcent_toolbox.core.fleet_config` plus the
HTTP end-to-end contract of ``POST /api/fleet-batch/config`` and
``POST /api/fleet-batch/export`` over the real loopback service Harness
(``test_fleet_batch_service.py`` — no device contact; the only sockets
are loopback HTTP to the service itself).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.fleet_batch import BatchTarget
from dcent_toolbox.core.fleet_config import (
    EXPORT_FORMATS,
    REFUSAL_CONFIRMATION_REQUIRED,
    REFUSAL_FAN_DISABLE,
    REFUSAL_FAN_FLOOR,
    FleetConfigError,
    plan_device_export,
    plan_fleet_config,
)

TARGETS = [
    BatchTarget(ip="10.0.0.1", firmware_class="dcentos"),
    BatchTarget(ip="10.0.0.2", firmware_class="vnish"),
    BatchTarget(ip="10.0.0.3", firmware_class=""),  # unclassified
]

TUNING_PAYLOAD = {"mode": "power_target", "watts": 700}
COOLING_PAYLOAD = {"mode": "custom", "target_pwm": 40, "allow_loud": True}


# ---------------------------------------------------------------------------
# Planner: happy paths + the backend-supports-it law
# ---------------------------------------------------------------------------


def test_tuning_plan_shape_and_real_action():
    plan = plan_fleet_config("tuning", dict(TUNING_PAYLOAD), TARGETS)
    assert plan.mode == "dry-run"                       # dry-run is the default
    assert plan.supported_count == 1 and plan.unsupported_count == 2
    step = plan.steps[0]
    assert step.supported
    assert step.action == "PUT /api/autotuner/active"   # the REAL daemon route
    assert step.payload == TUNING_PAYLOAD               # the exact body echoed
    assert all(not s.supported and s.action == "" for s in plan.steps[1:])
    assert plan.manifest["authorizes_execution"] is False


def test_cooling_plan_shape_and_real_action():
    plan = plan_fleet_config("cooling", dict(COOLING_PAYLOAD), TARGETS)
    assert plan.steps[0].action == "POST /api/fan"      # the REAL daemon route
    assert "never zeroes the fan floor" in plan.manifest["cooling_safety"]
    assert "cooling_safety" not in plan_fleet_config(
        "tuning", dict(TUNING_PAYLOAD), TARGETS
    ).manifest


def test_backend_supports_it_law_is_per_class():
    reasons = {
        s.target_ip: s.reason for s in plan_fleet_config("tuning", dict(TUNING_PAYLOAD), TARGETS).steps
    }
    assert "unclassified target" in reasons["10.0.0.3"]
    assert "does not expose" in reasons["10.0.0.2"]
    assert "runs the DCENT daemon" in reasons["10.0.0.1"]


# ---------------------------------------------------------------------------
# Planner: the COOLING SAFETY law (named refusals, before vocabulary)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", [
    {"mode": "custom", "target_pwm": 0},                 # the daemon grammar
    {"mode": "custom", "target_pwm": "0"},               # string spelling
    {"mode": "custom", "target_pwm": 0.0},
    {"mode": "quiet", "fan_pct": 0},                     # NOT daemon vocabulary —
    {"mode": "quiet", "fan_pct_min": 0},                 # the law fires anyway
    {"mode": "quiet", "fan_floor_pct": 0},
])
def test_cooling_fan_floor_refuses_by_name(payload):
    with pytest.raises(FleetConfigError) as excinfo:
        plan_fleet_config("cooling", payload, TARGETS)
    assert excinfo.value.refusal == REFUSAL_FAN_FLOOR


@pytest.mark.parametrize("off", [False, "off", "disable", "disabled"])
def test_cooling_fan_controller_disable_refuses_by_name(off):
    with pytest.raises(FleetConfigError) as excinfo:
        plan_fleet_config("cooling", {"mode": "quiet", "fan_controller": off}, TARGETS)
    assert excinfo.value.refusal == REFUSAL_FAN_DISABLE


# ---------------------------------------------------------------------------
# Planner: the DRY-RUN law (execute needs the typed ack)
# ---------------------------------------------------------------------------


def test_execute_requires_typed_ack():
    with pytest.raises(FleetConfigError) as excinfo:
        plan_fleet_config("cooling", dict(COOLING_PAYLOAD), TARGETS, execute=True)
    assert excinfo.value.refusal == REFUSAL_CONFIRMATION_REQUIRED
    with pytest.raises(FleetConfigError) as excinfo:
        plan_fleet_config("cooling", dict(COOLING_PAYLOAD), TARGETS, execute=True, ack="no")
    assert excinfo.value.refusal == REFUSAL_CONFIRMATION_REQUIRED
    # The typed YES (case/space tolerant, like the service ack gate) unlocks
    # the APPLY plan — which still never authorizes execution by itself.
    plan = plan_fleet_config("cooling", dict(COOLING_PAYLOAD), TARGETS,
                             execute=True, ack=" YES ")
    assert plan.mode == "apply"
    assert plan.manifest["mode"] == "apply"
    assert plan.manifest["ack"] == "YES"
    assert plan.manifest["authorizes_execution"] is False


# ---------------------------------------------------------------------------
# Planner: closed vocabularies + payload shapes (the daemon body grammar)
# ---------------------------------------------------------------------------


def test_tuning_payload_grammar():
    # A key outside the tuning vocabulary at all.
    with pytest.raises(FleetConfigError, match="closed vocabulary"):
        plan_fleet_config("tuning", {"mode": "power_target", "watts": 5, "gain": 1}, TARGETS)
    # A valid-vocabulary key that this mode does not carry.
    with pytest.raises(FleetConfigError, match="accepts only"):
        plan_fleet_config("tuning", {"mode": "power_target", "watts": 5, "ths": 1}, TARGETS)
    with pytest.raises(FleetConfigError, match="mode in"):
        plan_fleet_config("tuning", {"mode": "turbo"}, TARGETS)
    with pytest.raises(FleetConfigError, match="requires numeric watts"):
        plan_fleet_config("tuning", {"mode": "power_target", "watts": "700"}, TARGETS)
    with pytest.raises(FleetConfigError, match="ABSOLUTE_MAX_WATTS"):
        plan_fleet_config("tuning", {"mode": "power_target", "watts": 5000}, TARGETS)
    with pytest.raises(FleetConfigError, match="voltage_mv"):
        plan_fleet_config(
            "tuning", {"mode": "manual", "freq_mhz": 550, "voltage_mv": 900}, TARGETS
        )
    # Valid variants of every tuning mode (the daemon TunerMode taxonomy).
    for payload in (
        {"mode": "performance"},
        {"mode": "efficiency"},
        {"mode": "power_target", "watts": 1800},
        {"mode": "hashrate_target", "ths": 120.5},
        {"mode": "manual", "freq_mhz": 550, "voltage_mv": 12000},
        {"mode": "heater", "btu_h": 4000},
    ):
        plan = plan_fleet_config("tuning", payload, TARGETS)
        assert plan.supported_count == 1


def test_cooling_payload_grammar():
    with pytest.raises(FleetConfigError, match="closed vocabulary"):
        plan_fleet_config("cooling", {"mode": "quiet", "boost": True}, TARGETS)
    with pytest.raises(FleetConfigError, match="mode in"):
        plan_fleet_config("cooling", {"mode": "arctic"}, TARGETS)
    # Presets carry no target_pwm (the daemon maps them to fixed PWMs).
    with pytest.raises(FleetConfigError, match="preset"):
        plan_fleet_config("cooling", {"mode": "quiet", "target_pwm": 20}, TARGETS)
    # Custom without a pwm refuses the ambiguity (the daemon would silently
    # default to 10; a fleet-wide fan command must name its number).
    with pytest.raises(FleetConfigError, match="requires target_pwm"):
        plan_fleet_config("cooling", {"mode": "custom"}, TARGETS)
    with pytest.raises(FleetConfigError, match="target_pwm"):
        plan_fleet_config("cooling", {"mode": "custom", "target_pwm": "40"}, TARGETS)
    with pytest.raises(FleetConfigError, match="allow_loud"):
        plan_fleet_config(
            "cooling", {"mode": "custom", "target_pwm": 40, "allow_loud": "yes"}, TARGETS
        )
    for mode in ("quiet", "balanced", "performance"):
        assert plan_fleet_config("cooling", {"mode": mode}, TARGETS).supported_count == 1


# ---------------------------------------------------------------------------
# Planner: bounds (payload dict + targets)
# ---------------------------------------------------------------------------


def test_payload_bounds():
    with pytest.raises(FleetConfigError, match="JSON object"):
        plan_fleet_config("tuning", [TUNING_PAYLOAD], TARGETS)       # not a dict
    with pytest.raises(FleetConfigError, match="not be empty"):
        plan_fleet_config("tuning", {}, TARGETS)
    with pytest.raises(FleetConfigError, match="bounded at 32 keys"):
        plan_fleet_config("cooling", {"mode": "quiet", "x": 1, **{f"k{i}": i for i in range(32)}}, TARGETS)
    with pytest.raises(FleetConfigError, match="256 chars"):
        plan_fleet_config("tuning", {"mode": "hashrate_target", "ths": 10, "note": "x" * 257}, TARGETS)


def test_target_refusals():
    with pytest.raises(FleetConfigError, match="at least one target"):
        plan_fleet_config("tuning", dict(TUNING_PAYLOAD), [])
    dup = [BatchTarget(ip="10.0.0.1"), BatchTarget(ip="10.0.0.1")]
    with pytest.raises(FleetConfigError, match="duplicate"):
        plan_fleet_config("tuning", dict(TUNING_PAYLOAD), dup)
    with pytest.raises(FleetConfigError, match="bounded at 4096"):
        plan_fleet_config(
            "tuning", dict(TUNING_PAYLOAD),
            [BatchTarget(ip=f"10.1.{i // 250}.{i % 250 + 1}") for i in range(4097)],
        )
    with pytest.raises(FleetConfigError, match="unknown config kind"):
        plan_fleet_config("firmware", dict(TUNING_PAYLOAD), TARGETS)


# ---------------------------------------------------------------------------
# Planner: device export (reads-only)
# ---------------------------------------------------------------------------


def test_export_plan_reads_only():
    for fmt in EXPORT_FORMATS:
        plan = plan_device_export(TARGETS, fmt)
        assert plan.supported_count == 1 and plan.unsupported_count == 2
        step = plan.steps[0]
        assert step.supported
        assert set(step.reads) == {
            "GET /api/status", "GET /api/stats", "GET /api/config/export",
        }
        assert all(r.startswith("GET ") for r in step.reads)   # never a write verb
        assert plan.manifest["writes"] == []
        assert "no write verb" in plan.manifest["write_law"]
        assert step.http_port == 80                              # BatchTarget default
    assert plan_device_export(TARGETS, "json").manifest["format"] == "json"


def test_export_refusals_and_backend_law():
    with pytest.raises(FleetConfigError) as excinfo:
        plan_device_export(TARGETS, "xlsx")
    assert excinfo.value.refusal == "bad_export_format"
    with pytest.raises(FleetConfigError, match="duplicate"):
        plan_device_export([BatchTarget(ip="10.0.0.1")] * 2, "json")
    plan = plan_device_export(TARGETS, "csv")
    reasons = {s.target_ip: s.reason for s in plan.steps}
    assert "unclassified target" in reasons["10.0.0.3"]
    assert "does not expose" in reasons["10.0.0.2"]
    assert all(not s.supported and s.reads == () for s in plan.steps[1:])


# ---------------------------------------------------------------------------
# HTTP end-to-end: POST /api/fleet-batch/config + /export (the Harness law)
# ---------------------------------------------------------------------------


def _harness(tmp_path):
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location(
        "test_fleet_batch_service",
        pathlib.Path(__file__).parent / "test_fleet_batch_service.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Harness(tmp_path)


HTTP_TARGETS = [
    {"ip": "10.0.0.1", "firmware_class": "dcentos"},
    {"ip": "10.0.0.2", "firmware_class": "vnish"},
]


def test_http_config_route_plans_and_refuses(tmp_path):
    harness = _harness(tmp_path)
    try:
        # Tuning dry-run (the default): the plan names the real route + body.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/config",
            body={"kind": "tuning", "payload": {"mode": "hashrate_target", "ths": 120.5},
                  "targets": HTTP_TARGETS},
        )
        assert status == 200
        assert doc["mode"] == "dry-run" and doc["supported"] == 1 and doc["unsupported"] == 1
        assert doc["steps"][0]["action"] == "PUT /api/autotuner/active"
        assert doc["steps"][0]["payload"] == {"mode": "hashrate_target", "ths": 120.5}
        assert doc["authorizes_execution"] is False

        # Cooling apply without the typed ack: the named refusal.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/config",
            body={"kind": "cooling", "payload": {"mode": "custom", "target_pwm": 40},
                  "targets": HTTP_TARGETS, "execute": True},
        )
        assert status == 400 and doc["refusal"] == "confirmation_required"

        # Cooling apply WITH the typed ack carries the safety manifest.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/config",
            body={"kind": "cooling", "payload": {"mode": "custom", "target_pwm": 40,
                                                 "allow_loud": True},
                  "targets": HTTP_TARGETS, "execute": True, "ack": "YES"},
        )
        assert status == 200
        assert doc["mode"] == "apply" and doc["steps"][0]["action"] == "POST /api/fan"
        assert "never zeroes the fan floor" in doc["cooling_safety"]

        # THE SAFETY LAW at HTTP: fan-floor zero refuses by name — even in a
        # spelling outside the daemon's own vocabulary.
        for payload in ({"mode": "custom", "target_pwm": 0},
                        {"mode": "quiet", "fan_pct": 0},
                        {"mode": "quiet", "fan_controller": "off"}):
            status, doc = harness.request(
                "POST", "/api/fleet-batch/config",
                body={"kind": "cooling", "payload": payload, "targets": HTTP_TARGETS},
            )
            assert status == 400
            assert doc["refusal"] in ("fan_floor_zero", "fan_controller_disabled")
            assert doc["error"]

        # Bad kind / bad targets: the usage refusals.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/config",
            body={"kind": "firmware", "payload": {"mode": "quiet"}, "targets": HTTP_TARGETS},
        )
        assert status == 400 and doc["refusal"] == "bad_config_kind"
        status, doc = harness.request(
            "POST", "/api/fleet-batch/config",
            body={"kind": "cooling", "payload": {"mode": "quiet"}},
        )
        assert status == 400 and doc["refusal"] == "usage_error"
    finally:
        harness.stop()


def test_http_export_route_plans_and_refuses(tmp_path):
    harness = _harness(tmp_path)
    try:
        status, doc = harness.request(
            "POST", "/api/fleet-batch/export",
            body={"targets": HTTP_TARGETS, "format": "csv"},
        )
        assert status == 200
        assert doc["format"] == "csv"
        assert doc["supported"] == 1 and doc["unsupported"] == 1
        assert doc["writes"] == []
        assert set(doc["reads"]) == {
            "GET /api/status", "GET /api/stats", "GET /api/config/export",
        }
        assert doc["steps"][0]["reads"] == doc["reads"]
        assert doc["authorizes_execution"] is False

        # Bad format refuses with the planner's named word.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/export",
            body={"targets": HTTP_TARGETS, "format": "xlsx"},
        )
        assert status == 400 and doc["refusal"] == "bad_export_format"
        # format defaults to json.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/export", body={"targets": HTTP_TARGETS},
        )
        assert status == 200 and doc["format"] == "json"
    finally:
        harness.stop()


# --- ADV-S17 M3/M4: the daemon-type law + the sub-Home fan floor ---


def test_tuning_daemon_type_law_refuses_float_and_overflow():
    import pytest

    from dcent_toolbox.core.fleet_config import FleetConfigError, plan_fleet_config

    target = BatchTarget(ip="10.0.0.1", firmware_class="dcentos")
    with pytest.raises(FleetConfigError, match="integer"):
        plan_fleet_config("tuning", {"mode": "power_target", "watts": 500.5}, [target])
    with pytest.raises(FleetConfigError, match="u16"):
        plan_fleet_config("tuning", {"mode": "manual", "freq_mhz": 70000, "voltage_mv": 8000}, [target])
    with pytest.raises(FleetConfigError, match="finite"):
        plan_fleet_config("tuning", {"mode": "hashrate_target", "ths": float("nan")}, [target])
    with pytest.raises(FleetConfigError, match="finite"):
        plan_fleet_config("tuning", {"mode": "hashrate_target", "ths": float("inf")}, [target])
    with pytest.raises(FleetConfigError, match="integer"):
        plan_fleet_config("tuning", {"mode": "heater", "btu_h": 1200.0}, [target])


def test_cooling_sub_home_floor_refuses():
    import pytest

    from dcent_toolbox.core.fleet_config import FleetConfigError, plan_fleet_config

    target = BatchTarget(ip="10.0.0.1", firmware_class="dcentos")
    with pytest.raises(FleetConfigError, match=r"\[10, 100\]"):
        plan_fleet_config("cooling", {"mode": "custom", "target_pwm": 5}, [target])
    with pytest.raises(FleetConfigError, match=r"\[10, 100\]"):
        plan_fleet_config("cooling", {"mode": "custom", "target_pwm": 9}, [target])
    # 10 — the Home floor — stays legal.
    plan_fleet_config("cooling", {"mode": "custom", "target_pwm": 10}, [target])
