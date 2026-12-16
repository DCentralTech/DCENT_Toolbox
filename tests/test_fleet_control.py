"""Fleet remote-control plan tests (the E5 pause/resume/scaling-reset lane)."""

from __future__ import annotations

import json

import pytest

from dcent_toolbox.core.fleet_batch import BatchTarget
from dcent_toolbox.core.fleet_control import (
    CONTROL_OPERATIONS,
    FleetControlError,
    plan_fleet_control,
)

TARGETS = [
    BatchTarget(ip="10.0.0.1", firmware_class="dcentos"),
    BatchTarget(ip="10.0.0.2", firmware_class="vnish"),
    BatchTarget(ip="10.0.0.3", firmware_class=""),  # unclassified
]


def test_operations_and_plan_shape():
    # pause/resume: dcentos supported, one exact device call named.
    for operation in ("pause", "resume"):
        plan = plan_fleet_control(operation, TARGETS)
        assert plan.supported_count == 1
        assert plan.unsupported_count == 2
        assert plan.manifest["authorizes_execution"] is False
        step = plan.steps[0]
        assert step.supported and step.action  # the exact device call named
        assert all(not s.supported and s.action == "" for s in plan.steps[1:])
    # scaling_reset: unlocked for dcentos by the REAL daemon route added in
    # 413b6f68f (POST /api/autotuner/scaling-reset); vnish and unclassified
    # targets stay honestly refused.
    scaling = plan_fleet_control("scaling_reset", TARGETS)
    assert scaling.supported_count == 1
    assert scaling.unsupported_count == 2
    assert scaling.manifest["device_actions"] == [
        "POST /api/autotuner/scaling-reset"
    ]
    by_ip = {s.target_ip: s.reason for s in scaling.steps}
    assert "implements scaling_reset" in by_ip["10.0.0.1"]
    assert scaling.steps[0].action == "POST /api/autotuner/scaling-reset"
    assert "does not implement scaling_reset" in by_ip["10.0.0.2"]
    assert "unclassified target" in by_ip["10.0.0.3"]


def test_device_actions_are_the_real_daemon_surface():
    """The mapping defect verified by static audit is pinned shut:
    pause/resume ride the management-only config write (POST /api/config,
    rest.rs:6515 + the mining.enabled handler at rest.rs:9980); scaling_reset
    rides the daemon's REAL autotuner route (rest.rs:6731-6734, handler
    post_autotuner_scaling_reset in rest/late.rs, commit 413b6f68f). The
    invented /api/mining/pause route must never return."""
    from dcent_toolbox.core.fleet_control import _DEVICE_ACTIONS

    assert _DEVICE_ACTIONS["pause"] == 'POST /api/config {"mining": {"enabled": false}}'
    assert _DEVICE_ACTIONS["resume"] == 'POST /api/config {"mining": {"enabled": true}}'
    assert (
        _DEVICE_ACTIONS["scaling_reset"] == "POST /api/autotuner/scaling-reset"
    )
    for action in _DEVICE_ACTIONS.values():
        assert "/api/mining/pause" not in action


def test_backend_supports_it_law_is_per_class():
    plan = plan_fleet_control("pause", TARGETS)
    reasons = {s.target_ip: s.reason for s in plan.steps}
    assert "unclassified target" in reasons["10.0.0.3"]
    assert "does not implement" in reasons["10.0.0.2"]
    assert "implements pause" in reasons["10.0.0.1"]


def test_pause_safety_in_manifest():
    pause = plan_fleet_control("pause", TARGETS).manifest
    assert "full fan curve" in pause["pause_safety"]
    resume = plan_fleet_control("resume", TARGETS).manifest
    assert resume["pause_safety"] == ""


def test_refusals():
    with pytest.raises(FleetControlError, match="unknown control operation"):
        plan_fleet_control("halt", TARGETS)
    with pytest.raises(FleetControlError, match="at least one target"):
        plan_fleet_control("pause", [])
    dup = [BatchTarget(ip="10.0.0.1"), BatchTarget(ip="10.0.0.1")]
    with pytest.raises(FleetControlError, match="duplicate"):
        plan_fleet_control("pause", dup)


def test_http_route_plans_and_refuses(tmp_path):
    """POST /api/fleet-batch/control: the plan-only contract end to end."""
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location(
        "test_fleet_batch_service",
        pathlib.Path(__file__).parent / "test_fleet_batch_service.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    Harness = module.Harness

    harness = Harness(tmp_path)
    try:
        body = {
            "operation": "pause",
            "targets": [
                {"ip": "10.0.0.1", "firmware_class": "dcentos"},
                {"ip": "10.0.0.2", "firmware_class": "vnish"},
            ],
        }
        status, doc = harness.request("POST", "/api/fleet-batch/control",
                                      body=body)
        assert status == 200
        assert doc["operation"] == "pause"
        assert doc["supported"] == 1 and doc["unsupported"] == 1
        assert doc["authorizes_execution"] is False
        assert "full fan curve" in doc["pause_safety"]
        # Bad operation refuses 400 with the grammar.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/control",
            body={"operation": "explode", "targets": body["targets"]})
        assert status == 400 and doc["refusal"] == "bad_control_operation"
        # Missing targets refuses with the usage code.
        status, doc = harness.request(
            "POST", "/api/fleet-batch/control",
            body={"operation": "pause"})
        assert status == 400
    finally:
        harness.stop()
