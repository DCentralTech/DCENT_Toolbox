# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitaxe fleet-citizen lane tests — the AxeOS plan dialect + vocabulary.

The round-5 Bitaxe feasibility lane's #1 product shape
(internal development notes §5):
``plan_fleet_bitaxe_config`` / ``plan_bitaxe_device_export`` (the
AxeOS dialect of :mod:`dcent_toolbox.core.fleet_config`), the Bitaxe
record vocabulary in :mod:`dcent_toolbox.core.fleet_filter`, and the
``POST /api/fleet-batch/bitaxe-config|bitaxe-export`` service routes
(tested over the real loopback service — no device contact; the only
sockets are loopback HTTP to the service itself, the
``test_fleet_batch_service.py`` law).

Held-fixture pins (the §5.4 desk law: encode once, cross-check in
place, never copy the corpus): the per-ASIC option-list registry is
pinned against the held upstream ``device_config.h`` arrays, the
board roster against the 19 ``config-*.cvs`` factory files, and the
API grammar against ``openapi.yaml`` — all READ IN PLACE from the
knowledge-base (read-only; ``pytest.skip`` with the reason when the
held corpus is absent, e.g. in this worktree where the untracked
knowledge-base lives only in the main checkout).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from dcent_toolbox.core.fleet_batch import BatchTarget
from dcent_toolbox.core.fleet_config import (
    BITAXE_ASIC_OPTION_PROFILES,
    BITAXE_COOLING_KEYS,
    BITAXE_EXPORT_READS,
    BITAXE_TUNING_KEYS,
    REFUSAL_ASIC_OPTIONS_UNKNOWN,
    REFUSAL_CONFIRMATION_REQUIRED,
    REFUSAL_FAN_DISABLE,
    REFUSAL_FAN_FLOOR,
    REFUSAL_OUT_OF_OPTION_LIST,
    FleetConfigError,
    plan_bitaxe_device_export,
    plan_fleet_bitaxe_config,
)
from dcent_toolbox.core.fleet_filter import (
    BITAXE_ASIC_MODELS,
    BITAXE_BOARD_VERSIONS,
    BITAXE_MAKE,
    BITAXE_MODELS,
    bitaxe_fleet_record,
    compile_filter,
    derive_bitaxe_model,
    filter_records,
)

TARGETS = [
    BatchTarget(ip="10.0.0.11", firmware_class="bitaxe", label="gamma-1"),
    BatchTarget(ip="10.0.0.12", firmware_class="dcentos"),   # wrong dialect
    BatchTarget(ip="10.0.0.13", firmware_class=""),          # unclassified
]
GAMMA_ONLY = [BatchTarget(ip="10.0.0.11", firmware_class="bitaxe", label="gamma-1")]

# A REAL GET /api/system/asic document shape for a BM1370 (Gamma 601):
# the option lists below are the device_config.h BM1370 arrays (the
# arrays asic_settings.c serves from); held-pinned by test below.
ASIC_DOC_BM1370 = {
    "ASICModel": "BM1370",
    "deviceModel": "gamma",
    "swarmColor": "orange",
    "asicCount": 1,
    "hashDomains": 4,
    "defaultFrequency": 525,
    "frequencyOptions": [400, 490, 525, 550, 600, 625],
    "defaultVoltage": 1150,
    "voltageOptions": [1000, 1060, 1100, 1150, 1200, 1250],
}

TUNING = {"frequency": 525, "coreVoltage": 1150}
COOLING = {"fanspeed": 40, "autofanspeed": 0}


def _refusal(kind: str, payload: dict, targets=None, **kwargs):
    with pytest.raises(FleetConfigError) as caught:
        plan_fleet_bitaxe_config(
            kind, payload, targets if targets is not None else GAMMA_ONLY, **kwargs
        )
    return caught.value


# ---------------------------------------------------------------------------
# Planner: happy paths + the backend-supports-it law
# ---------------------------------------------------------------------------


def test_bitaxe_tuning_plan_shape_and_real_action():
    plan = plan_fleet_bitaxe_config(
        "tuning", dict(TUNING), TARGETS,
        asic_options={"10.0.0.11": ASIC_DOC_BM1370},
    )
    assert plan.mode == "dry-run"                          # dry-run default
    assert plan.manifest["schema"] == "dcent.bitaxe-fleet-config-plan.v1"
    assert plan.supported_count == 1 and plan.unsupported_count == 2
    step = plan.steps[0]
    assert step.supported
    assert step.action == "PATCH /api/system"              # the REAL AxeOS verb
    assert step.payload == TUNING                          # the exact body echoed
    assert "BM1370(device)" in plan.manifest["option_lists"]["10.0.0.11"]
    assert plan.manifest["authorizes_execution"] is False
    assert plan.manifest["restart"] == "none"              # never auto-appended
    assert "no step" not in plan.manifest  # (no restart step exists at all)
    assert all(s.action == "" and not s.supported for s in plan.steps[1:])
    assert "option_lists" in plan.manifest and "bounding_law" in plan.manifest


def test_bitaxe_tuning_registry_fallback_and_honest_gap():
    plan = plan_fleet_bitaxe_config(
        "tuning", {"frequency": 525}, GAMMA_ONLY,
        asic_models={"10.0.0.11": "BM1370"},
    )
    assert plan.manifest["option_lists"] == {"10.0.0.11": "BM1370(registry)"}
    # THE HONEST GAP: no autotuner-mode on AxeOS — the manifest says so.
    assert "NO autotuner-mode equivalent" in plan.manifest["honest_gap"]


def test_bitaxe_cooling_plan_shape_and_safety_manifest():
    plan = plan_fleet_bitaxe_config("cooling", dict(COOLING), TARGETS)
    assert plan.steps[0].action == "PATCH /api/system"
    assert plan.steps[0].payload == {"fanspeed": 40, "autofanspeed": 0}
    assert "cooling_safety" in plan.manifest
    assert "[10, 100]" in plan.manifest["cooling_safety"]
    assert "minFanSpeed" in plan.manifest["cooling_safety"]
    # cooling needs NO option lists (the fan law bounds it, not the ASIC)
    assert "option_lists" not in plan.manifest


def test_backend_supports_it_law_is_bitaxe_only():
    reasons = {
        s.target_ip: s.reason
        for s in plan_fleet_bitaxe_config("cooling", dict(COOLING), TARGETS).steps
    }
    assert "speaks the AxeOS settings surface" in reasons["10.0.0.11"]
    assert "unclassified target" in reasons["10.0.0.13"]
    assert "does not expose the AxeOS" in reasons["10.0.0.12"]


def test_cooling_autofanspeed_bool_echoed_as_axeos_int():
    plan = plan_fleet_bitaxe_config("cooling", {"autofanspeed": True}, GAMMA_ONLY)
    assert plan.steps[0].payload == {"autofanspeed": 1}


# ---------------------------------------------------------------------------
# THE OPTION-LIST BOUNDING LAW (this dialect's central safety law)
# ---------------------------------------------------------------------------


def test_out_of_list_value_refuses_pre_contact():
    exc = _refusal("tuning", {"frequency": 700, "coreVoltage": 1150},
                   asic_options={"10.0.0.11": ASIC_DOC_BM1370})
    assert exc.refusal == REFUSAL_OUT_OF_OPTION_LIST
    assert "10.0.0.11" in str(exc) and "700" in str(exc)
    assert "option list" in str(exc)


def test_voltage_out_of_list_refuses_too():
    exc = _refusal("tuning", {"frequency": 525, "coreVoltage": 999},
                   asic_options={"10.0.0.11": ASIC_DOC_BM1370})
    assert exc.refusal == REFUSAL_OUT_OF_OPTION_LIST
    assert "coreVoltage" in str(exc)


def test_unknown_option_list_refuses_the_value_bearing_kind():
    exc = _refusal("tuning", dict(TUNING))     # no asic_options, no asic_models
    assert exc.refusal == REFUSAL_ASIC_OPTIONS_UNKNOWN
    assert "never emits an unbounded write" in str(exc)
    # cooling is NOT value-bearing in the option-list sense: it plans fine
    plan = plan_fleet_bitaxe_config("cooling", dict(COOLING), GAMMA_ONLY)
    assert plan.supported_count == 1


def test_registry_model_bounds_and_mixed_fleet_refusal():
    # 525 is in BOTH the BM1370 and BM1366 lists — a mixed fleet plans;
    # 625 is legal on BM1370 only, so the SAME mixed fleet refuses as a
    # whole (the operator filters by model/ASIC first — §5.2's point).
    mixed = [
        BatchTarget(ip="10.0.0.11", firmware_class="bitaxe"),
        BatchTarget(ip="10.0.0.14", firmware_class="bitaxe"),
    ]
    plan = plan_fleet_bitaxe_config(
        "tuning", {"frequency": 525}, mixed,
        asic_models={"10.0.0.11": "BM1370", "10.0.0.14": "BM1366"},
    )
    assert plan.supported_count == 2   # 525 in-list on both models
    exc = _refusal(
        "tuning", {"frequency": 625}, mixed,
        asic_models={"10.0.0.11": "BM1370", "10.0.0.14": "BM1366"},
    )
    assert exc.refusal == REFUSAL_OUT_OF_OPTION_LIST   # 625 not in BM1366's list
    assert "10.0.0.14" in str(exc)


def test_device_published_doc_wins_and_bespoke_lists_work():
    # A dcentaxe-class unit publishing its own list (e.g. BM1373, which
    # has NO upstream registry entry) is bounded by what IT publishes.
    doc = {
        "ASICModel": "BM1373",
        "frequencyOptions": [400, 450, 475],
        "voltageOptions": [1100, 1150],
    }
    plan = plan_fleet_bitaxe_config(
        "tuning", {"frequency": 450, "coreVoltage": 1150}, GAMMA_ONLY,
        asic_options={"10.0.0.11": doc},
    )
    assert plan.manifest["option_lists"] == {"10.0.0.11": "BM1373(device)"}
    exc = _refusal("tuning", {"frequency": 500, "coreVoltage": 1150},
                   asic_options={"10.0.0.11": doc})
    assert exc.refusal == REFUSAL_OUT_OF_OPTION_LIST   # 500 not published


def test_registry_covers_gamma_duo_xp_profile():
    # The Gamma Duo (650) XP frequency list — only reachable via the
    # explicit profile key (the device publishes ASICModel "BM1370").
    duo = [BatchTarget(ip="10.0.0.15", firmware_class="bitaxe")]
    plan = plan_fleet_bitaxe_config(
        "tuning", {"frequency": 400}, duo,
        asic_models={"10.0.0.15": "BM1370XP"},
    )
    assert plan.manifest["option_lists"] == {"10.0.0.15": "BM1370XP(registry)"}
    exc = _refusal("tuning", {"frequency": 525}, duo,
                   asic_models={"10.0.0.15": "BM1370XP"})
    assert exc.refusal == REFUSAL_OUT_OF_OPTION_LIST   # 525 not in the XP list


# ---------------------------------------------------------------------------
# Planner: grammars (closed vocabularies, types, device-side bounds)
# ---------------------------------------------------------------------------


def test_tuning_closed_vocabulary_and_types():
    exc = _refusal("tuning", {"frequency": 525, "stratumUser": "x"},
                   asic_models={"10.0.0.11": "BM1370"})
    assert exc.refusal == "bad_config_key"
    exc = _refusal("tuning", {"frequency": 525.5},
                   asic_models={"10.0.0.11": "BM1370"})
    assert exc.refusal == "bad_config_payload" and "integer" in str(exc)
    exc = _refusal("tuning", {"frequency": True},
                   asic_models={"10.0.0.11": "BM1370"})
    assert exc.refusal == "bad_config_payload"
    exc = _refusal("tuning", {"frequency": 0},
                   asic_models={"10.0.0.11": "BM1370"})
    assert exc.refusal == "bad_config_payload" and "1, 65535" in str(exc)


def test_keys_are_the_backend_settings_intersection():
    # BITAXE_TUNING_KEYS / BITAXE_COOLING_KEYS must be exactly the
    # §5.1 intersections with the backend's AXE_SETTINGS_KEYS — pinned
    # against backends/bitaxe.py so a rename there fails HERE.
    from dcent_toolbox.backends.bitaxe import AXE_SETTINGS_KEYS

    assert BITAXE_TUNING_KEYS == AXE_SETTINGS_KEYS & {"frequency", "coreVoltage"}
    assert BITAXE_COOLING_KEYS == AXE_SETTINGS_KEYS & {"fanspeed", "autofanspeed"}


def test_cooling_fanspeed_bounds_mirror_the_fleet_floor_posture():
    exc = _refusal("cooling", {"fanspeed": 101, "autofanspeed": 0})
    assert exc.refusal == "bad_config_payload" and "[10, 100]" in str(exc)
    exc = _refusal("cooling", {"fanspeed": 5, "autofanspeed": 0})
    # The named deviation: stock AxeOS accepts 1-9 (manualfanspeed min 0);
    # the fleet surface does not — exactly the daemon dialect's posture.
    assert exc.refusal == "bad_config_payload" and "1-9" in str(exc)
    exc = _refusal("cooling", {"fanspeed": "40", "autofanspeed": 0})
    assert exc.refusal == "bad_config_payload" and "integer" in str(exc)


def test_cooling_autofanspeed_grammar():
    exc = _refusal("cooling", {"autofanspeed": 2})
    assert exc.refusal == "bad_config_payload" and "0 or 1" in str(exc)
    exc = _refusal("cooling", {"fanspeed": 40, "autofanspeed": "1"})
    assert exc.refusal == "bad_config_payload"


def test_manual_switch_must_name_its_fanspeed():
    # autofanspeed=0 without fanspeed = coverage-ambiguous write; refused
    # (the daemon dialect's "custom requires target_pwm" ambiguity law).
    exc = _refusal("cooling", {"autofanspeed": 0})
    assert exc.refusal == "bad_config_payload" and "ambiguity" in str(exc)


def test_autofan_on_needs_no_fanspeed():
    plan = plan_fleet_bitaxe_config("cooling", {"autofanspeed": 1}, GAMMA_ONLY)
    assert plan.steps[0].payload == {"autofanspeed": 1}


# ---------------------------------------------------------------------------
# Planner: the COOLING SAFETY law (named refusals, BEFORE vocabulary)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", [
    {"fanspeed": 0, "autofanspeed": 0},          # the AxeOS grammar spelling
    {"fanspeed": "0", "autofanspeed": 0},
    {"fanspeed": "off", "autofanspeed": 0},
    {"minFanSpeed": 0, "autofanspeed": 1},       # auto-curve floor zeroed
    {"minfanspeed": 0, "autofanspeed": 1},
    {"fan_pct": 0},                              # not even AxeOS vocabulary —
    {"fan_floor": "disabled"},                   # the law is absolute
])
def test_fan_floor_zero_refuses_before_vocabulary(payload):
    exc = _refusal("cooling", payload)
    assert exc.refusal == REFUSAL_FAN_FLOOR


@pytest.mark.parametrize("payload", [
    {"fan_controller": "off"},
    {"fan_control": 0},
    {"fan_enabled": False},
])
def test_fan_controller_disable_refuses(payload):
    exc = _refusal("cooling", payload)
    assert exc.refusal == REFUSAL_FAN_DISABLE


# ---------------------------------------------------------------------------
# Planner: restart step, ack law, targets/bounds laws
# ---------------------------------------------------------------------------


def test_restart_step_is_explicit_only_and_tagged():
    default = plan_fleet_bitaxe_config(
        "tuning", dict(TUNING), GAMMA_ONLY,
        asic_options={"10.0.0.11": ASIC_DOC_BM1370},
    )
    assert all(s.config_kind == "tuning" for s in default.steps)
    plan = plan_fleet_bitaxe_config(
        "tuning", dict(TUNING), TARGETS,
        asic_options={"10.0.0.11": ASIC_DOC_BM1370}, restart=True,
    )
    restarts = [s for s in plan.steps if s.config_kind == "restart"]
    assert len(restarts) == 1                        # supported devices only
    assert restarts[0].target_ip == "10.0.0.11"
    assert restarts[0].action == "POST /api/system/restart"
    assert restarts[0].payload == {}                 # no body
    assert "EXPLICIT operator-tagged" in restarts[0].reason
    assert "never auto-appended" in restarts[0].reason
    assert plan.manifest["restart"] == "operator-tagged"
    # manifest counts are DEVICE-level even with the extra restart step
    assert plan.manifest["supported_devices"] == 1
    assert plan.manifest["unsupported_devices"] == 2
    assert plan.supported_count == 2                 # tuning + restart steps


def test_ack_law_and_authorizes_execution_never():
    exc = _refusal("tuning", dict(TUNING), execute=True,
                   asic_options={"10.0.0.11": ASIC_DOC_BM1370})
    assert exc.refusal == REFUSAL_CONFIRMATION_REQUIRED
    plan = plan_fleet_bitaxe_config(
        "tuning", dict(TUNING), GAMMA_ONLY, execute=True, ack="YES",
        asic_options={"10.0.0.11": ASIC_DOC_BM1370},
    )
    assert plan.mode == "apply" and plan.manifest["ack"] == "YES"
    assert plan.manifest["authorizes_execution"] is False
    exc = _refusal("cooling", dict(COOLING), execute=True, ack="yes please")
    assert exc.refusal == REFUSAL_CONFIRMATION_REQUIRED


def test_targets_law_dedup_and_empty():
    dup = GAMMA_ONLY + [BatchTarget(ip="10.0.0.11", firmware_class="bitaxe")]
    exc = _refusal("cooling", dict(COOLING), targets=dup)
    assert exc.refusal == "bad_config_targets" and "duplicate" in str(exc)
    exc = _refusal("cooling", dict(COOLING), targets=[])
    assert exc.refusal == "bad_config_targets"


def test_kind_word_law():
    exc = _refusal("export", {"frequency": 400})
    assert exc.refusal == "bad_config_kind" and "tuning" in str(exc)


# ---------------------------------------------------------------------------
# Export: reads-are-GETs law (verbatim)
# ---------------------------------------------------------------------------


def test_bitaxe_export_is_get_only():
    plan = plan_bitaxe_device_export(TARGETS)
    assert plan.manifest["schema"] == "dcent.bitaxe-fleet-export-plan.v1"
    assert plan.manifest["reads"] == list(BITAXE_EXPORT_READS)
    assert plan.manifest["writes"] == []
    supported = [s for s in plan.steps if s.supported]
    assert len(supported) == 1
    assert supported[0].reads == (
        "GET /api/system/info", "GET /api/system/statistics",
    )
    for step in plan.steps:
        for read in step.reads:
            assert read.startswith("GET ")   # never a write verb, anywhere
    assert "no write verb" in plan.manifest["write_law"]


def test_bitaxe_export_format_law():
    exc = pytest.raises(FleetConfigError, lambda: plan_bitaxe_device_export(
        GAMMA_ONLY, "pdf",
    )).value
    assert exc.refusal == "bad_export_format"


# ---------------------------------------------------------------------------
# The model vocabulary + record fields (fleet_filter §5.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("board_version,expected", [
    ("102", "max"), ("201", "ultra"), ("302", "ultrahex"), ("400", "supra"),
    ("601", "gamma"), ("602", "gamma"), ("801", "gammaturbo"),
    ("2.2", "max"), ("0.11", "ultra"),          # upstream legacy literals
    ("650", "gammaduo"), ("701", "suprahex"),   # the two documented extensions
    ("", ""), (None, ""), ("999", ""),          # unknown -> absent, not Other
])
def test_derive_bitaxe_model_the_swarm_law(board_version, expected):
    assert derive_bitaxe_model(board_version) == expected


def test_vocabularies_are_closed_and_roster_deep():
    assert BITAXE_MAKE == "bitaxe"
    assert BITAXE_MODELS == (
        "max", "ultra", "ultrahex", "supra", "gamma",
        "gammaduo", "suprahex", "gammaturbo",
    )
    # The roster depth pyasic lacks: 4 upstream chips + BM1373 (dcentaxe
    # ahead of upstream) + the two announced prototypes (read-side only).
    assert BITAXE_ASIC_MODELS == (
        "BM1397", "BM1366", "BM1368", "BM1370",
        "BM1373", "BM1340", "A3197",
    )
    assert len(BITAXE_BOARD_VERSIONS) == 19    # the shipping config CSVs


def test_record_builder_standard_fields():
    info = {
        "ASICModel": "BM1370", "boardVersion": "601", "version": "2.15.4",
        "hostname": "bitaxe", "macAddr": "AA:BB:CC:DD:EE:FF",
    }
    record = bitaxe_fleet_record(info, ASIC_DOC_BM1370, ip="10.0.0.11")
    assert record["make"] == "bitaxe"
    assert record["model"] == "gamma"
    assert record["asic_model"] == "BM1370"
    assert record["asic_count"] == 1
    assert record["board_version"] == "601"
    assert record["device_model"] == "gamma"          # from the /asic doc
    assert record["bitaxe"]["boardVersion"] == "601"  # raw wire fields kept
    # without the /asic doc: the roster fills count + device_model
    fallback = bitaxe_fleet_record({"boardVersion": "701", "ASICModel": "BM1368"})
    assert fallback["asic_count"] == 6 and fallback["device_model"] == "suprahex"
    # unknown board: fields simply absent (the MISSING posture)
    unknown = bitaxe_fleet_record({"boardVersion": "999"})
    assert "model" not in unknown and "asic_model" not in unknown


def test_filter_selects_bitaxe_records_either_spelling():
    records = {
        "gamma-1": bitaxe_fleet_record(
            {"boardVersion": "601", "ASICModel": "BM1370"}, ASIC_DOC_BM1370,
        ),
        "supra-1": bitaxe_fleet_record(
            {"boardVersion": "402", "ASICModel": "BM1368"},
        ),
        "s19": {"make": "bitmain", "model": "S19j Pro"},
    }
    assert filter_records(compile_filter(["make.eq=bitaxe"]), records) == ["gamma-1", "supra-1"]
    assert filter_records(compile_filter(["model.eq=gamma"]), records) == ["gamma-1"]
    assert filter_records(compile_filter(["make.eq=bitaxe", "model.eq=supra"]), records) == ["supra-1"]
    # dash/underscore law + closed-ASIC selection (the roster depth)
    assert filter_records(
        compile_filter(["make.eq=bitaxe", "asic-model.in=BM1370,BM1366"]),
        records,
    ) == ["gamma-1"]
    # chip-count selection (the Hex/Duo/GT tail pyasic cannot express)
    assert filter_records(
        compile_filter(["make.eq=bitaxe", "asic-count.gte=2"]), records,
    ) == []
    duo = bitaxe_fleet_record({"boardVersion": "650", "ASICModel": "BM1370"})
    assert filter_records(
        compile_filter(["make.eq=bitaxe", "asic-count.gte=2"]),
        {"duo": duo},
    ) == ["duo"]


def test_camelcase_fallback_addresses_wire_native_fields():
    # snake/dash spellings reach the raw camelCase wire keys (AxeOS docs
    # fed to the filter verbatim), and the exact key still wins first.
    raw = {"boardVersion": "601", "ASICModel": "BM1370"}
    assert filter_records(compile_filter(["board-version.eq=601"]), {"x": raw}) == ["x"]
    assert filter_records(compile_filter(["boardVersion.eq=601"]), {"x": raw}) == ["x"]
    assert filter_records(compile_filter(["board-version.eq=602"]), {"x": raw}) == []
    # the fallback changed nothing for the generic grammar
    telemetry = {"telemetry": {"power_watts": 3400, "last_error": "chip 12"}}
    assert filter_records(
        compile_filter(["telemetry.power-watts.gt=3000"]), {"t": telemetry}
    ) == ["t"]
    assert filter_records(
        compile_filter(["telemetry.last-error.contains=chip 12"]), {"t": telemetry}
    ) == ["t"]


# ---------------------------------------------------------------------------
# The service routes (real loopback HTTP, no device contact)
# ---------------------------------------------------------------------------


def _service(tmp_path):
    from tests.test_fleet_batch_service import Harness

    return Harness(tmp_path)


def test_bitaxe_config_route_over_http(tmp_path):
    harness = _service(tmp_path)
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "tuning",
        "payload": {"frequency": 525, "coreVoltage": 1150},
        "targets": [{"ip": "10.0.0.11", "firmware_class": "bitaxe"}],
        "asic_options": {"10.0.0.11": ASIC_DOC_BM1370},
    })
    assert status == 200
    assert doc["dialect"] == "bitaxe" and doc["mode"] == "dry-run"
    assert doc["device_actions"] == ["PATCH /api/system"]
    assert doc["authorizes_execution"] is False
    assert doc["option_lists"] == {"10.0.0.11": "BM1370(device)"}
    assert "never emits an unbounded write" in doc["bounding_law"]
    assert doc["source"] == "plan-only"
    assert doc["restart"] == "none"


def test_bitaxe_config_route_carries_the_named_refusals(tmp_path):
    harness = _service(tmp_path)
    target = [{"ip": "10.0.0.11", "firmware_class": "bitaxe"}]
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "tuning", "payload": {"frequency": 700},
        "targets": target, "asic_options": {"10.0.0.11": ASIC_DOC_BM1370},
    })
    assert status == 400 and doc["refusal"] == REFUSAL_OUT_OF_OPTION_LIST
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "tuning", "payload": {"frequency": 525}, "targets": target,
    })
    assert status == 400 and doc["refusal"] == REFUSAL_ASIC_OPTIONS_UNKNOWN
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "cooling", "payload": {"fanspeed": 0, "autofanspeed": 0},
        "targets": target,
    })
    assert status == 400 and doc["refusal"] == REFUSAL_FAN_FLOOR
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "tuning", "payload": {"frequency": 525}, "targets": target,
        "asic_options": {"10.0.0.11": ASIC_DOC_BM1370},
        "execute": True,
    })
    assert status == 400 and doc["refusal"] == REFUSAL_CONFIRMATION_REQUIRED
    # malformed asic_options shape -> usage refusal (never planner junk)
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-config", {
        "kind": "tuning", "payload": {"frequency": 525}, "targets": target,
        "asic_options": ["not", "a", "mapping"],
    })
    assert status == 400 and doc["refusal"] == "usage_error"


def test_bitaxe_export_route_over_http(tmp_path):
    harness = _service(tmp_path)
    status, doc = harness.request("POST", "/api/fleet-batch/bitaxe-export", {
        "targets": [
            {"ip": "10.0.0.11", "firmware_class": "bitaxe"},
            {"ip": "10.0.0.12", "firmware_class": "dcentos"},
        ],
    })
    assert status == 200
    assert doc["reads"] == list(BITAXE_EXPORT_READS)
    assert doc["writes"] == []
    assert doc["supported"] == 1 and doc["unsupported"] == 1
    # the service info names the new surface
    status, info = harness.request("GET", "/api/fleet-batch")
    assert status == 200
    assert "POST /api/fleet-batch/bitaxe-config" in info["contract"]
    assert "POST /api/fleet-batch/bitaxe-export" in info["contract"]


# ---------------------------------------------------------------------------
# Held-fixture pins (read the knowledge-base IN PLACE — skip when absent)
# ---------------------------------------------------------------------------


def _esp_mininer_root() -> Path | None:
    """Locate the held ESP-Miner clone without copying or staging it.

    The worktree does not carry the (untracked) knowledge-base; the
    corpus lives in the main checkout. Search this tree's ancestors so
    the pins run wherever the corpus actually is; ``None`` => skip.
    """
    env = os.environ.get("DCENT_KNOWLEDGE_BASE")
    candidates = [Path(env) / "repos" / "ESP-Miner"] if env else []
    for parent in Path(__file__).resolve().parents:
        candidates.append(parent / "knowledge-base" / "repos" / "ESP-Miner")
    for candidate in candidates:
        if (candidate / "main" / "http_server" / "openapi.yaml").is_file():
            return candidate
    return None


def test_held_openapi_pins_the_grammar():
    root = _esp_mininer_root()
    if root is None:
        pytest.skip("held ESP-Miner clone absent (knowledge-base not in this worktree)")
    text = (root / "main" / "http_server" / "openapi.yaml").read_text(encoding="utf-8")
    assert "/api/system/asic:" in text            # the option-list endpoint
    assert "frequencyOptions" in text and "voltageOptions" in text
    assert "coreVoltage" in text and "frequency" in text
    assert "autofanspeed" in text and "fanspeed" in text
    assert "temptarget" in text                   # the auto-curve target temp


def test_held_device_config_h_pins_the_option_registry():
    root = _esp_mininer_root()
    if root is None:
        pytest.skip("held ESP-Miner clone absent (knowledge-base not in this worktree)")
    text = (root / "main" / "device_config.h").read_text(encoding="utf-8")
    # NOTE: the XP array's upstream identifier is misspelled
    # ``BM1370_FRQUENCY_XP_OPTIONS`` (device_config.h:84 — the report
    # quotes it verbatim); the pin matches the misspelling as held.
    array_re = re.compile(
        r"static const uint16_t (BM1\d{3}_(?:FREQUENCY|VOLTAGE)_OPTIONS"
        r"|BM1\d{3}_F(?:RE|R)QUENCY_XP_OPTIONS)\[\]\s*=\s*\{([^}]*)\}",
    )
    arrays: dict[str, dict[str, tuple[int, ...]]] = {}
    for match in array_re.finditer(text):
        name, body = match.group(1), match.group(2)
        base = name[: -len("_OPTIONS")]           # e.g. BM1397_FREQUENCY / BM1370_FRQUENCY_XP
        if base.endswith("_XP"):
            key, kind = "BM1370_FRQUENCY_XP", "frequency"
        else:
            key, kind = base.rsplit("_", 1)[0], base.rsplit("_", 1)[1].lower()
        values = tuple(
            int(v) for v in body.split(",") if v.strip() and v.strip() != "0"
        )
        arrays.setdefault(key, {})[kind] = values
    assert set(arrays) >= {"BM1397", "BM1366", "BM1368", "BM1370", "BM1370_FRQUENCY_XP"}
    # The registry must equal the held C arrays, family by family.
    expect_profile = {
        "BM1397": arrays["BM1397"],
        "BM1366": arrays["BM1366"],
        "BM1368": arrays["BM1368"],
        "BM1370": arrays["BM1370"],
        # the XP profile: XP frequencies, BM1370 voltages (device_config.h:84-89)
        "BM1370XP": {
            "frequency": arrays["BM1370_FRQUENCY_XP"]["frequency"],
            "voltage": arrays["BM1370"]["voltage"],
        },
    }
    for name, held in expect_profile.items():
        assert BITAXE_ASIC_OPTION_PROFILES[name]["frequency"] == held["frequency"], name
        assert BITAXE_ASIC_OPTION_PROFILES[name]["voltage"] == held["voltage"], name
    # defaults too (the ASIC_BM* rows)
    for asic, default_freq, default_volt in (
        ("BM1397", 425, 1400), ("BM1366", 485, 1200),
        ("BM1368", 490, 1166), ("BM1370", 525, 1150),
    ):
        row = re.search(
            rf"ASIC_{asic}\b.*?default_frequency_mhz = (\d+).*?"
            rf"default_voltage_mv = (\d+)",
            text, re.DOTALL,
        )
        assert row is not None, asic
        assert int(row.group(1)) == default_freq == \
            BITAXE_ASIC_OPTION_PROFILES[asic]["default_frequency"]
        assert int(row.group(2)) == default_volt == \
            BITAXE_ASIC_OPTION_PROFILES[asic]["default_voltage"]


def test_held_config_csvs_pin_the_board_roster():
    root = _esp_mininer_root()
    if root is None:
        pytest.skip("held ESP-Miner clone absent (knowledge-base not in this worktree)")
    # CSV devicemodel strings vs our canonical model tokens (the swarm
    # law's "UltraHex" is the CSVs' "hex"; everything else matches).
    csv_model = {"ultrahex": "hex"}
    for version, variant in BITAXE_BOARD_VERSIONS.items():
        csv_path = root / f"config-{version}.cvs"
        if not csv_path.is_file():
            pytest.fail(f"held config-{version}.cvs missing — roster drift")
        rows = {}
        for line in csv_path.read_text(encoding="utf-8").splitlines():
            cells = line.split(",")
            if len(cells) >= 4:
                rows[cells[0]] = cells[3]
        assert rows["asicmodel"] == variant.asic, version
        assert rows["asicfrequency"] == str(variant.frequency), version
        assert rows["asicvoltage"] == str(variant.voltage), version
        assert rows["devicemodel"] == csv_model.get(variant.model, variant.model), version
        assert rows["boardversion"] == version


# --- ADV-S18-03: the raw device doc is untrusted input ---


def test_bitaxe_device_doc_sanity_ceilings_refuse():
    """A drifted doc blessing 20000 mV or 4000 MHz is a lie, not an option
    list — the planner refuses it before any value is checked."""
    from dcent_toolbox.core.fleet_config import (
        FleetConfigError,
        resolve_bitaxe_option_list,
    )

    with pytest.raises(FleetConfigError, match="sanity-refused"):
        resolve_bitaxe_option_list(
            {"ASICModel": "BM1397", "frequencyOptions": [400, 485],
             "voltageOptions": [1200, 20000]}, None,
        )
    with pytest.raises(FleetConfigError, match="sanity-refused"):
        resolve_bitaxe_option_list(
            {"ASICModel": "BM1397", "frequencyOptions": [400, 4000],
             "voltageOptions": [1200]}, None,
        )


def test_bitaxe_device_doc_registry_subset_law():
    """When the doc names a registry-known ASIC, its lists must be a subset
    of the pinned registry — extra options are drift and refuse."""
    from dcent_toolbox.core.fleet_config import (
        FleetConfigError,
        resolve_bitaxe_option_list,
    )

    with pytest.raises(FleetConfigError, match="drifts from the pinned registry"):
        resolve_bitaxe_option_list(
            {"ASICModel": "BM1397", "frequencyOptions": [400, 485, 999],
             "voltageOptions": [1200]}, None,
        )
    # An exact-subset doc resolves fine and names the device provenance.
    resolved = resolve_bitaxe_option_list(
        {"ASICModel": "BM1397", "frequencyOptions": [400, 485],
         "voltageOptions": [1200, 1250]}, None,
    )
    assert resolved is not None and resolved[2] == "BM1397(device)"


def test_bitaxe_anonymous_and_lowercase_docs_get_the_strong_law():
    """ADV-S19-05/06: a doc with no ASICModel refuses (no weaker ceiling-only
    path); a lowercase model name still hits the registry subset law."""
    from dcent_toolbox.core.fleet_config import (
        REFUSAL_ASIC_OPTIONS_UNKNOWN,
        FleetConfigError,
        resolve_bitaxe_option_list,
    )

    # The anonymous doc resolves to None — the caller refuses the whole
    # value-bearing kind with asic_options_unknown (the strong law).
    assert resolve_bitaxe_option_list(
        {"frequencyOptions": [400, 1300], "voltageOptions": [1100, 2950]}, None,
    ) is None
    with pytest.raises(FleetConfigError, match="drifts from the pinned registry"):
        resolve_bitaxe_option_list(
            {"ASICModel": "bm1366", "frequencyOptions": [400, 999],
             "voltageOptions": [1100]}, None,
        )
