# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fleet remote-config plans — tuning / cooling apply + device export (E5 tail).

The ePIC 0.18.1 acquisition's §4.2 item 3 remainder (its E5 parity gap):
``tuning + cooling settings apply`` (``tuning_config``, ``set_tuning``,
``cooling_settings``) and ``device export``, with dry-runs. This module is
OUR desk-side version of that remainder — the same pure-planner honesty
model as :mod:`fleet_control`: the plan names exactly what would run per
device (verb + route + the exact body); execution stays with the gated
fleet-batch runner. The planner NEVER contacts a device and never
authorizes execution on its own.

THE REAL DAEMON SURFACE (grep-verified against
dcentos/dcentrald/dcentrald-api/src/rest.rs —
``build_router()`` — and the handlers in ``src/rest/late.rs``):

* tuning apply -> ``PUT /api/autotuner/active``
  (rest.rs:6696; handler ``put_autotuner_active`` at late.rs:20391).
  The body is the daemon's ``TunerMode`` (dcentrald-autotuner
  ``config.rs:660``, serde ``snake_case`` + internal tag ``"mode"``):
  ``{"mode": "performance"}`` | ``{"mode": "efficiency"}`` |
  ``{"mode": "power_target", "watts": 1..1800}`` |
  ``{"mode": "hashrate_target", "ths": >0}`` |
  ``{"mode": "manual", "freq_mhz": >0, "voltage_mv": 5000..20000}`` |
  ``{"mode": "heater", "btu_h": >0}``. The daemon re-validates every
  bound (``TunerMode::validate``, ``ABSOLUTE_MAX_WATTS = 1800``) — the
  planner mirrors only the obvious shape (closed keys, numeric fields,
  positivity) and refuses junk early; the daemon remains the gate.
* cooling apply -> ``POST /api/fan``
  (rest.rs:6587; handler ``post_fan`` at late.rs:11535). The body is
  ``{"mode": "quiet"|"balanced"|"performance"|"custom",
  "target_pwm": 0..100, "allow_loud": bool}``. The daemon clamps to the
  per-mode safety floor (Home 10 / Standard 20 / Hacker 0 PWM), caps
  normal requests at ``PWM_SAFETY_MAX`` = 30, and requires
  ``allow_loud`` above the home ceiling.
* device export -> the REAL read-only GET routes: ``GET /api/status``
  (rest.rs:6489), ``GET /api/stats`` (rest.rs:6633),
  ``GET /api/config/export`` (rest.rs:6533, the redacted full-config
  export). A POST-shaped device-side fleet profile export also exists
  (``POST /api/autotuner/fleet-profile/export``, rest.rs:6704) but is
  deliberately EXCLUDED from export plans: this lane's law is
  reads-are-GETs, never a write verb.

HONEST GAP (documented, not papered over): the daemon has NO single
``POST /api/autotuner/profile`` route — the ePIC-shaped "tuning profile
apply" splits on our side into the ``PUT /api/autotuner/active``
TunerMode apply above plus the no-body step routes
(``POST /api/autotuner/increment|decrement_{power,hashrate}_target``,
``POST /api/autotuner/set_default_hashrate_target``, rest.rs:6708-6726),
which are out of this planner's vocabulary (they carry no body, so a
fleet payload cannot express them). Likewise ``/api/thermal/cooling_modes``
is a GET-only static taxonomy catalog (rest.rs:6962), not an apply
surface — the only cooling WRITE route the daemon exposes is
``POST /api/fan``, so that is what a cooling apply maps to.

=====================================================================
THE AXEOS DIALECT — Bitaxe as a fleet-config citizen
(``plan_fleet_bitaxe_config`` / ``plan_bitaxe_device_export``)
=====================================================================

The second plan dialect (the round-5 Bitaxe feasibility lane's #1
product shape, internal development notes
§5.1): the same planner honesty model — dry-run default, typed-YES ack,
``authorizes_execution: False``, bounded payloads, dedup-refusing
targets — mapped onto the AxeOS REST surface every Bitaxe speaks
(stock esp-miner AND our own dcentaxe units, which deliberately expose
the AxeOS-shaped ``/api/system/info``). Everything below is
grep-verified against the held upstream clone
research/repos/ESP-Miner @ 8b17785
(``main/http_server/http_server.c``, ``main/nvs_config.c``,
``main/http_server/openapi.yaml``, ``main/device_config.h``) and its
``v2.15.1`` release pin; the per-board factory identity comes from the
20 ``config-*.cvs`` files (the project's single source of truth for
model/ASIC/clock identity).

* tuning apply -> ``PATCH /api/system`` body
  ``{"frequency": int, "coreVoltage": int}`` (either or both) — the
  keys are exactly ``AXE_SETTINGS_KEYS ∩ {frequency, coreVoltage}``
  from ``backends/bitaxe.py`` (test-pinned, not re-declared).
* cooling apply -> ``PATCH /api/system`` body
  ``{"fanspeed": 0..100, "autofanspeed": 0|1}`` — the AxeOS cooling
  surface (no fan "modes": autofanspeed selects the device's own
  curve with its ``minFanSpeed`` floor (default 25), manual
  ``fanspeed`` applies when autofanspeed is 0).
* device export -> GET-only reads: ``GET /api/system/info`` +
  ``GET /api/system/statistics`` (the reads-are-GETs law preserved
  verbatim — no AxeOS write verb appears in an export plan, ever).
* optional restart step -> ``POST /api/system/restart``, no body,
  ONLY as an explicitly operator-tagged step (``restart=True``); it is
  never auto-appended even though AxeOS needs a reboot before patched
  settings take effect — the plan says so in the manifest instead.

THE OPTION-LIST BOUNDING LAW (this dialect's central safety law). The
device-side PATCH handler validates ONLY ``min..max`` per setting —
``frequency`` is TYPE_FLOAT [1, 65535] and ``coreVoltage`` u16
[1, 65535] (``nvs_config.c:74-75`` in both held clones) — i.e. the
device itself will happily accept a brick-making frequency or voltage.
The legal values are published per model at ``GET /api/system/asic``
(``frequencyOptions`` / ``voltageOptions``, openapi ``SystemASIC``
schema; served from ``device_config.h``'s per-ASIC option arrays). The
planner therefore MIRRORS that publication and refuses early:
a tuning plan REFUSES (``out_of_option_list``) any frequency /
coreVoltage value not present in the target's own option list when
that list is known (supplied as the raw ``/api/system/asic`` document
per target, or resolved from the per-ASIC registry encoded below from
``device_config.h``), and REFUSES the whole value-bearing kind
(``asic_options_unknown``) when a supported target's list is unknown —
never an unbounded write, on any target, in any mode, ever.

AXEOS HONEST GAP (repeated, not papered over): the AxeOS surface has
NO autotuner-mode equivalent — there is no ``PUT /api/autotuner/active``
analogue, no performance/efficiency/power_target modes. "Tuning" on
this family means exactly setpoint writes (frequency / coreVoltage)
bounded by the device's own option lists; the planner says so in every
tuning manifest rather than faking a mode.

AXEOS COOLING SAFETY (the [10,100] fleet-floor posture, mirrored):
the same absolute thermal law as the daemon dialect runs BEFORE the
vocabulary gate — any fan-speed-family key at 0 (or an off-word)
refuses ``fan_floor_zero``; any fan-controller-family key off refuses
``fan_controller_disabled`` (AxeOS has no fan-controller-disable key;
the law is absolute, not vocabulary-dependent). On top of that,
``fanspeed`` is bounded to ``[10, 100]``: stock AxeOS itself accepts
0-100 (``nvs_config.c`` ``manualfanspeed`` min 0) — 0 is the fan-off
refusal and 1-9 is sub-floor exactly as the daemon dialect bounds
``target_pwm``; the deviation (fleet floor stricter than the stock
device) is deliberate and named in the refusal text. And a payload
that switches to manual (``autofanspeed: 0``) MUST name its
``fanspeed`` in the same body — switching while leaving the current
manual speed in place is a coverage-ambiguous write the plan refuses
(the same ambiguity law as the daemon dialect's ``custom`` mode).

COOLING SAFETY (the campaign's thermal law, mirroring PAUSE SAFETY): a
cooling apply may never disable or zero the fan floor while hashing is
plausible. Any cooling payload that would set the fan floor / fan PWM
to 0 (``target_pwm: 0`` or a ``fan_pct``-family key at 0) or disable
the fan controller (``fan_controller``-family key off/false/disabled)
REFUSES with the named refusals ``fan_floor_zero`` /
``fan_controller_disabled`` — checked BEFORE vocabulary validation so
the safety law fires even on keys outside the daemon's own grammar.
The daemon's per-mode floors then still apply beneath the plan.

DRY-RUN LAW: dry-run is the default. ``execute=False`` yields a
dry-run plan (review only). ``execute=True`` (an apply plan, meant for
the gated runner) additionally requires the typed acknowledgement
``ack="YES"`` and refuses with ``confirmation_required`` otherwise —
the same typed-YES law as the service's live gates. Either way the
manifest carries ``authorizes_execution: False``: the planner plans,
the runner executes, nothing else.

BOUNDS: payload is a bounded dict (<=32 keys, closed key vocabulary
per kind derived from what the daemon body actually accepts, string
values <=256 chars); targets dedup-refusing and bounded at 4096 (the
fleet_control law).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from dcent_toolbox.core.fleet_batch import BatchTarget

__all__ = [
    "CONFIG_KINDS",
    "EXPORT_FORMATS",
    "REFUSAL_FAN_FLOOR",
    "REFUSAL_FAN_DISABLE",
    "REFUSAL_CONFIRMATION_REQUIRED",
    "FleetConfigError",
    "DeviceConfigStep",
    "FleetConfigPlan",
    "DeviceExportStep",
    "DeviceExportPlan",
    "plan_fleet_config",
    "plan_device_export",
    "BITAXE_CONFIG_KINDS",
    "BITAXE_TUNING_KEYS",
    "BITAXE_COOLING_KEYS",
    "BITAXE_ASIC_OPTION_PROFILES",
    "REFUSAL_OUT_OF_OPTION_LIST",
    "REFUSAL_ASIC_OPTIONS_UNKNOWN",
    "BITAXE_DEVICE_ACTIONS",
    "BITAXE_EXPORT_READS",
    "resolve_bitaxe_option_list",
    "plan_fleet_bitaxe_config",
    "plan_bitaxe_device_export",
]

CONFIG_KINDS = ("tuning", "cooling")
EXPORT_FORMATS = ("json", "csv")

MAX_TARGETS = 4096            # the fleet_control bound law
MAX_PAYLOAD_KEYS = 32
MAX_VALUE_CHARS = 256

#: Named refusals (surface at HTTP as the ``refusal`` body field).
REFUSAL_FAN_FLOOR = "fan_floor_zero"
REFUSAL_FAN_DISABLE = "fan_controller_disabled"
REFUSAL_CONFIRMATION_REQUIRED = "confirmation_required"

#: Which firmware classes the config surface exists on (the
#: backend-supports-it law): these routes are DCENT daemon API — a
#: competitor backend has a different (unmapped) surface, so per-device
#: steps are honestly ``unsupported`` there, never a silent no-op.
_CONFIG_BACKENDS: dict[str, frozenset[str]] = {
    "tuning": frozenset({"dcentos"}),
    "cooling": frozenset({"dcentos"}),
}
_EXPORT_BACKENDS = frozenset({"dcentos"})

#: The per-kind device call (grep-verified real daemon routes; see the
#: module docstring for the exact handler lines).
_DEVICE_ACTIONS: dict[str, str] = {
    "tuning": "PUT /api/autotuner/active",
    "cooling": "POST /api/fan",
}

#: The read-only GET routes an export plan runs per device.
_EXPORT_READS: tuple[str, ...] = (
    "GET /api/status",
    "GET /api/stats",
    "GET /api/config/export",
)

#: Tuning body grammar = the daemon TunerMode (snake_case, tag "mode").
_TUNING_MODES = (
    "performance",
    "efficiency",
    "power_target",
    "hashrate_target",
    "manual",
    "heater",
)
_TUNING_MODE_FIELDS: dict[str, tuple[str, ...]] = {
    "performance": (),
    "efficiency": (),
    "power_target": ("watts",),
    "hashrate_target": ("ths",),
    "manual": ("freq_mhz", "voltage_mv"),
    "heater": ("btu_h",),
}
_TUNING_KEYS = frozenset({"mode", "watts", "ths", "freq_mhz", "voltage_mv", "btu_h"})

#: Cooling body grammar = the daemon /api/fan handler.
_COOLING_MODES = ("quiet", "balanced", "performance", "custom")
_COOLING_KEYS = frozenset({"mode", "target_pwm", "allow_loud"})

#: Safety-law vocabularies (checked BEFORE the closed-vocabulary gate so
#: the named safety refusal always wins, even on non-daemon key spellings).
_FAN_FLOOR_KEYS = ("fan_pct", "fan_pct_min", "fan_floor_pct", "fan_floor", "fan_pwm", "target_pwm")
_FAN_CONTROLLER_KEYS = ("fan_controller", "fan_control", "fan_enabled", "fan_control_enabled")
_FAN_OFF_WORDS = ("off", "disable", "disabled", "false", "no", "0")

# ---------------------------------------------------------------------------
# The AxeOS dialect (Bitaxe fleet citizen) — constants, registry, grammars
# ---------------------------------------------------------------------------

#: The kind words this dialect plans (same two words as the daemon
#: dialect; the BODY grammar and device routes are the AxeOS ones).
BITAXE_CONFIG_KINDS = ("tuning", "cooling")

#: Tuning body grammar = ``AXE_SETTINGS_KEYS ∩ {frequency, coreVoltage}``
#: (backends/bitaxe.py — the intersection is pinned by test, not
#: re-declared there). The device-side types are TYPE_FLOAT/u16, but the
#: fleet vocabulary is integers only (the option lists are integers).
BITAXE_TUNING_KEYS = frozenset({"frequency", "coreVoltage"})

#: Cooling body grammar = ``AXE_SETTINGS_KEYS ∩ {fanspeed, autofanspeed}``
#: (both spellings are the AxeOS rest_names; pinned by test).
BITAXE_COOLING_KEYS = frozenset({"fanspeed", "autofanspeed"})

#: Named refusals of the option-list bounding law.
REFUSAL_OUT_OF_OPTION_LIST = "out_of_option_list"
REFUSAL_ASIC_OPTIONS_UNKNOWN = "asic_options_unknown"

#: The per-kind device call in the AxeOS dialect (grep-verified real
#: routes: ``PATCH_update_settings`` registers ``/api/system`` with
#: HTTP_PATCH at http_server.c:1556; both kinds share the settings verb).
BITAXE_DEVICE_ACTIONS: dict[str, str] = {
    "tuning": "PATCH /api/system",
    "cooling": "PATCH /api/system",
}

#: The optional explicitly-tagged restart step's device call.
BITAXE_RESTART_ACTION = "POST /api/system/restart"

#: The read-only GET routes a Bitaxe export plan runs per device (the
#: reads-are-GETs law; the AxeOS write verbs — PATCH/POST settings,
#: restart, OTA — never appear in an export plan).
BITAXE_EXPORT_READS: tuple[str, ...] = (
    "GET /api/system/info",
    "GET /api/system/statistics",
)

#: The desk-side option-list registry, encoded ONCE from the held
#: upstream ``device_config.h`` @ 8b17785 (the same arrays the device
#: serves at ``GET /api/system/asic`` — asic_settings.c walks
#: ``frequency_options`` / ``voltage_options`` to build that response).
#: Shared between planner validation and tests (the §5.4 "encode once"
#: law). ``BM1370XP`` is the Gamma-Duo (board 650) variant the upstream
#: ``AsicConfig`` table names ``BM1370XP`` with its own frequency list
#: — a raw ``/api/system/asic`` document from a Duo publishes the XP
#: list under ASICModel "BM1370", so the registry key is the explicit
#: profile name, not a device-reported model string.
BITAXE_ASIC_OPTION_PROFILES: dict[str, dict[str, tuple[int, ...] | int]] = {
    # BM1397_FREQUENCY_OPTIONS / _VOLTAGE_OPTIONS (device_config.h:80,86)
    "BM1397": {
        "frequency": (400, 425, 450, 475, 485, 500, 525, 550, 575, 600),
        "voltage": (1100, 1150, 1200, 1250, 1300, 1350, 1400, 1450, 1500),
        "default_frequency": 425,
        "default_voltage": 1400,
    },
    # BM1366_FREQUENCY_OPTIONS / _VOLTAGE_OPTIONS (device_config.h:81,87)
    "BM1366": {
        "frequency": (400, 425, 450, 475, 485, 500, 525, 550, 575),
        "voltage": (1100, 1150, 1200, 1250, 1300),
        "default_frequency": 485,
        "default_voltage": 1200,
    },
    # BM1368_FREQUENCY_OPTIONS / _VOLTAGE_OPTIONS (device_config.h:82,88)
    "BM1368": {
        "frequency": (400, 425, 450, 475, 485, 490, 500, 525, 550, 575),
        "voltage": (1100, 1150, 1166, 1200, 1250, 1300),
        "default_frequency": 490,
        "default_voltage": 1166,
    },
    # BM1370_FREQUENCY_OPTIONS / _VOLTAGE_OPTIONS (device_config.h:83,89)
    "BM1370": {
        "frequency": (400, 490, 525, 550, 600, 625),
        "voltage": (1000, 1060, 1100, 1150, 1200, 1250),
        "default_frequency": 525,
        "default_voltage": 1150,
    },
    # BM1370_FRQUENCY_XP_OPTIONS (device_config.h:84) — the Gamma Duo
    # (board 650); same BM1370 voltage list, 400 MHz stock.
    "BM1370XP": {
        "frequency": (350, 375, 380, 400, 410),
        "voltage": (1000, 1060, 1100, 1150, 1200, 1250),
        "default_frequency": 400,
        "default_voltage": 1150,
    },
}


class FleetConfigError(ValueError):
    """Refusal from the fleet-config planner, with its named refusal word."""

    def __init__(self, refusal: str, detail: str) -> None:
        super().__init__(detail)
        self.refusal = refusal
        self.detail = detail


@dataclass(frozen=True)
class DeviceConfigStep:
    target_ip: str
    label: str
    config_kind: str
    action: str                     # the exact device call, or "" when unsupported
    payload: Mapping[str, Any]      # the exact body that would be sent
    supported: bool
    reason: str = ""


@dataclass(frozen=True)
class FleetConfigPlan:
    config_kind: str
    mode: str                       # "dry-run" | "apply"
    steps: tuple[DeviceConfigStep, ...]
    supported_count: int
    unsupported_count: int
    manifest: Mapping[str, Any]


@dataclass(frozen=True)
class DeviceExportStep:
    target_ip: str
    label: str
    http_port: int
    reads: tuple[str, ...]          # the exact GET routes (never a write verb)
    supported: bool
    reason: str = ""


@dataclass(frozen=True)
class DeviceExportPlan:
    fmt: str
    steps: tuple[DeviceExportStep, ...]
    supported_count: int
    unsupported_count: int
    manifest: Mapping[str, Any]


# ---------------------------------------------------------------------------
# Payload validation (bounded dict, closed vocabulary, safety law first)
# ---------------------------------------------------------------------------


def _check_cooling_safety(
    payload: Mapping[str, Any],
    *,
    floor_keys: tuple[str, ...] = _FAN_FLOOR_KEYS,
    controller_keys: tuple[str, ...] = _FAN_CONTROLLER_KEYS,
) -> None:
    """THE COOLING SAFETY LAW — never zero the fan floor, never disable it.

    Runs BEFORE the closed-vocabulary gate: a fan-off spelling the device
    grammar does not even carry still refuses by name here, because the
    law is absolute, not vocabulary-dependent. ``floor_keys`` /
    ``controller_keys`` let a dialect extend the key family (the AxeOS
    dialect adds its ``fanspeed`` / ``minFanSpeed`` spellings); the law
    itself never varies.
    """
    for key in floor_keys:
        value = payload.get(key)
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) and value == 0:
            raise FleetConfigError(
                REFUSAL_FAN_FLOOR,
                f"cooling payload key {key!r} at 0 would zero the fan floor "
                "while hashing is plausible — refused (the thermal law; the "
                "device-side floors are the minimum, never a target)",
            )
        if isinstance(value, str) and value.strip().lower() in _FAN_OFF_WORDS:
            raise FleetConfigError(
                REFUSAL_FAN_FLOOR,
                f"cooling payload key {key!r}={value!r} would zero the fan "
                "floor while hashing is plausible — refused (the thermal law)",
            )
    for key in controller_keys:
        value = payload.get(key)
        if value is None:
            continue
        off = value is False or (
            isinstance(value, str) and value.strip().lower() in _FAN_OFF_WORDS
        ) or (not isinstance(value, bool) and value == 0)
        if off:
            raise FleetConfigError(
                REFUSAL_FAN_DISABLE,
                f"cooling payload key {key!r}={value!r} would disable the fan "
                "controller while hashing is plausible — refused (the thermal "
                "law; there is no fan-controller-disable key in this API and "
                "none may be added without the thermal review)",
            )


def _check_bounded_dict(payload: Any) -> Mapping[str, Any]:
    if not isinstance(payload, dict):
        raise FleetConfigError(
            "bad_config_payload", "payload must be a JSON object (a bounded dict)"
        )
    if not payload:
        raise FleetConfigError("bad_config_payload", "payload must not be empty")
    if len(payload) > MAX_PAYLOAD_KEYS:
        raise FleetConfigError(
            "bad_config_payload",
            f"payload is bounded at {MAX_PAYLOAD_KEYS} keys (got {len(payload)})",
        )
    for key, value in payload.items():
        if not isinstance(key, str) or not key.strip():
            raise FleetConfigError("bad_config_payload", "payload keys must be non-empty strings")
        if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
            raise FleetConfigError(
                "bad_config_payload",
                f"payload value for {key!r} exceeds {MAX_VALUE_CHARS} chars "
                f"(got {len(value)})",
            )
        if not isinstance(value, (str, int, float, bool)):
            raise FleetConfigError(
                "bad_config_payload",
                f"payload value for {key!r} must be a string, number or bool",
            )
    return payload


def _check_tuning_payload(payload: Mapping[str, Any]) -> None:
    unknown = sorted(set(payload) - _TUNING_KEYS)
    if unknown:
        raise FleetConfigError(
            "bad_config_key",
            f"tuning payload keys are a closed vocabulary "
            f"({', '.join(sorted(_TUNING_KEYS))}); unknown: {', '.join(unknown)}",
        )
    mode = payload.get("mode")
    if not isinstance(mode, str) or mode.strip().lower() not in _TUNING_MODES:
        raise FleetConfigError(
            "bad_config_payload",
            f"tuning payload requires mode in ({', '.join(_TUNING_MODES)}) "
            f"(the daemon TunerMode body; got {mode!r})",
        )
    mode = mode.strip().lower()
    extra = sorted(set(payload) - {"mode"} - set(_TUNING_MODE_FIELDS[mode]))
    if extra:
        raise FleetConfigError(
            "bad_config_key",
            f"tuning mode {mode!r} accepts only "
            f"({', '.join(_TUNING_MODE_FIELDS[mode] or ('mode',))}); "
            f"unexpected: {', '.join(extra)}",
        )
    import math

    # Per-field daemon-type law (TunerMode serde types, config.rs:664-672):
    # watts u32, ths f64, freq_mhz u16, voltage_mv u32, btu_h u32. The
    # planner refuses what the daemon would reject — a float watt, a
    # >u16 frequency, or a non-finite hashrate must die HERE, not at the
    # device (ADV-S17 M3).
    integer_fields = {"watts", "freq_mhz", "btu_h"}
    for field_name in _TUNING_MODE_FIELDS[mode]:
        value = payload.get(field_name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise FleetConfigError(
                "bad_config_payload",
                f"tuning mode {mode!r} requires numeric {field_name} (got {value!r})",
            )
        if isinstance(value, float) and not math.isfinite(value):
            raise FleetConfigError(
                "bad_config_payload",
                f"tuning mode {mode!r} {field_name} must be finite "
                f"(got {value!r}) — NaN/inf never reach a device",
            )
        if value <= 0:
            raise FleetConfigError(
                "bad_config_payload",
                f"tuning mode {mode!r} {field_name} must be > 0 (the daemon "
                "TunerMode::validate bound; got "
                f"{value!r})",
            )
        if field_name in integer_fields and not isinstance(value, int):
            raise FleetConfigError(
                "bad_config_payload",
                f"tuning mode {mode!r} {field_name} must be an integer "
                f"(the daemon {field_name} is a u32/u16 field; got {value!r})",
            )
    freq_mhz = payload.get("freq_mhz")
    if freq_mhz is not None and freq_mhz > 65535:
        raise FleetConfigError(
            "bad_config_payload",
            f"tuning manual freq_mhz must be <= 65535 (the daemon u16 "
            f"field bound; got {freq_mhz!r})",
        )
    voltage_mv = payload.get("voltage_mv")
    if voltage_mv is not None and (
        isinstance(voltage_mv, bool) or not isinstance(voltage_mv, (int, float))
        or not (5000 <= voltage_mv <= 20000)
    ):
        raise FleetConfigError(
            "bad_config_payload",
            f"tuning manual voltage_mv must be in [5000, 20000] (the daemon "
            f"TunerMode::validate bound; got {voltage_mv!r})",
        )
    watts = payload.get("watts")
    if watts is not None and watts > 1800:
        raise FleetConfigError(
            "bad_config_payload",
            f"tuning power_target watts must be in [1, 1800] (the daemon "
            f"ABSOLUTE_MAX_WATTS bound; got {watts!r})",
        )


def _check_cooling_payload(payload: Mapping[str, Any]) -> None:
    _check_cooling_safety(payload)
    unknown = sorted(set(payload) - _COOLING_KEYS)
    if unknown:
        raise FleetConfigError(
            "bad_config_key",
            f"cooling payload keys are a closed vocabulary "
            f"({', '.join(sorted(_COOLING_KEYS))}); unknown: {', '.join(unknown)}",
        )
    mode = payload.get("mode")
    if not isinstance(mode, str) or mode.strip().lower() not in _COOLING_MODES:
        raise FleetConfigError(
            "bad_config_payload",
            f"cooling payload requires mode in ({', '.join(_COOLING_MODES)}) "
            f"(the daemon /api/fan body; got {mode!r})",
        )
    mode = mode.strip().lower()
    if mode != "custom" and "target_pwm" in payload:
        raise FleetConfigError(
            "bad_config_key",
            f"cooling mode {mode!r} is a preset (no target_pwm; the daemon "
            "maps quiet/balanced/performance to fixed PWMs)",
        )
    if mode == "custom" and "target_pwm" not in payload:
        raise FleetConfigError(
            "bad_config_payload",
            "cooling mode 'custom' requires target_pwm (the daemon would "
            "silently default an absent pwm to 10; the planner refuses the "
            "ambiguity — a fleet-wide fan command must name its number)",
        )
    pwm = payload.get("target_pwm")
    if pwm is not None:
        if isinstance(pwm, bool) or not isinstance(pwm, int):
            raise FleetConfigError(
                "bad_config_payload",
                f"cooling target_pwm must be an integer percent (got {pwm!r})",
            )
        if not (10 <= pwm <= 100):
            raise FleetConfigError(
                "bad_config_payload",
                f"cooling target_pwm must be in [10, 100] (0 is the fan-floor "
                "refusal; 1-9 is sub-Home-floor — the daemon's Hacker "
                "profile would accept it while hashing, the fleet surface "
                f"does not; got {pwm!r})",
            )
    allow_loud = payload.get("allow_loud")
    if allow_loud is not None and not isinstance(allow_loud, bool):
        raise FleetConfigError(
            "bad_config_payload",
            f"cooling allow_loud must be a bool (got {allow_loud!r})",
        )


def _check_targets(targets: Sequence[BatchTarget]) -> list[BatchTarget]:
    if not targets:
        raise FleetConfigError("bad_config_targets", "a config plan requires at least one target")
    if len(targets) > MAX_TARGETS:
        raise FleetConfigError(
            "bad_config_targets", f"a config plan is bounded at {MAX_TARGETS} targets"
        )
    seen: set[str] = set()
    for target in targets:
        if target.ip in seen:
            raise FleetConfigError(
                "bad_config_targets", f"duplicate target ip: {target.ip}"
            )
        seen.add(target.ip)
    return list(targets)


# ---------------------------------------------------------------------------
# Planners
# ---------------------------------------------------------------------------


def plan_fleet_config(
    config_kind: str,
    payload: Mapping[str, Any],
    targets: Sequence[BatchTarget],
    *,
    execute: bool = False,
    ack: Optional[str] = None,
) -> FleetConfigPlan:
    """Expand one tuning/cooling apply over the fleet into per-device steps.

    ``config_kind`` is one of :data:`CONFIG_KINDS`. ``payload`` is the
    bounded, closed-vocabulary body the daemon route accepts (see the
    module docstring for the exact grammar and the grep-verified route
    each kind maps to). The DRY-RUN LAW: ``execute=False`` (the default)
    yields a review-only dry-run plan; ``execute=True`` additionally
    requires the typed acknowledgement ``ack="YES"`` and refuses with
    ``confirmation_required`` otherwise. The plan never authorizes
    execution on its own — that stays with the gated fleet-batch runner.
    """
    kind = (config_kind or "").strip().lower()
    if kind not in CONFIG_KINDS:
        raise FleetConfigError(
            "bad_config_kind",
            f"unknown config kind {config_kind!r} (known: {', '.join(CONFIG_KINDS)})",
        )
    checked_targets = _check_targets(targets)
    body = _check_bounded_dict(payload)
    if kind == "tuning":
        _check_tuning_payload(body)
    else:
        _check_cooling_payload(body)
    if execute and (not isinstance(ack, str) or ack.strip().upper() != "YES"):
        raise FleetConfigError(
            REFUSAL_CONFIRMATION_REQUIRED,
            "a config APPLY plan requires the typed acknowledgement ack=\"YES\" "
            "(the same typed-YES law as the live batch gates): it names a "
            "tuning/cooling write that the gated runner would send to every "
            "supported device. Run the dry-run first (execute=False, the "
            "default) and read the plan.",
        )

    # Normalize the echoed body: lowercase mode, drop whitespace keys.
    mode = str(body.get("mode", "")).strip().lower()
    echoed: dict[str, Any] = {"mode": mode}
    for key, value in body.items():
        if key != "mode":
            echoed[key] = value

    steps: list[DeviceConfigStep] = []
    for target in checked_targets:
        firmware_class = (target.firmware_class or "").strip().lower()
        supported = firmware_class in _CONFIG_BACKENDS[kind]
        if supported:
            steps.append(DeviceConfigStep(
                target_ip=target.ip,
                label=target.with_label(),
                config_kind=kind,
                action=_DEVICE_ACTIONS[kind],
                payload=dict(echoed),
                supported=True,
                reason=(
                    f"firmware_class={firmware_class} runs the DCENT daemon "
                    f"({echoed})"
                ),
            ))
        else:
            missing = "unclassified target" if not firmware_class else (
                f"firmware_class={firmware_class} does not expose the DCENT "
                "daemon config surface"
            )
            steps.append(DeviceConfigStep(
                target_ip=target.ip,
                label=target.with_label(),
                config_kind=kind,
                action="",
                payload={},
                supported=False,
                reason=missing,
            ))

    supported_count = sum(1 for step in steps if step.supported)
    manifest: dict[str, Any] = {
        "schema": "dcentos.fleet-config-plan.v1",
        "config_kind": kind,
        "mode": "apply" if execute else "dry-run",
        "targets": len(steps),
        "supported": supported_count,
        "unsupported": len(steps) - supported_count,
        "device_actions": sorted({step.action for step in steps if step.supported}),
        "authorizes_execution": False,
        "execution_note": (
            "the plan names exactly what would run; execution stays with the "
            "gated fleet-batch runner (typed ack, per-device receipts)"
        ),
    }
    if execute:
        manifest["ack"] = "YES"
    if kind == "cooling":
        manifest["cooling_safety"] = (
            "cooling never zeroes the fan floor or disables the fan controller "
            "while hashing is plausible — such payloads refuse "
            f"({REFUSAL_FAN_FLOOR} / {REFUSAL_FAN_DISABLE}); the daemon's "
            "per-mode floors (home 10 / standard 20 PWM) still apply beneath "
            "this plan"
        )
    return FleetConfigPlan(
        config_kind=kind,
        mode="apply" if execute else "dry-run",
        steps=tuple(steps),
        supported_count=supported_count,
        unsupported_count=len(steps) - supported_count,
        manifest=manifest,
    )


def plan_device_export(
    targets: Sequence[BatchTarget],
    format: str = "json",
) -> DeviceExportPlan:
    """Expand a device export over the fleet into per-device READ steps.

    ``format`` is one of :data:`EXPORT_FORMATS` (the operator-side
    serialization choice — the per-device reads are identical GETs either
    way; a csv plan differs only in how the runner serializes the
    collected documents). Every step names the real read-only GET routes
    (``/api/status``, ``/api/stats``, ``/api/config/export``); the plan
    NEVER contains a write verb, and the device-side POST-shaped fleet
    profile export is excluded by that law (see the module docstring).
    """
    fmt = (format or "").strip().lower()
    if fmt not in EXPORT_FORMATS:
        raise FleetConfigError(
            "bad_export_format",
            f"export format must be one of {', '.join(EXPORT_FORMATS)} (got {format!r})",
        )
    checked_targets = _check_targets(targets)

    steps: list[DeviceExportStep] = []
    for target in checked_targets:
        firmware_class = (target.firmware_class or "").strip().lower()
        supported = firmware_class in _EXPORT_BACKENDS
        if supported:
            steps.append(DeviceExportStep(
                target_ip=target.ip,
                label=target.with_label(),
                http_port=target.http_port,
                reads=_EXPORT_READS,
                supported=True,
                reason=(
                    f"firmware_class={firmware_class} runs the DCENT daemon "
                    "read-only GET surface"
                ),
            ))
        else:
            missing = "unclassified target" if not firmware_class else (
                f"firmware_class={firmware_class} does not expose the DCENT "
                "daemon read-only GET surface"
            )
            steps.append(DeviceExportStep(
                target_ip=target.ip,
                label=target.with_label(),
                http_port=target.http_port,
                reads=(),
                supported=False,
                reason=missing,
            ))

    supported_count = sum(1 for step in steps if step.supported)
    manifest = {
        "schema": "dcentos.fleet-export-plan.v1",
        "format": fmt,
        "targets": len(steps),
        "supported": supported_count,
        "unsupported": len(steps) - supported_count,
        "reads": list(_EXPORT_READS),
        "writes": [],
        "write_law": (
            "an export plan is reads-only: every step is a GET against the "
            "daemon inventory/status surface; no write verb appears in any "
            "step, ever"
        ),
        "serialization_note": (
            f"format={fmt} is the operator-side serialization of the "
            "collected documents (chosen by the runner after the reads); "
            "the per-device reads are identical for json and csv"
        ),
        "authorizes_execution": False,
        "execution_note": (
            "the plan names exactly what would run; collection stays with "
            "the gated fleet-batch runner"
        ),
    }
    return DeviceExportPlan(
        fmt=fmt,
        steps=tuple(steps),
        supported_count=supported_count,
        unsupported_count=len(steps) - supported_count,
        manifest=manifest,
    )


# ---------------------------------------------------------------------------
# The AxeOS dialect — payload grammars
# ---------------------------------------------------------------------------

#: The AxeOS spellings of the fan-floor key family (the safety law fires
#: on these BEFORE the closed-vocabulary gate, mirroring the daemon
#: dialect; ``minFanSpeed`` is the device's auto-curve floor — NVS
#: ``minfanspeed``, default 25, accepted range 0-99 — zeroing it while
#: hashing is plausible is the same thermal refusal).
_BITAXE_FAN_FLOOR_KEYS = _FAN_FLOOR_KEYS + (
    "fanspeed", "minfanspeed", "minFanSpeed", "manualFanSpeed",
)


def _check_bitaxe_cooling_safety(payload: Mapping[str, Any]) -> None:
    """The AxeOS arm of the thermal law (same named refusals)."""
    _check_cooling_safety(
        payload, floor_keys=_BITAXE_FAN_FLOOR_KEYS,
    )


def _check_bitaxe_tuning_payload(payload: Mapping[str, Any]) -> None:
    unknown = sorted(set(payload) - BITAXE_TUNING_KEYS)
    if unknown:
        raise FleetConfigError(
            "bad_config_key",
            f"bitaxe tuning payload keys are a closed vocabulary "
            f"({', '.join(sorted(BITAXE_TUNING_KEYS))} — AXE_SETTINGS_KEYS "
            f"∩ tuning); unknown: {', '.join(unknown)}",
        )
    for key in ("frequency", "coreVoltage"):
        value = payload.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            raise FleetConfigError(
                "bad_config_payload",
                f"bitaxe tuning {key} must be an integer (the option lists "
                f"are integers; got {value!r})",
            )
        if not (1 <= value <= 65535):
            # The device-side u16 [1, 65535] bound (nvs_config.c) — the
            # option-list law below is far stricter, but this catches the
            # type-level junk first with a clearer message.
            raise FleetConfigError(
                "bad_config_payload",
                f"bitaxe tuning {key} must be in [1, 65535] (the device "
                f"u16 field bound; got {value!r})",
            )


def _check_bitaxe_cooling_payload(payload: Mapping[str, Any]) -> None:
    _check_bitaxe_cooling_safety(payload)
    unknown = sorted(set(payload) - BITAXE_COOLING_KEYS)
    if unknown:
        raise FleetConfigError(
            "bad_config_key",
            f"bitaxe cooling payload keys are a closed vocabulary "
            f"({', '.join(sorted(BITAXE_COOLING_KEYS))} — the AxeOS "
            f"rest_names); unknown: {', '.join(unknown)}",
        )
    fanspeed = payload.get("fanspeed")
    if fanspeed is not None:
        if isinstance(fanspeed, bool) or not isinstance(fanspeed, int):
            raise FleetConfigError(
                "bad_config_payload",
                f"bitaxe cooling fanspeed must be an integer percent "
                f"(got {fanspeed!r})",
            )
        if not (10 <= fanspeed <= 100):
            raise FleetConfigError(
                "bad_config_payload",
                f"bitaxe cooling fanspeed must be in [10, 100] (the fleet "
                "fan-floor posture: 0 is the fan-floor refusal; 1-9 is "
                "sub-floor — stock AxeOS accepts 0-100 (manualfanspeed min "
                "0) while hashing, the fleet surface does not; got "
                f"{fanspeed!r})",
            )
    autofanspeed = payload.get("autofanspeed")
    if autofanspeed is not None:
        if isinstance(autofanspeed, bool):
            autofanspeed = int(autofanspeed)
        if not isinstance(autofanspeed, int) or autofanspeed not in (0, 1):
            raise FleetConfigError(
                "bad_config_payload",
                f"bitaxe cooling autofanspeed must be 0 or 1 (the AxeOS "
                f"bool spelling; got {payload.get('autofanspeed')!r})",
            )
        if autofanspeed == 0 and "fanspeed" not in payload:
            raise FleetConfigError(
                "bad_config_payload",
                "bitaxe cooling autofanspeed=0 switches the device to the "
                "manual fanspeed WITHOUT naming it — the plan refuses the "
                "coverage ambiguity (name fanspeed in the same body; the "
                "auto curve keeps its own on-device minFanSpeed floor)",
            )


# ---------------------------------------------------------------------------
# The AxeOS dialect — the option-list bounding law
# ---------------------------------------------------------------------------


def resolve_bitaxe_option_list(
    asic_doc: Mapping[str, Any] | None,
    asic_model: str | None,
) -> tuple[tuple[int, ...], tuple[int, ...], str] | None:
    """Resolve one target's (frequency, voltage, provenance) option lists.

    Preferred input: the raw ``GET /api/system/asic`` document (exactly
    what the device publishes — ``ASICModel`` + ``frequencyOptions`` +
    ``voltageOptions`` per the openapi ``SystemASIC`` schema). Fallback:
    an ASIC model / profile string looked up in the desk-side registry
    (:data:`BITAXE_ASIC_OPTION_PROFILES`, encoded from the held
    ``device_config.h``). Returns ``None`` when neither input yields a
    list — the caller then refuses the value-bearing kind (the bounding
    law: never an unbounded write).
    """
    if isinstance(asic_doc, Mapping):
        freq = asic_doc.get("frequencyOptions")
        volt = asic_doc.get("voltageOptions")
        model = str(asic_doc.get("ASICModel", "") or "").strip()
        if (
            isinstance(freq, (list, tuple)) and freq
            and isinstance(volt, (list, tuple)) and volt
            and all(isinstance(v, int) and not isinstance(v, bool) for v in (*freq, *volt))
            and model  # ADV-S19-05: an anonymous doc gets no weaker law
        ):
            # ADV-S18-03: the raw device doc is UNTRUSTED input — the device
            # PATCH accepts any u16, so a drifted/lying doc would bless
            # arbitrary values. Two independent bounds before the doc is
            # accepted: (1) absolute sanity ceilings (the registry families
            # span 400-625 MHz / 1000-1500 mV — anything past double the
            # widest family span is not a tuning option, it is a lie), and
            # (2) when the doc names a registry-known ASICModel, its lists
            # must be a SUBSET of the registry's (drift refuses; the
            # registry is the pinned truth, the doc is the detail).
            _FREQ_CEILING_MHZ = 1300
            _VOLT_CEILING_MV = 3000
            if any(v > _FREQ_CEILING_MHZ for v in freq) or any(v > _VOLT_CEILING_MV for v in volt):
                raise FleetConfigError(
                    REFUSAL_ASIC_OPTIONS_UNKNOWN,
                    f"target ASIC doc sanity-refused: frequency/voltage options "
                    f"exceed the absolute ceilings ({_FREQ_CEILING_MHZ} MHz / "
                    f"{_VOLT_CEILING_MV} mV — the device-side PATCH accepts any "
                    "u16, so an unbounded doc is a lie, not an option list)",
                )
            # ADV-S19-06: attacker-controlled casing must not select the
            # weaker law — the lookup normalizes both sides.
            profile = BITAXE_ASIC_OPTION_PROFILES.get(
                model, BITAXE_ASIC_OPTION_PROFILES.get(model.upper())
            )
            if profile is not None:
                registry_freq = set(profile["frequency"])
                registry_volt = set(profile["voltage"])
                extra_freq = sorted(set(freq) - registry_freq)
                extra_volt = sorted(set(volt) - registry_volt)
                if extra_freq or extra_volt:
                    raise FleetConfigError(
                        REFUSAL_ASIC_OPTIONS_UNKNOWN,
                        f"target ASIC doc for {model} drifts from the pinned "
                        f"registry (extra frequency {extra_freq}, extra "
                        f"voltage {extra_volt}) — the registry is the truth, "
                        "the device doc the detail; refusing both",
                    )
            provenance = f"{model or 'unknown-model'}(device)"
            return (tuple(freq), tuple(volt), provenance)
    name = (asic_model or "").strip()
    if name:
        profile = BITAXE_ASIC_OPTION_PROFILES.get(name)
        if profile is not None:
            return (
                tuple(profile["frequency"]),  # type: ignore[arg-type]
                tuple(profile["voltage"]),  # type: ignore[arg-type]
                f"{name}(registry)",
            )
    return None


def _check_bitaxe_option_bounds(
    payload: Mapping[str, Any],
    targets: Sequence[BatchTarget],
    asic_options: Mapping[str, Mapping[str, Any]] | None,
    asic_models: Mapping[str, str] | None,
) -> dict[str, str]:
    """THE OPTION-LIST BOUNDING LAW — every supported target, every value.

    For every ``bitaxe``-class target the plan must know that target's
    option list (raw ``/api/system/asic`` doc preferred, registry
    fallback). Unknown list -> the whole value-bearing kind refuses
    (:data:`REFUSAL_ASIC_OPTIONS_UNKNOWN`). A value outside the known
    list -> the whole plan refuses
    (:data:`REFUSAL_OUT_OF_OPTION_LIST`) naming the target, the model
    and the legal values. Returns the per-target provenance map for the
    manifest (the review artifact showing WHERE each bound came from).
    """
    asic_options = asic_options or {}
    asic_models = asic_models or {}
    provenance: dict[str, str] = {}
    for target in targets:
        if (target.firmware_class or "").strip().lower() != "bitaxe":
            continue  # non-bitaxe targets are per-step unsupported, not bounded here
        resolved = resolve_bitaxe_option_list(
            asic_options.get(target.ip), asic_models.get(target.ip),
        )
        if resolved is None:
            hint = ""
            if target.ip not in asic_options and target.ip not in asic_models:
                hint = (
                    f" — fetch GET /api/system/asic from {target.ip} "
                    "(backends.bitaxe get_asic_options) or pass its ASICModel"
                )
            raise FleetConfigError(
                REFUSAL_ASIC_OPTIONS_UNKNOWN,
                f"target {target.ip}: no ASIC option list known for the "
                "tuning plan (the device-side PATCH accepts ANY frequency/"
                "coreVoltage in [1, 65535] — grep-verified nvs_config.c — so "
                "this planner never emits an unbounded write)"
                + hint,
            )
        freq_list, volt_list, source = resolved
        provenance[target.ip] = source
        for key, legal in (("frequency", freq_list), ("coreVoltage", volt_list)):
            value = payload.get(key)
            if value is None or value in legal:
                continue
            raise FleetConfigError(
                REFUSAL_OUT_OF_OPTION_LIST,
                f"target {target.ip} ({source}): {key}={value} is not in "
                f"the model's option list {list(legal)} — the device would "
                "accept the write (its PATCH validates only 1..65535) but "
                "this planner refuses it pre-contact; pick a listed value "
                "or re-filter the fleet by model/ASIC",
            )
    return provenance


# ---------------------------------------------------------------------------
# The AxeOS dialect — planners
# ---------------------------------------------------------------------------


def plan_fleet_bitaxe_config(
    config_kind: str,
    payload: Mapping[str, Any],
    targets: Sequence[BatchTarget],
    *,
    asic_options: Optional[Mapping[str, Mapping[str, Any]]] = None,
    asic_models: Optional[Mapping[str, str]] = None,
    execute: bool = False,
    ack: Optional[str] = None,
    restart: bool = False,
) -> FleetConfigPlan:
    """Expand one AxeOS tuning/cooling apply over a Bitaxe fleet.

    The Bitaxe fleet-citizen planner (the feasibility lane's §5.1
    dialect): ``config_kind`` is one of :data:`BITAXE_CONFIG_KINDS`;
    ``payload`` is the closed-vocabulary ``PATCH /api/system`` body
    (see the module docstring for both grammars and the two safety
    laws). ``asic_options`` maps target ip -> the raw
    ``GET /api/system/asic`` document (preferred); ``asic_models``
    maps ip -> ASIC model / registry profile name (desk-side fallback).
    THE OPTION-LIST BOUNDING LAW: a tuning plan requires a known option
    list for EVERY supported target and refuses any out-of-list value
    pre-contact (the device itself validates only 1..65535). DRY-RUN
    LAW: ``execute=False`` (the default) yields a review-only plan;
    ``execute=True`` additionally requires the typed acknowledgement
    ``ack="YES"``. ``restart=True`` appends an EXPLICITLY-tagged
    ``POST /api/system/restart`` step per supported device (never
    auto-appended; AxeOS needs a reboot before patched settings take
    effect, and the manifest says so instead of acting).
    """
    kind = (config_kind or "").strip().lower()
    if kind not in BITAXE_CONFIG_KINDS:
        raise FleetConfigError(
            "bad_config_kind",
            f"unknown bitaxe config kind {config_kind!r} (known: "
            f"{', '.join(BITAXE_CONFIG_KINDS)})",
        )
    if restart not in (True, False):
        raise FleetConfigError(
            "bad_config_payload", "restart must be a boolean",
        )
    checked_targets = _check_targets(targets)
    body = _check_bounded_dict(payload)
    if kind == "tuning":
        _check_bitaxe_tuning_payload(body)
    else:
        _check_bitaxe_cooling_payload(body)
    if execute and (not isinstance(ack, str) or ack.strip().upper() != "YES"):
        raise FleetConfigError(
            REFUSAL_CONFIRMATION_REQUIRED,
            "a bitaxe config APPLY plan requires the typed acknowledgement "
            'ack="YES" (the same typed-YES law as the live batch gates): it '
            "names a PATCH /api/system write that the gated runner would "
            "send to every supported device. Run the dry-run first "
            "(execute=False, the default) and read the plan.",
        )

    # Normalize the echoed body: autofanspeed bool -> the AxeOS 0|1 int.
    echoed: dict[str, Any] = dict(body)
    if isinstance(echoed.get("autofanspeed"), bool):
        echoed["autofanspeed"] = int(echoed["autofanspeed"])

    provenance: dict[str, str] = {}
    if kind == "tuning":
        provenance = _check_bitaxe_option_bounds(
            body, checked_targets, asic_options, asic_models,
        )

    steps: list[DeviceConfigStep] = []
    for target in checked_targets:
        firmware_class = (target.firmware_class or "").strip().lower()
        supported = firmware_class == "bitaxe"
        if supported:
            steps.append(DeviceConfigStep(
                target_ip=target.ip,
                label=target.with_label(),
                config_kind=kind,
                action=BITAXE_DEVICE_ACTIONS[kind],
                payload=dict(echoed),
                supported=True,
                reason=(
                    f"firmware_class={firmware_class} speaks the AxeOS "
                    f"settings surface ({echoed})"
                    + (
                        f"; bounds from {provenance[target.ip]}"
                        if kind == "tuning" else ""
                    )
                ),
            ))
            if restart:
                steps.append(DeviceConfigStep(
                    target_ip=target.ip,
                    label=target.with_label(),
                    config_kind="restart",
                    action=BITAXE_RESTART_ACTION,
                    payload={},
                    supported=True,
                    reason=(
                        "EXPLICIT operator-tagged restart (restart=True); "
                        "never auto-appended — AxeOS applies patched "
                        "settings only after a reboot"
                    ),
                ))
        else:
            missing = "unclassified target" if not firmware_class else (
                f"firmware_class={firmware_class} does not expose the AxeOS "
                "settings surface"
            )
            steps.append(DeviceConfigStep(
                target_ip=target.ip,
                label=target.with_label(),
                config_kind=kind,
                action="",
                payload={},
                supported=False,
                reason=missing,
            ))

    supported_count = sum(1 for step in steps if step.supported)
    supported_devices = sum(
        1 for t in checked_targets
        if (t.firmware_class or "").strip().lower() == "bitaxe"
    )
    manifest: dict[str, Any] = {
        "schema": "dcent.bitaxe-fleet-config-plan.v1",
        "config_kind": kind,
        "mode": "apply" if execute else "dry-run",
        "targets": len(checked_targets),
        # DEVICE counts (a restart=True plan carries an extra step per
        # supported device; step-level counts live on the dataclass).
        "supported_devices": supported_devices,
        "unsupported_devices": len(checked_targets) - supported_devices,
        "device_actions": sorted({step.action for step in steps if step.supported}),
        "restart": "operator-tagged" if restart else "none",
        "authorizes_execution": False,
        "execution_note": (
            "the plan names exactly what would run; execution stays with "
            "the gated fleet-batch runner (BitAxeBackend.patch_system per "
            "device, typed ack, per-device receipts; a reboot is required "
            "before patched settings take effect)"
        ),
    }
    if execute:
        manifest["ack"] = "YES"
    if kind == "tuning":
        manifest["option_lists"] = dict(provenance)
        manifest["bounding_law"] = (
            "every frequency/coreVoltage value must be in the target's own "
            "GET /api/system/asic option list (raw device document "
            "preferred, per-ASIC registry fallback); unknown list -> the "
            "tuning kind refuses (asic_options_unknown); out-of-list value "
            "-> the plan refuses (out_of_option_list) pre-contact — the "
            "device-side PATCH validates only 1..65535, so this planner "
            "never emits an unbounded write"
        )
        manifest["honest_gap"] = (
            "the AxeOS surface has NO autotuner-mode equivalent (no "
            "PUT /api/autotuner/active analogue): tuning here means "
            "setpoint writes bounded by the device's own option lists, "
            "not a mode"
        )
    if kind == "cooling":
        manifest["cooling_safety"] = (
            "cooling never zeroes the fan floor or disables the fan "
            "controller while hashing is plausible — such payloads refuse "
            f"({REFUSAL_FAN_FLOOR} / {REFUSAL_FAN_DISABLE}); fanspeed is "
            "bounded to [10, 100] (0 = fan-off refusal; 1-9 sub-floor — "
            "stricter than stock AxeOS's own 0-100 by the fleet-floor "
            "posture); switching to manual (autofanspeed=0) must name its "
            "fanspeed; the device's auto-curve minFanSpeed floor (default "
            "25) still applies beneath this plan"
        )
    return FleetConfigPlan(
        config_kind=kind,
        mode="apply" if execute else "dry-run",
        steps=tuple(steps),
        supported_count=supported_count,
        unsupported_count=len(steps) - supported_count,
        manifest=manifest,
    )


def plan_bitaxe_device_export(
    targets: Sequence[BatchTarget],
    format: str = "json",
) -> DeviceExportPlan:
    """Expand a Bitaxe device export into per-device READ steps.

    The reads-are-GETs law preserved verbatim: every supported step is
    exactly ``GET /api/system/info`` + ``GET /api/system/statistics``
    (the AxeOS inventory/statistics reads the openapi publishes); no
    AxeOS write verb — not the settings PATCH, not restart, not OTA —
    appears in an export plan, ever. ``format`` is the operator-side
    serialization choice only (same law as the daemon export planner).
    """
    fmt = (format or "").strip().lower()
    if fmt not in EXPORT_FORMATS:
        raise FleetConfigError(
            "bad_export_format",
            f"export format must be one of {', '.join(EXPORT_FORMATS)} (got {format!r})",
        )
    checked_targets = _check_targets(targets)

    steps: list[DeviceExportStep] = []
    for target in checked_targets:
        firmware_class = (target.firmware_class or "").strip().lower()
        supported = firmware_class == "bitaxe"
        if supported:
            steps.append(DeviceExportStep(
                target_ip=target.ip,
                label=target.with_label(),
                http_port=target.http_port,
                reads=BITAXE_EXPORT_READS,
                supported=True,
                reason=(
                    f"firmware_class={firmware_class} exposes the AxeOS "
                    "read-only GET surface (works for stock AxeOS and "
                    "dcentaxe units alike)"
                ),
            ))
        else:
            missing = "unclassified target" if not firmware_class else (
                f"firmware_class={firmware_class} does not expose the AxeOS "
                "read-only GET surface"
            )
            steps.append(DeviceExportStep(
                target_ip=target.ip,
                label=target.with_label(),
                http_port=target.http_port,
                reads=(),
                supported=False,
                reason=missing,
            ))

    supported_count = sum(1 for step in steps if step.supported)
    manifest = {
        "schema": "dcent.bitaxe-fleet-export-plan.v1",
        "format": fmt,
        "targets": len(steps),
        "supported": supported_count,
        "unsupported": len(steps) - supported_count,
        "reads": list(BITAXE_EXPORT_READS),
        "writes": [],
        "write_law": (
            "an export plan is reads-only: every step is a GET against the "
            "AxeOS inventory/statistics surface; no write verb appears in "
            "any step, ever"
        ),
        "serialization_note": (
            f"format={fmt} is the operator-side serialization of the "
            "collected documents (chosen by the runner after the reads); "
            "the per-device reads are identical for json and csv"
        ),
        "authorizes_execution": False,
        "execution_note": (
            "the plan names exactly what would run; collection stays with "
            "the gated fleet-batch runner (BitAxeBackend.get_full_config / "
            "get_statistics per device)"
        ),
    }
    return DeviceExportPlan(
        fmt=fmt,
        steps=tuple(steps),
        supported_count=supported_count,
        unsupported_count=len(steps) - supported_count,
        manifest=manifest,
    )
