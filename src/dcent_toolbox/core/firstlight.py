# SPDX-License-Identifier: GPL-3.0-only
"""Firstlight phase inputs and redacted observations, independent of transport."""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from urllib.parse import urlsplit

try:
    import tomllib
except ImportError:
    import tomli as tomllib

TARGETS = frozenset(("am1-s9", "am1-s9i", "am1-s9j", "am2-s17p",
                     "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19j"))
MAX_CONFIG = 1024 * 1024
MAX_LOG = 2 * 1024 * 1024
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class FirstlightError(ValueError):
    """The current bounded firstlight operation cannot be admitted."""


def token(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise FirstlightError("firstlight session must be 32 lowercase hex characters")
    return value


def bounded_seconds(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 300:
        raise FirstlightError("work duration must be 1..300 seconds, including startup")
    return value


def _toml_value(value):
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float and math.isfinite(value):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(json.dumps(key) + " = " + _toml_value(item)
                               for key, item in value.items()) + "}"
    raise FirstlightError("configuration contains an unsupported/nonfinite TOML value")


def phase_configs(original: bytes, *, target: str, pool_url: str, worker: str,
                  pool_password: str = "x") -> tuple[bytes, bytes]:
    """Keep the installed bytes intact; derive separate no-work/work inputs.

    Only a saved idle configuration is admitted. The requested pool is the sole
    work destination. Enumeration always receives empty pool credentials.
    Hardware frequency/voltage/model and thermal safety settings are retained.
    """
    if target not in TARGETS:
        raise FirstlightError("this exact board has no owned firstlight checkpoint")
    if not isinstance(original, bytes) or not 0 < len(original) <= MAX_CONFIG:
        raise FirstlightError("installed configuration exceeds its byte bound")
    try:
        document = tomllib.loads(original.decode("utf-8"))
    except (ValueError, UnicodeError) as error:
        raise FirstlightError("installed configuration is not valid UTF-8 TOML") from error
    mining = document.get("mining")
    if not isinstance(mining, dict) or mining.get("enabled") is not False:
        raise FirstlightError("save an idle configuration before firstlight")
    if mining.get("passthrough", False) is not False:
        raise FirstlightError("firstlight requires the real cold hardware owner")
    if not isinstance(pool_url, str):
        raise FirstlightError("tester pool must be text")
    url = urlsplit(pool_url)
    try:
        port = url.port
    except ValueError as error:
        raise FirstlightError("tester pool port is invalid") from error
    if (url.scheme not in ("stratum+tcp", "stratum+ssl") or not url.hostname or port is None
            or url.username is not None or url.password is not None or url.path not in ("", "/")
            or url.query or url.fragment or any(ord(c) < 32 for c in pool_url)
            or not 1 <= port <= 65535):
        raise FirstlightError("supply one explicit Stratum V1 host and port")
    for name, value in (("pool", pool_url), ("worker", worker), ("password", pool_password)):
        if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 for c in value):
            raise FirstlightError("invalid bounded tester " + name)
    if not worker.strip():
        raise FirstlightError("tester worker is required")
    thermal = document.setdefault("thermal", {})
    watchdog = document.setdefault("watchdog", {})
    if not isinstance(thermal, dict) or not isinstance(watchdog, dict):
        raise FirstlightError("thermal/watchdog configuration must be tables")
    if watchdog.get("enabled", True) is not True:
        raise FirstlightError("firstlight requires the startup watchdog")
    ceiling = thermal.get("fan_max_pwm", 30)
    if type(ceiling) is not int or not 1 <= ceiling <= 30:
        raise FirstlightError("firstlight retains the home PWM ceiling")
    watchdog["enabled"] = True
    # Disable every independent work route in both phases, including defaults.
    document["donation"] = {
        "enabled": False, "percent": 0.0, "pool_url": "", "worker": "", "password": "",
        "fallback_enabled": False, "fallback_pool_url": "", "fallback_worker": "",
        "fallback_password": "",
    }
    document["hash_on_disconnect"] = {"enabled": False}
    document["job_declaration"] = {"enabled": False}
    results = []
    for work in (False, True):
        phase = copy.deepcopy(document)
        phase["pool"] = {
            "url": pool_url if work else "", "worker": worker if work else "",
            "password": pool_password if work else "", "protocol": "sv1",
            "routing_mode": "failover", "smart_failover_enabled": False,
            "smart_failover_drive": False,
        }
        encoded = ("\n".join(json.dumps(key) + " = " + _toml_value(value)
                              for key, value in phase.items()) + "\n").encode("utf-8")
        if len(encoded) > MAX_CONFIG or tomllib.loads(encoded.decode("utf-8")) != phase:
            raise FirstlightError("phase configuration did not round-trip within its bound")
        results.append(encoded)
    return tuple(results)


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise FirstlightError("duplicate observation field")
        value[key] = item
    return value


def observation(log: bytes, *, session: str, target: str, phase: str) -> dict:
    """Accept exactly one token-bound actual-owner report, never idle status."""
    token(session)
    if target not in TARGETS or phase not in ("census", "work") or len(log) > MAX_LOG:
        raise FirstlightError("invalid bounded observation input")
    decoder = json.JSONDecoder(object_pairs_hook=_unique)
    candidates = []
    for line in ANSI.sub("", log.decode("utf-8", errors="replace")).splitlines():
        if "DCENT_FIRSTLIGHT_" + phase.upper() not in line or "report=" not in line:
            continue
        try:
            item, _ = decoder.raw_decode(line.split("report=", 1)[1].lstrip())
        except ValueError as error:
            raise FirstlightError("malformed firstlight owner observation") from error
        if not isinstance(item, dict):
            raise FirstlightError("owner observation must be an object")
        if item.get("session") == session:
            candidates.append(item)
    if len(candidates) != 1:
        raise FirstlightError("exactly one fresh session-bound owner report is required")
    report = candidates[0]
    common = {"schema": "dcentos.firstlight-" + phase + ".v1", "session": session,
              "board_target": target, "software_closeout": "pending", "physical_rail": "unmeasured"}
    if any(report.get(key) != value for key, value in common.items()):
        raise FirstlightError("owner report identity or evidence scope differs")
    if phase == "census":
        if set(report) != set(common) | {"source", "chains", "pool_work_dispatched"}:
            raise FirstlightError("census observation fields differ")
        if report["source"] != "fresh_get_address" or report["pool_work_dispatched"] is not False:
            raise FirstlightError("idle/telemetry counts cannot replace actual ASIC enumeration")
        chains = report["chains"]
        if not isinstance(chains, list) or not 1 <= len(chains) <= 16:
            raise FirstlightError("census chain roster is absent or unbounded")
        if target == "am2-s19j" and len(chains) != 1:
            raise FirstlightError("S19j firstlight observes only its retained primary chain")
        expected_chip = 0x1362 if target == "am2-s19j" else (0x1387 if target.startswith("am1-") else 0x1397)
        seen = set()
        for row in chains:
            if not isinstance(row, dict) or set(row) != {"chain_id", "chip_id", "chips"}:
                raise FirstlightError("census chain fields differ")
            if (any(type(row[key]) is not int for key in row)
                    or not 0 <= row["chain_id"] <= 255 or row["chain_id"] in seen
                    or not 1 <= row["chips"] <= 256
                    or row["chip_id"] != expected_chip):
                raise FirstlightError("census chain identity/count differs")
            seen.add(row["chain_id"])
    else:
        fields = {"accepted", "rejected", "hashrate_ghs", "elapsed_seconds",
                  "maximum_owner_seconds", "temperatures_c", "fan_pwm"}
        if set(report) != set(common) | fields:
            raise FirstlightError("work observation fields differ")
        bounded_seconds(report["maximum_owner_seconds"])
        for key in ("accepted", "rejected", "elapsed_seconds", "fan_pwm"):
            if type(report[key]) is not int or report[key] < 0:
                raise FirstlightError("work counters are invalid")
        temperatures = report["temperatures_c"]
        numbers = [report["hashrate_ghs"], *(temperatures if isinstance(temperatures, list) else [])]
        if (not isinstance(temperatures, list) or not 1 <= len(temperatures) <= 16
                or any(type(v) not in (int, float) or not math.isfinite(v) for v in numbers)
                or report["hashrate_ghs"] < 0 or report["fan_pwm"] > 30):
            raise FirstlightError("work telemetry is missing, nonfinite or outside the home ceiling")
    return report


def redacted_bundle(census: dict, work: dict, *, checked_closeout: bool,
                    original_config: bytes, restored_config: bytes) -> dict:
    """Only fixed numeric/typed owner fields enter the optional upload bundle."""
    if checked_closeout is not True or original_config != restored_config:
        raise FirstlightError("restore requires checked closeout and byte-identical original config")
    if any(census.get(key) != work.get(key) for key in ("session", "board_target")):
        raise FirstlightError("phase observations belong to different runs")
    # Reuse exact whitelist/type validation, excluding logs, credentials,
    # addresses, MACs, serial numbers and configuration contents.
    for phase, value in (("census", census), ("work", work)):
        observation(("DCENT_FIRSTLIGHT_" + phase.upper() + " report=" + json.dumps(value)).encode(),
                    session=value["session"], target=value["board_target"], phase=phase)
    return {"schema": "dcent-toolbox.firstlight-bundle/v1",
            "board_target": census["board_target"], "chains": census["chains"],
            "work": {key: work[key] for key in ("accepted", "rejected", "hashrate_ghs",
                     "elapsed_seconds", "maximum_owner_seconds", "temperatures_c", "fan_pwm")},
            "software_closeout": "checked", "physical_rail": "unmeasured",
            "config_restore": "byte_identical", "config_sha256": hashlib.sha256(original_config).hexdigest(),
            "upload_authorized": False}
