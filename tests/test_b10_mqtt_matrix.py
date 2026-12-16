"""Mutation controls for the per-startup capture reader. These generate no runtime evidence."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path

import pytest


path = Path(__file__).parent / "b10_release/qualify_mqtt_startup.py"
module = importlib.util.spec_from_file_location("b10_mqtt_reader", path)
reader = importlib.util.module_from_spec(module)
module.loader.exec_module(reader)


def example():
    device = "synthetic-device"
    topic = "homeassistant/sensor/synthetic-device/power/config"
    def publication(prefix):
        return {prefix + "/availability": "online",
                topic: {"device": {"identifiers": [device]}, "state_topic": prefix + "/state",
                        "availability_topic": prefix + "/availability", "unit_of_measurement": "W"}}
    row = {"route": "fixture", "run_id": "fixture", "device_id": device, "mode": "observer",
           "executable": {"sha256": "a" * 64}, "prefix": "room/a", "new_prefix": "room/b",
           "original": publication("room/a"), "replacement": publication("room/b"), "retire": [topic]}
    readings = [{"case": case, "power": {"value": watts, "source": source, "unit": "W"},
                 "temperature": {"value": degrees, "unit": "°C"}}
                for case, watts, source, degrees in (
                    ("fresh", 1205, "measured", 51), ("modeled", 1410, "modeled", 52),
                    ("stale", None, "unavailable", None), ("missing", None, "unavailable", None))]
    row["expected_readings"] = readings
    phases = [{"name": name, "connections": 0, "publications": []}
              for name in ("disabled", "missing-mac", "all-zero-mac", "all-ff-mac", "malformed-mac")]
    for name, records in (("connected", row["original"]), ("reconnected", row["original"]),
                          ("withdrawn", {topic: ""}), ("new-prefix", row["replacement"])):
        phases.append({"name": name, "connections": 1, "session_id": name, "subscriptions": [],
                       "publications": [{"topic": k, "retain": True, "payload": deepcopy(v)}
                                        for k, v in records.items()]})
    return row, {"route": "fixture", "run_id": "fixture", "executable_sha256": "a" * 64,
                 "rendered_readings": deepcopy(readings), "phases": phases}


def test_reviewed_startup_transcript():
    reader.replay(*example())


@pytest.mark.parametrize("error", ["route", "repeat", "withdraw", "subscribe", "prefix", "retain", "identity"])
def test_incomplete_startup_evidence(error):
    row, trace = example()
    phases = trace["phases"]
    if error == "route":
        trace["route"] = "other"
    if error == "repeat":
        phases[6]["session_id"] = phases[5]["session_id"]
    if error == "withdraw":
        phases[7]["publications"].clear()
    if error == "subscribe":
        phases[6]["subscriptions"].append("fixture/set")
    if error == "prefix":
        phases[8]["publications"] = phases[5]["publications"]
    if error == "retain":
        phases[5]["publications"][0]["retain"] = False
    if error == "identity":
        phases[4]["publications"] = phases[5]["publications"]
    with pytest.raises(AssertionError):
        reader.replay(row, trace)


@pytest.mark.parametrize("fault", ["stale-value", "modeled-label", "wrong-unit", "redaction"])
def test_sensor_and_redaction_faults(fault):
    row, trace = example()
    if fault == "redaction":
        trace["unexpected_log_field"] = reader.REDACTION_PROBE
    else:
        i, key, value = {"stale-value": (2, "value", 1205), "modeled-label": (1, "source", "measured"),
                         "wrong-unit": (0, "unit", "kW")}[fault]
        # Even a mistaken matching expectation cannot turn this into a valid claim.
        row["expected_readings"][i]["power"][key] = value
        trace["rendered_readings"][i]["power"][key] = value
    with pytest.raises(AssertionError):
        reader.replay(row, trace)


@pytest.mark.parametrize("fault", [None, "other-capture", "log-redaction"])
def test_reviewed_owner_log_and_files(tmp_path, fault):
    """Exercise the actual pinned-file reader with entirely synthetic public bytes."""
    row, trace = example()
    route = reader.ROUTES[0]
    candidate = "d" * 40

    def artifact(name, data):
        path = tmp_path / name
        path.write_bytes(data)
        return {"file": name, "sha256": reader.sha(path)}

    row.update(route=route, candidate=candidate, owner_selector="fixture::observe_startup",
               executable=artifact("synthetic.bin", b"public fixture executable identity"))
    trace.update(route=route, executable_sha256=row["executable"]["sha256"])
    row["capture"] = artifact("observed.json", json.dumps(trace).encode())
    marker = dict(candidate=candidate, route=route, run_id=row["run_id"],
                  executable_sha256=row["executable"]["sha256"], capture_sha256=row["capture"]["sha256"],
                  synthetic_redaction_probe_used=True)
    if fault == "other-capture":
        marker["capture_sha256"] = "0" * 64
    log = "test fixture::observe_startup ... ok\nB10-MQTT-STARTUP " + json.dumps(marker)
    if fault == "log-redaction":
        log += "\n" + reader.REDACTION_PROBE
    row["execution"] = artifact("broker.log", log.encode())
    routes = dict.fromkeys(reader.ROUTES)
    routes[route] = row
    document = dict(candidate=candidate, routes=routes, roster_sha256=reader.sha(reader.ROSTER))
    index = artifact("review.json", json.dumps(document).encode())
    options = {"--b10-mqtt-spec": str(tmp_path / index["file"]), "--b10-mqtt-pin": index["sha256"]}

    class Options:
        getoption = staticmethod(options.__getitem__)

    if fault is None:
        reader.test_startup(route, Options())
    else:
        with pytest.raises(AssertionError):
            reader.test_startup(route, Options())
