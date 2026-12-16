"""Replay reviewed broker observations for one actual runtime entry point per selector.

Supply a JSON run spec and its separately recorded SHA-256. The spec pins the
executable, owner log, normalized broker capture and expected entities for each
entry. Capture payloads contain only synthetic public discovery metadata.
"""
import hashlib
import json
import re
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[4]
ROSTER = ROOT / "tools/trackb/b10/mqtt/runtime-cases.json"
ROUTES = tuple(row["id"] for row in json.loads(ROSTER.read_bytes())["routes"])
REDACTION_PROBE = "B10-MQTT-PUBLIC-REDACTION-PROBE"


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact(root, ref):
    part = Path(ref["file"])
    assert not part.is_absolute() and part.parts
    assert all(not name.startswith(".") for name in part.parts)
    assert part.suffix.lower() not in {".pem", ".key"}
    resolved = (root / part).resolve(strict=True)
    assert resolved.is_relative_to(root) and resolved.is_file()
    assert resolved == root / part, "receipt path must identify the pinned regular file directly"
    assert sha(resolved) == ref["sha256"], f"changed artifact {part}"
    return resolved


def check_discovery(messages, expected, device):
    seen = {}
    for event in messages:
        topic, value = event["topic"], event["payload"]
        assert topic in expected, f"unexpected broker topic {topic}"
        assert event["retain"] is True
        assert value == expected[topic], f"wire payload changed on {topic}"
        if isinstance(value, dict) and topic.endswith("/config"):
            assert value["device"]["identifiers"] == [device]
        seen[topic] = value
    assert seen == expected, "incomplete retained publication or withdrawal"


def check_sensor_views(reviewed, observed):
    """Compare the owner's rendered readings with the independent fixture oracle."""
    names = ["fresh", "modeled", "stale", "missing"]
    assert [row["case"] for row in reviewed] == names
    assert observed == reviewed, "rendered readings differ from the reviewed stimulus"
    for row in reviewed:
        power, temperature = row["power"], row["temperature"]
        assert power["unit"] == "W" and temperature["unit"] == "°C"
        if row["case"] in ("stale", "missing"):
            assert power["value"] is None and temperature["value"] is None
        if row["case"] == "modeled" and power["value"] is not None:
            assert power["source"] == "modeled"
        if row["case"] == "fresh":
            assert any(sensor["value"] is not None for sensor in (power, temperature))
            if power["value"] is not None:
                assert power["source"] in {"measured", "modeled", "calibrated-model"}


def replay(spec, transcript):
    assert spec["run_id"] and transcript["run_id"] == spec["run_id"]
    assert transcript["route"] == spec["route"]
    assert transcript["executable_sha256"] == spec["executable"]["sha256"]
    assert spec["mode"] in {"observer", "controller"} and spec["device_id"]
    assert REDACTION_PROBE not in json.dumps(transcript)
    check_sensor_views(spec["expected_readings"], transcript["rendered_readings"])
    phases = transcript["phases"]
    observed = [phase["name"] for phase in phases]
    expected = ["disabled", "missing-mac", "all-zero-mac", "all-ff-mac",
                "malformed-mac", "connected", "reconnected", "withdrawn", "new-prefix"]
    assert observed == expected
    assert phases[0]["connections"] == 0 and phases[0]["publications"] == []
    for phase in phases[1:5]:
        assert not any(event["topic"].startswith("homeassistant/") for event in phase["publications"])
    original = spec["original"]
    replacement = spec["replacement"]
    assert original and replacement and spec["prefix"] != spec["new_prefix"]
    assert phases[5]["session_id"] and phases[6]["session_id"]
    assert phases[5]["session_id"] != phases[6]["session_id"]
    for name, publications, prefix in (
        ("connected", original, spec["prefix"]), ("reconnected", original, spec["prefix"]),
        ("new-prefix", replacement, spec["new_prefix"]),
    ):
        phase = phases[expected.index(name)]
        assert phase["connections"] == 1
        assert publications[prefix + "/availability"] == "online"
        entities = [payload for topic, payload in publications.items()
                    if topic.endswith("/config") and isinstance(payload, dict)]
        assert entities, "missing discovery"
        assert all(payload["availability_topic"] == prefix + "/availability" for payload in entities)
        if spec["mode"] == "observer":
            assert all(not any("command_topic" in key for key in payload) for payload in entities)
            assert phase["subscriptions"] == []
        check_discovery(phase["publications"], publications, spec["device_id"])
    retired = spec["retire"]
    assert retired and len(set(retired)) == len(retired)
    prior = {topic for topic, body in original.items() if topic.endswith("/config") and isinstance(body, dict)}
    current = {topic for topic, body in replacement.items() if topic.endswith("/config") and isinstance(body, dict)}
    legacy = set(spec.get("previously_retained_topics", []))
    assert all(topic.startswith("homeassistant/") and topic.endswith("/config") for topic in legacy)
    assert (prior | legacy) - current <= set(retired), "obsolete discovery remains retained"
    affected = {topic for topic in prior if original.get(topic) != replacement.get(topic)}
    assert set(retired) <= affected | legacy, "withdrew an unaffected device or entity"
    check_discovery(phases[7]["publications"], dict.fromkeys(retired, ""), spec["device_id"])


@pytest.mark.parametrize("route", ROUTES)
def test_startup(route, pytestconfig):
    panel = pytestconfig.getoption("--b10-mqtt-spec")
    pin = pytestconfig.getoption("--b10-mqtt-pin")
    if not panel or not pin:
        pytest.fail("qualification requires the reviewed run spec and its independently supplied SHA-256")
    path = Path(panel).resolve(strict=True)
    assert sha(path) == pin
    run = json.loads(path.read_bytes())
    assert run["roster_sha256"] == sha(ROSTER)
    assert set(run["routes"]) == set(ROUTES)
    row = run["routes"][route]
    assert row["route"] == route
    root = path.parent
    artifact(root, row["executable"])
    log = artifact(root, row["execution"])
    text = log.read_text()
    assert row["owner_selector"] and row["run_id"] in text
    assert re.search(r"^test " + re.escape(row["owner_selector"]) + r" \.\.\. ok$", text, re.M)
    assert row["candidate"] == run["candidate"] and re.fullmatch("[0-9a-f]{40}", run["candidate"])
    capture = artifact(root, row["capture"])
    marker = {
        "candidate": row["candidate"], "route": route, "run_id": row["run_id"],
        "executable_sha256": row["executable"]["sha256"], "capture_sha256": sha(capture),
        "synthetic_redaction_probe_used": True,
    }
    assert REDACTION_PROBE not in text, "owner log exposed the synthetic redaction probe"
    prefix = "B10-MQTT-STARTUP "
    assert marker in [json.loads(line[len(prefix):]) for line in text.splitlines()
                      if line.startswith(prefix)], "owner run did not bind this route and capture"
    replay(row, json.loads(capture.read_bytes()))
