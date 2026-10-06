# SPDX-License-Identifier: GPL-3.0-only
import copy
import json

import pytest

from dcent_toolbox.core import firstlight as f

SESSION = "0123456789abcdef0123456789abcdef"
ORIGINAL = b'[mining]\nenabled=false\nmodel="s9"\nfrequency_mhz=350\n[pool]\nurl="stratum+tcp://old.invalid:3333"\nworker="old-secret"\npassword="old-password"\n'


def reports():
    common = {"session": SESSION, "board_target": "am1-s9",
              "software_closeout": "pending", "physical_rail": "unmeasured"}
    return (
        {**common, "schema": "dcentos.firstlight-census.v1", "source": "fresh_get_address",
         "chains": [{"chain_id": 6, "chip_id": 0x1387, "chips": 63}], "pool_work_dispatched": False},
        {**common, "schema": "dcentos.firstlight-work.v1", "accepted": 3, "rejected": 1,
         "hashrate_ghs": 5000.0, "elapsed_seconds": 30, "maximum_owner_seconds": 60,
         "temperatures_c": [51.0], "fan_pwm": 30},
    )


def line(phase, report):
    return ("2026-09-13 INFO DCENT_FIRSTLIGHT_" + phase.upper() + " report=" + json.dumps(report) + "\n").encode()


def inspect(phase, report):
    return f.observation(line(phase, report), session=SESSION, target="am1-s9", phase=phase)


def test_phase_configs_preserve_hardware_and_remove_all_independent_work_routes():
    original = ORIGINAL + b'[donation]\nenabled=true\npercent=2.0\n[pool.failover1]\nurl="stratum+tcp://fallback.invalid:3333"\nworker="other"\n'
    census, work = f.phase_configs(original, target="am1-s9", pool_url="stratum+tcp://tester.invalid:3333",
                                  worker="tester.worker", pool_password='secret"\\\U0001f600')
    for raw in (census, work):
        value = f.tomllib.loads(raw.decode())
        assert value["mining"] == {"enabled": False, "model": "s9", "frequency_mhz": 350}
        assert value["watchdog"]["enabled"] is True
        assert value["donation"]["enabled"] is False
        assert value["donation"]["percent"] == 0
        assert value["hash_on_disconnect"]["enabled"] is False
        assert value["job_declaration"]["enabled"] is False
        assert "failover1" not in value["pool"]
    no_work = f.tomllib.loads(census.decode())["pool"]
    assert no_work["url"] == no_work["worker"] == no_work["password"] == ""
    actual = f.tomllib.loads(work.decode())["pool"]
    assert actual["worker"] == "tester.worker" and actual["password"] == 'secret"\\\U0001f600'
    assert b"old-secret" not in census + work
    assert original.startswith(ORIGINAL)


@pytest.mark.parametrize("original", [
    ORIGINAL.replace(b"enabled=false", b"enabled=true"),
    ORIGINAL.replace(b"enabled=false", b"enabled=0"),
    ORIGINAL + b"[watchdog]\nenabled=false\n",
    ORIGINAL + b"[thermal]\nfan_max_pwm=31\n",
    ORIGINAL.replace(b'model="s9"', b'model="s9"\npassthrough=true'),
    b"",
], ids=["active", "nonboolean", "no-watchdog", "fan-ceiling", "passthrough", "empty"])
def test_phase_config_refuses_unsafe_existing_state(original):
    with pytest.raises(f.FirstlightError):
        f.phase_configs(original, target="am1-s9", pool_url="stratum+tcp://tester.invalid:3333", worker="tester")


@pytest.mark.parametrize("url", [
    "http://tester.invalid:3333", "stratum+tcp://user:secret@tester.invalid:3333",
    "stratum+tcp://tester.invalid", "stratum+tcp://tester.invalid:0",
    "stratum+tcp://tester.invalid:3333/path", "stratum+tcp://tester.invalid:3333?worker=secret",
])
def test_only_explicit_tester_stratum_host_port_is_admitted(url):
    with pytest.raises(f.FirstlightError):
        f.phase_configs(ORIGINAL, target="am1-s9", pool_url=url, worker="tester")


def test_unknown_family_cannot_inherit_checkpoint():
    with pytest.raises(f.FirstlightError):
        f.phase_configs(ORIGINAL, target="am2-s17e", pool_url="stratum+tcp://tester.invalid:3333", worker="tester")


def test_s19j_exact_primary_chain_report_and_phase_config_are_admitted():
    original = ORIGINAL.replace(b'model="s9"', b'model="s19j"')
    census_config, _ = f.phase_configs(original, target="am2-s19j",
                                      pool_url="stratum+tcp://tester.invalid:3333", worker="tester")
    assert f.tomllib.loads(census_config.decode())["pool"]["url"] == ""
    census, work = reports()
    for value in (census, work):
        value["board_target"] = "am2-s19j"
    census["chains"] = [{"chain_id": 1, "chip_id": 0x1362, "chips": 126}]
    for phase, value in (("census", census), ("work", work)):
        assert f.observation(line(phase, value), session=SESSION, target="am2-s19j", phase=phase) == value
    bundle = f.redacted_bundle(census, work, checked_closeout=True,
                              original_config=original, restored_config=original)
    assert bundle["physical_rail"] == "unmeasured"
    assert bundle["board_target"] == "am2-s19j"
    for change in (
        lambda value: value["chains"][0].update(chip_id=0x1398),
        lambda value: value["chains"][0].update(chips=0),
        lambda value: value["chains"].append({"chain_id": 2, "chip_id": 0x1362, "chips": 126}),
    ):
        invalid = copy.deepcopy(census)
        change(invalid)
        with pytest.raises(f.FirstlightError):
            f.observation(line("census", invalid), session=SESSION, target="am2-s19j", phase="census")
    for sibling in ("am2-s19jpro", "am2-s19pro", "am2-t17e"):
        with pytest.raises(f.FirstlightError):
            f.phase_configs(original, target=sibling, pool_url="stratum+tcp://tester.invalid:3333", worker="tester")


def test_fresh_owner_reports_are_distinct_from_idle_and_redact_secrets():
    census, work = reports()
    assert inspect("census", census)["chains"][0]["chips"] == 63
    assert inspect("work", work)["accepted"] == 3
    bundle = f.redacted_bundle(census, work, checked_closeout=True,
                              original_config=ORIGINAL, restored_config=ORIGINAL)
    encoded = json.dumps(bundle)
    for secret in ("old-secret", "old-password", "old.invalid", SESSION):
        assert secret not in encoded
    assert bundle["physical_rail"] == "unmeasured"
    assert bundle["upload_authorized"] is False
    with pytest.raises(f.FirstlightError):
        f.observation(b'{"state":"idle","chains":3}', session=SESSION, target="am1-s9", phase="census")


@pytest.mark.parametrize("change", [
    lambda r: r.update(source="status"),
    lambda r: r.update(pool_work_dispatched=True),
    lambda r: r.update(board_target="am1-s9i"),
    lambda r: r.update(software_closeout="physical_off"),
    lambda r: r["chains"][0].update(chips=True),
    lambda r: r["chains"][0].update(chip_id=0x1397),
    lambda r: r["chains"].append(copy.deepcopy(r["chains"][0])),
    lambda r: r.update(password="secret"),
])
def test_census_scope_or_shape_drift_cannot_pass(change):
    census, _ = reports()
    change(census)
    with pytest.raises(f.FirstlightError):
        inspect("census", census)


def test_duplicate_stale_and_nonobject_reports_are_refused():
    census, _ = reports()
    log = line("census", census)
    for raw in (log + log, line("census", {**census, "session": "f" * 32}),
                b'DCENT_FIRSTLIGHT_CENSUS report=[]\n'):
        with pytest.raises(f.FirstlightError):
            f.observation(raw, session=SESSION, target="am1-s9", phase="census")


@pytest.mark.parametrize("key,value", [
    ("accepted", True), ("rejected", -1), ("hashrate_ghs", float("nan")),
    ("temperatures_c", []), ("temperatures_c", [float("inf")]),
    ("fan_pwm", 31), ("maximum_owner_seconds", 301), ("maximum_owner_seconds", 0),
])
def test_work_counters_require_finite_bounded_observations(key, value):
    _, work = reports()
    work[key] = value
    with pytest.raises(f.FirstlightError):
        inspect("work", work)


def test_bundle_requires_checked_closeout_and_exact_restore():
    census, work = reports()
    for closed, restored in ((False, ORIGINAL), (True, ORIGINAL + b"\n")):
        with pytest.raises(f.FirstlightError):
            f.redacted_bundle(census, work, checked_closeout=closed,
                              original_config=ORIGINAL, restored_config=restored)
