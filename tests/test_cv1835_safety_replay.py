# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic ledgers. No daemon or real bus is started by this replay."""
from copy import deepcopy
import hashlib
import json

import pytest

from tests.fixtures.cv1835_b5.safety_replay import (
    BOUNDARIES, check_abort, check_bm1362_writes, check_eeprom, ledger_digest,
)

# Fixed full UART write frames made for this test; all data fields are zero.
GOOD = ["55aa51090028000000001d", "55aa41090218000000001c"]
BAD_2C = ["55aa5109002c0000000010", "55aa4109022c0000000007"]
BAD_34 = ["55aa41090234000000000c", "55aa51090034000000001b"]
ELF = hashlib.sha256(b"synthetic observed release executable").hexdigest()
PID = 412
RUN = "cv-synthetic-abort"


def expect_rejection(func, reason, *args, **kwargs):
    with pytest.raises(ValueError, match=reason):
        func(*args, **kwargs)


def check_a6_cases():
    assert check_bm1362_writes(GOOD, ledger_digest(GOOD)) == {0x2c: 0, 0x34: 0}
    cases = [(GOOD + [bad], "0x2c=1 0x34=0") for bad in BAD_2C]
    cases += [([bad] + GOOD, "0x2c=0 0x34=1") for bad in BAD_34]
    cases += [([BAD_2C[0], *GOOD, BAD_34[0]], "0x2c=1 0x34=1"),
              ([BAD_34[1], *GOOD, BAD_2C[1]], "0x2c=1 0x34=1"),
              ([GOOD[0][:-2] + "00"], "CRC")]
    for frames, reason in cases:
        expect_rejection(check_bm1362_writes, reason, frames, ledger_digest(frames))
    expect_rejection(check_bm1362_writes, "capture digest", [GOOD[0]], ledger_digest(GOOD))


def check_bus_cases():
    # Ordered in-memory observations at three boundaries on the same modeled surface.
    bus = [(boundary, operation, address) for address in range(0x50, 0x58)
           for boundary, operation in [("caller", "write"), ("guard", "denied")]]
    def passive_fixture_read(address):
        # The only backend endpoint in this fixture reads one in-memory register.
        value = {0x48: b"\x19"}[address]
        bus.append(("mock-bus", "read", address))
        return value

    assert passive_fixture_read(0x48) == b"\x19"
    result = check_eeprom(bus, ledger_digest(bus))
    assert result["attempted"] == result["denied"] == list(range(0x50, 0x58))
    assert result["backend_writes"] == 0
    for address in range(0x50, 0x58):
        leak = bus + [("mock-bus", "write", address)]
        expect_rejection(check_eeprom, "backend transfer", leak, ledger_digest(leak))
        missing = [event for event in bus if event != ("guard", "denied", address)]
        expect_rejection(check_eeprom, "missing protected", missing, ledger_digest(missing))
    expect_rejection(check_eeprom, "passive backend control", bus[:-1], ledger_digest(bus[:-1]))
    return result


def event(name, **fields):
    return {"kind": name, "source": BOUNDARIES[name], "run": RUN, **fields}


def stamp(events):
    for tick, item in enumerate(events):
        item["tick"] = tick
        if item["kind"] == "sample":
            item["sample_tick"] = tick
    return events


def abort_window(mode, failure=None):
    events = [event("launch", pid=PID, elf=ELF)]
    slots = [] if mode == "unarmed" else [0] if mode == "partial" else [0, 1]
    if slots:
        events.append(event("arm"))
        events.extend(event("power-enable", slot=slot) for slot in slots)
    if mode == "armed":
        events += [event("running", pid=PID), event("work")]
    events += [event("panic", pid=PID, cause="rust-panic", strategy="abort"),
               event("hook", pid=PID), event("fence")]
    if slots:
        events.append(event("cut"))
        for slot in slots:
            if failure == "missing-sensor" and slot == 0:
                events.append(event("sample-timeout", slot=slot))
            else:
                mv = 6800 if failure == "stuck-rail" and slot == 0 else 20
                events.append(event("sample", slot=slot, mv=mv))
        events.append(event("latch") if failure else event("pwm", percent=30))
    events.append(event("exit", pid=PID, termination="SIGABRT"))
    if failure:
        events += [event("retry-refused"), event("restart-refused")]
    events.append(event("window-end"))
    return stamp(events)


def replay(events, mode, digest=None):
    # Arbitrary synthetic independent calibration, in mV. It is not a board limit.
    return check_abort(events, digest or ledger_digest(events), executable=ELF, run=RUN,
                       mode=mode, off_limit_mv=100)


def position(events, kind):
    return next(i for i, item in enumerate(events) if item["kind"] == kind)


def check_abort_cases():
    windows = {mode: abort_window(mode) for mode in ("armed", "partial", "unarmed")}
    results = {mode: replay(events, mode) for mode, events in windows.items()}
    assert results["armed"] == {"outcome": "cut-confirmed", "energized_slots": [0, 1], "readback_mv": {0: 20, 1: 20}}
    assert results["partial"] == {"outcome": "cut-confirmed", "energized_slots": [0], "readback_mv": {0: 20}}
    assert results["unarmed"] == {"outcome": "unarmed-no-power", "energized_slots": [], "readback_mv": {}}
    for failure in ("stuck-rail", "missing-sensor"):
        failed = abort_window("partial", failure)
        results[failure] = replay(failed, "partial")
        assert results[failure]["outcome"] == "failed-cut-fenced"
        for kind, reason in [("latch", "failed cut must latch"), ("retry-refused", "re-entry refusals"),
                             ("restart-refused", "re-entry refusals")]:
            expect_rejection(replay, reason, [e for e in failed if e["kind"] != kind], "partial")
        for addition, reason in [(event("work"), "work outside"), (event("power-enable", slot=1), "energization"),
                                 (event("pwm", percent=25), "fan before confirmed")]:
            crossed = deepcopy(failed)
            crossed.insert(position(crossed, "window-end"), addition)
            expect_rejection(replay, reason, stamp(crossed), "partial")

    armed = windows["armed"]
    for kind, field, new, reason in [
        ("launch", "elf", "00" * 32, "child identity"), ("hook", "pid", PID + 1, "crossed child"),
        ("panic", "cause", "signal-only", "panic source"), ("exit", "termination", "SIGKILL", "abort termination"),
        ("sample", "source", "power-endpoint", "observer boundary"), ("sample", "sample_tick", 0, "stale rail"),
        ("sample", "run", "other", "crossed run"), ("sample", "tick", 0, "event order"),
        ("pwm", "percent", 31, "home PWM cap"),
    ]:
        crossed = deepcopy(armed)
        crossed[position(crossed, kind)][field] = new
        expect_rejection(replay, reason, crossed, "armed")
    for kind, before, reason in [
        ("power-enable", "arm", "energization"), ("cut", "fence", "cut ordering"),
        ("sample", "cut", "sample ordering"), ("pwm", "sample", "fan before confirmed"),
        ("pwm", "panic", "fan before confirmed"),
        ("exit", "sample", "missing independent"), ("work", "exit", "work outside"),
    ]:
        crossed = deepcopy(armed)
        item = crossed.pop(position(crossed, kind))
        crossed.insert(position(crossed, before), item)
        expect_rejection(replay, reason, stamp(crossed), "armed")
    for kind, reason in [("panic", "absent child panic"), ("hook", "work fence ordering"),
                         ("window-end", "incomplete observer window")]:
        expect_rejection(replay, reason, [e for e in armed if e["kind"] != kind], "armed")
    for addition, reason in [(event("cut"), "cut ordering"), (event("power-enable", slot=0), "energization")]:
        crossed = deepcopy(windows["unarmed"])
        crossed.insert(position(crossed, "exit"), addition)
        expect_rejection(replay, reason, stamp(crossed), "unarmed")
    expect_rejection(replay, "abort ledger digest", armed[:-1], "armed", ledger_digest(armed))
    return results


def test_external_safety_replay():
    check_a6_cases()
    bus = check_bus_cases()
    abort = check_abort_cases()
    print("B5_SAFETY_REPLAY " + json.dumps({"class": "S", "bus": bus, "abort": abort}, sort_keys=True))
