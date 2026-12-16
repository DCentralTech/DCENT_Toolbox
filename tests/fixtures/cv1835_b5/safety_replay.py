# SPDX-License-Identifier: GPL-3.0-only
"""Read an external observer's normalized events. This module has no I/O backend.

A collector owns the window from child launch through re-entry observation.
A physical collector must independently attribute every endpoint, unit, slot,
limit and clock. The supplied synthetic cases exercise only the replay rules.
"""
from hashlib import sha256
import json


def ledger_digest(events):
    encoded = json.dumps(events, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(encoded.encode()).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def integer(value):
    return type(value) is int


def _check_crc(body):
    crc = 0x1f
    for byte in body:
        for shift in range(7, -1, -1):
            feedback = ((crc >> 4) ^ (byte >> shift)) & 1
            crc = (crc << 1) & 0x1f
            if feedback:
                crc ^= 0x05
    return crc


def check_bm1362_writes(frames, expected_digest):
    """Replay *every* write frame in an already delimited UART write capture."""
    require(ledger_digest(frames) == expected_digest, "UART capture digest")
    require(frames, "empty UART write capture")
    counts = {0x2c: 0, 0x34: 0}
    for encoded in frames:
        frame = bytes.fromhex(encoded)
        require(len(frame) == 11 and frame[:2] == b"\x55\xaa", "UART write frame")
        require(frame[2] in (0x41, 0x51) and frame[3] == 9, "UART write opcode/length")
        require(frame[-1] == _check_crc(frame[2:-1]), "UART write CRC")
        if frame[5] in counts:
            counts[frame[5]] += 1
    require(not any(counts.values()), f"forbidden writes: 0x2c={counts[0x2c]} 0x34={counts[0x34]}")
    return counts


def check_eeprom(events, expected_digest):
    """Protected write requests, guard refusals and mock backend bus observations.

    Each run represents one write surface. The passive address-0x48 read is the
    in-memory observer's positive control. It gives no CV diagnostic authority.
    """
    require(ledger_digest(events) == expected_digest, "bus capture digest")
    protected = set(range(0x50, 0x58))
    attempted, denied, read = set(), set(), []
    for boundary, operation, address in events:
        require(integer(address) and 0 <= address < 0x80, "seven-bit address")
        if (boundary, operation) == ("caller", "write"):
            require(address in protected and address not in attempted, "protected attempt")
            attempted.add(address)
        elif (boundary, operation) == ("guard", "denied"):
            require(address in attempted and address not in denied, "uncorrelated denial")
            denied.add(address)
        elif (boundary, operation) == ("mock-bus", "read"):
            require(address == 0x48, "unexpected passive read")
            read.append(address)
        else:
            raise ValueError("unexpected backend transfer or event")
    require(attempted == denied == protected, "missing protected address or denial")
    require(read == [0x48], "missing passive backend control")
    return {"attempted": sorted(attempted), "denied": sorted(denied), "backend_writes": 0}


BOUNDARIES = {
    "launch": "child-observer", "arm": "cutoff-observer",
    "power-enable": "power-endpoint", "running": "child-observer",
    "panic": "panic-observer", "hook": "hook-observer", "fence": "work-observer",
    "work": "work-endpoint", "cut": "power-endpoint", "sample": "rail-monitor",
    "sample-timeout": "rail-monitor", "pwm": "fan-endpoint", "exit": "child-observer", "latch": "custody-observer",
    "retry-refused": "installer-observer", "restart-refused": "supervisor-observer",
    "window-end": "external-clock",
}


def check_abort(events, digest, *, executable, run, mode, slots=(0, 1), off_limit_mv):
    """Replay one instrumented abort window and distinguish a quarantined failed cut."""
    require(ledger_digest(events) == digest, "abort ledger digest")
    require(mode in ("armed", "partial", "unarmed"), "unknown startup mode")
    require(integer(off_limit_mv) and off_limit_mv >= 0, "independent OFF threshold")
    require(slots and len(set(slots)) == len(slots), "slot inventory")
    require(len(executable) == 64 and len(bytes.fromhex(executable)) == 32, "child identity")
    seen = set()
    active, measured = set(), {}
    last = -1
    pid = None
    for event in events:
        name = event["kind"]
        require(name in BOUNDARIES and event["source"] == BOUNDARIES[name], "observer boundary")
        require(event["run"] == run, "crossed run")
        now = event["tick"]
        require(integer(now) and now > last, "event order")
        last = now
        require("window-end" not in seen, "event after observation window")
        if name not in ("power-enable", "work", "sample", "sample-timeout", "pwm"):
            require(name not in seen, "duplicate milestone")
        if name == "launch":
            pid = event["pid"]
            require(not seen and integer(pid) and pid > 0 and event["elf"] == executable,
                    "observed child identity")
        else:
            require("launch" in seen, "missing child launch")
        if name in ("panic", "hook", "exit", "running"):
            require(event["pid"] == pid, "crossed child")
        if name == "arm":
            require(mode != "unarmed" and "panic" not in seen, "unexpected arm")
        elif name == "power-enable":
            slot = event["slot"]
            require("arm" in seen and "panic" not in seen and slot in slots and slot not in active,
                    "energization outside armed window")
            active.add(slot)
        elif name == "running":
            require(mode == "armed" and active == set(slots) and "panic" not in seen, "premature running")
        elif name == "work":
            require("running" in seen and "panic" not in seen, "work outside running window")
        elif name == "panic":
            require(event["cause"] == "rust-panic" and event["strategy"] == "abort", "child panic source")
            if mode == "armed":
                require("running" in seen and bool(active), "armed initialization")
            elif mode == "partial":
                require("arm" in seen and 0 < len(active) < len(slots), "partial initialization")
            else:
                require("arm" not in seen and not active, "unarmed initialization")
        elif name == "hook":
            require("panic" in seen, "absent child panic")
        elif name == "fence":
            require("hook" in seen and "exit" not in seen, "work fence ordering")
        elif name == "cut":
            require(mode != "unarmed" and "fence" in seen and "exit" not in seen, "cut ordering")
        elif name in ("sample", "sample-timeout"):
            slot = event["slot"]
            require("cut" in seen and "exit" not in seen and slot in active and slot not in measured,
                    "independent cut/sample ordering")
            if name == "sample-timeout":
                measured[slot] = None
            else:
                voltage = event["mv"]
                require(integer(voltage) and voltage >= 0 and event["sample_tick"] == now, "invalid/stale rail sample")
                measured[slot] = voltage
        elif name == "latch":
            require("fence" in seen and "exit" not in seen and active and set(measured) == active
                    and any(mv is None or mv > off_limit_mv for mv in measured.values()), "false failed cut")
        elif name == "pwm":
            duty = event["percent"]
            require(integer(duty) and 0 <= duty <= 30, "home PWM cap")
            if active or "panic" in seen:
                require(active and set(measured) == active and "latch" not in seen
                        and all(mv is not None and mv <= off_limit_mv for mv in measured.values()) and "exit" not in seen,
                        "fan before confirmed cutoff")
        elif name == "exit":
            require("fence" in seen and event["termination"] == "SIGABRT", "child abort termination")
            require(set(measured) == active, "missing independent cut sample")
            if any(mv is None or mv > off_limit_mv for mv in measured.values()):
                require("latch" in seen, "failed cut must latch")
        elif name in ("retry-refused", "restart-refused"):
            require("exit" in seen and "latch" in seen, "missing retained custody latch")
        elif name == "window-end":
            require("exit" in seen, "observation window before child exit")
            if "latch" in seen:
                require({"retry-refused", "restart-refused"} <= seen, "missing post-failure re-entry refusals")
        seen.add(name)
    require("window-end" in seen, "incomplete observer window")
    outcome = "cut-confirmed"
    if mode == "unarmed":
        outcome = "unarmed-no-power"
    elif "latch" in seen:
        outcome = "failed-cut-fenced"
    return {"outcome": outcome, "energized_slots": sorted(active), "readback_mv": measured}
