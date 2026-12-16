"""Synthetic records for checker qualification. No emulator or firmware is run."""
import copy
import hashlib
import importlib.util
import struct
import zlib
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[2] / "dcentos-esp/scripts/verify_boot_trace.py"
spec = importlib.util.spec_from_file_location("verify_boot_trace", SOURCE)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def fixture(root):
    def save(name, payload):
        (root / name).write_bytes(payload)
        return {"path": name}, hashlib.sha256(payload).hexdigest()

    manifest = dict(machine="esp32s3", fork="fixture-fork", rom="fixture-rom", loader="fixture-loader",
                    revision="fixture-rev", factory="fixture-factory", ota="fixture-ota",
                    partition_table="fixture-table", source="synthetic", profile="normal",
                    bootloader_rollback_enabled=True,
                    images={}, offsets={"A": 0x10000, "B": 0x310000}, evidence={})
    trace = {**manifest, "scenarios": {}}
    flash = {}
    for label in ("A", "B"):
        flash[label], manifest["images"][label] = save(label, b"synthetic app " + label.encode())
    for scenario, transitions in checker.SCENARIOS.items():
        trace["scenarios"][scenario] = []
        manifest["evidence"][scenario] = []
        for i, (slot, state) in enumerate(transitions):
            base = f"{scenario}-{i}"
            serial = f"BOOT {scenario} {i} offset={manifest['offsets'][slot]:#x} image={manifest['images'][slot]} state={state}\n"
            if scenario == "panic" and i == 1:
                serial += f"PANIC slot=B image={manifest['images']['B']}\n"
            if scenario in ("failed", "reset-before-validation") and i == 1:
                serial += f"TRIAL slot=B image={manifest['images']['B']} cause={scenario}\n"
            log, log_pin = save(base + ".log", serial.encode())
            ota = bytearray(b"\xff" * 8192)
            seq = 1 if slot == "A" else 2
            struct.pack_into("<I20xII", ota, (seq - 1) * 4096, seq, checker.STATES[state],
                             zlib.crc32(struct.pack("<I", seq), 0xffffffff))
            if i >= 1 and slot == "B":
                struct.pack_into("<I20xII", ota, 0, 1, checker.STATES["valid"],
                                 zlib.crc32(struct.pack("<I", 1), 0xffffffff))
            if scenario != "healthy" and i == 2:
                trial_state = 3 if scenario == "failed" else 4
                struct.pack_into("<I20xII", ota, 4096, 2, trial_state, zlib.crc32(struct.pack("<I", 2), 0xffffffff))
            data, ota_pin = save(base + ".ota", ota)
            manifest["evidence"][scenario].append({"serial": log_pin, "otadata": ota_pin})
            trace["scenarios"][scenario].append(dict(slot=slot, state=state, flash=flash, serial=log, otadata=data))
    return manifest, trace


def test_known_good_transition_sequence(tmp_path):
    manifest, trace = fixture(tmp_path)
    assert checker.verify(manifest, trace, tmp_path) == "synthetic verifier qualification"


@pytest.mark.parametrize("field", ["machine", "fork", "rom", "loader", "revision", "factory", "ota",
                                   "partition_table", "flash", "serial", "otadata", "slot", "state", "profile"])
def test_mismatched_trace_identity(tmp_path, field):
    manifest, trace = fixture(tmp_path)
    trace = copy.deepcopy(trace)
    row = trace["scenarios"]["healthy"][1]
    if field in ("serial", "otadata"):
        row[field] = trace["scenarios"]["failed"][0][field]
    elif field == "flash":
        row[field]["B"] = row[field]["A"]
    elif field in ("slot", "state"):
        row[field] = "wrong"
    elif field == "profile":
        manifest[field] = "diagnostic"
    else:
        trace[field] = "wrong"
    with pytest.raises(ValueError):
        checker.verify(manifest, trace, tmp_path)

@pytest.mark.parametrize("fault", ["missing-panic", "discarded-trial"])
def test_panic_requires_cause_and_rollback_entry(tmp_path, fault):
    manifest, trace = fixture(tmp_path)
    index, label = (1, "serial") if fault == "missing-panic" else (2, "otadata")
    path = tmp_path / trace["scenarios"]["panic"][index][label]["path"]
    if fault == "missing-panic":
        path.write_bytes(path.read_bytes().split(b"PANIC", 1)[0])
    else:
        path.write_bytes(path.read_bytes()[:4096] + b"\xff" * 4096)
    manifest["evidence"]["panic"][index][label] = hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="panic observation|aborted trial"):
        checker.verify(manifest, trace, tmp_path)


@pytest.mark.parametrize("scenario", ["failed", "reset-before-validation"])
@pytest.mark.parametrize("fault", ["missing-cause", "missing-trial", "lost-fallback", "wrong-trial-sequence"])
def test_failed_trial_must_retain_both_selection_records(tmp_path, scenario, fault):
    manifest, trace = fixture(tmp_path)
    i = 2 if fault in ("missing-trial", "wrong-trial-sequence") else 1
    label = "serial" if fault == "missing-cause" else "otadata"
    path = tmp_path / trace["scenarios"][scenario][i][label]["path"]
    data = bytearray(path.read_bytes())
    if fault == "missing-cause":
        data = data.split(b"TRIAL", 1)[0]
    elif fault == "lost-fallback":
        data[:4096] = b"\xff" * 4096
    elif fault == "missing-trial":
        data[4096:] = b"\xff" * 4096
    else:
        struct.pack_into("<I20xII", data, 4096, 4, 4,
                         zlib.crc32(struct.pack("<I", 4), 0xffffffff))
    path.write_bytes(data)
    manifest["evidence"][scenario][i][label] = hashlib.sha256(data).hexdigest()
    with pytest.raises(ValueError, match="termination cause|aborted trial|prior valid slot"):
        checker.verify(manifest, trace, tmp_path)


def test_legacy_loader_without_rollback_cannot_qualify(tmp_path):
    manifest, trace = fixture(tmp_path)
    manifest["bootloader_rollback_enabled"] = False
    with pytest.raises(ValueError, match="rollback disabled"):
        checker.verify(manifest, trace, tmp_path)
