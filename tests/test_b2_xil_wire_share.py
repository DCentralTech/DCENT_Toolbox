"""Model vectors. Genesis is public; the rolled case is synthetic."""
from pathlib import Path
import struct
import sys

import pytest

TWIN = Path(__file__).resolve().parents[2] / "dcentos/emu-twin"
sys.path.insert(0, str(TWIN / "track-b/b2"))
from xil_wire_share import verify_share
from protocol import JobFields, build_job_frame, crc5

ROOT = bytes.fromhex("3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a")
TAIL = bytes.fromhex("29ab5f49ffff001d1dac2b7c")
GENESIS = bytes.fromhex("01000000") + bytes(32) + ROOT + TAIL
HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
MAX = (1 << 256) - 1


def vector(tx_version=1, raw=0, mask=0, returned_job=0x18, nonce=2083236893):
    fields = JobFields(0x18, 1, 0, 0x1d00ffff, 1231006505, ROOT, bytes(32), tx_version)
    body = struct.pack("<IBB", nonce, 0, (returned_job & 0x78) << 1) + struct.pack(">H", raw)
    # Extended nine-byte nonce bodies use the remainder-zero UART dialect.
    trailer = next(value for value in range(0x80, 0xa0) if crc5(body + bytes([value])) == 0)
    rx = bytes.fromhex("aa55") + body + bytes([trailer])
    return (build_job_frame(fields), rx,
            dict(pool_header=GENESIS, notify_version=1, negotiated_mask=mask,
                 ticket_target=int(HASH, 16), pool_target=(1 << 224) - 1))


def test_genesis_full_header_and_equality_at_ticket_boundary():
    tx, rx, observer = vector()
    assert verify_share(tx, rx, **observer) == HASH


def test_masked_return_replaces_even_zero():
    tx, rx, observer = vector(tx_version=0x2001, mask=0x2000)
    assert verify_share(tx, rx, **observer) == HASH
    tx, rx, observer = vector(raw=1, mask=0x2000)
    observer.update(pool_header=struct.pack("<I", 0x2001) + GENESIS[4:],
                    ticket_target=MAX, pool_target=MAX)
    assert verify_share(tx, rx, **observer) != HASH


@pytest.mark.parametrize("fault", ["rx-id", "rx-crc", "tx-crc", "mask", "header", "ticket", "pool"])
def test_crossed_or_below_target_share_refuses(fault):
    tx, rx, observer = vector(raw=int(fault == "mask"), returned_job=0x20 if fault == "rx-id" else 0x18)
    if fault == "rx-crc":
        rx = rx[:-1] + bytes([rx[-1] ^ 1])
    if fault == "tx-crc":
        tx = tx[:-1] + bytes([tx[-1] ^ 1])
    if fault == "header":
        observer["pool_header"] = GENESIS[:-1] + b"\0"
    if fault in ("ticket", "pool"):
        observer[fault + "_target"] = int(HASH, 16) - 1
    with pytest.raises(ValueError):
        verify_share(tx, rx, **observer)


def cold_tape():
    identity = dict(boot_id="synthetic-cold", image_sha256="1"*64, elf_sha256="2"*64)
    ticket, target = (1 << 248) - 1, (1 << 247) - 1
    session = "synthetic-validating-peer"
    events = [dict(identity, kind="idle-window", start_ns=0, end_ns=100, jobs_written=0,
                   nonce_returns=0, submits=0), dict(identity, kind="pool-configured"),
              dict(identity, kind="notify-policy", session=session, ticket_target=ticket,
                   pool_target=target, notify_version=1, negotiated_mask=0x6000)]
    for index, (raw, nonce) in enumerate([(0, 2083236893), (1, 674), (2, 15)]):
        tx, rx, peer = vector(raw=raw, mask=0x6000, nonce=nonce)
        peer.update(ticket_target=ticket, pool_target=target,
                    pool_header=struct.pack("<I", 1 | raw << 13) + GENESIS[4:76] + struct.pack("<I", nonce))
        events.extend([dict(identity, kind="tx", chain=0, generation=index, tx=tx),
                       dict(identity, kind="rx", chain=0, generation=index, rx=rx, submit_id=index),
                       dict(identity, kind="pool-submit", session=session, generation=index, submit_id=index,
                            header=peer["pool_header"], version_bits=raw << 13),
                       dict(identity, kind="pool-reply", session=session, generation=index, submit_id=index, accepted=True,
                            version_bits=raw << 13, peer=peer)])
    events.append(dict(identity, kind="pool-negative-control", session=session, source_submit_id=0,
                       submit_id=3, header=GENESIS[:76]+bytes(4), accepted=False))
    return events, identity


@pytest.mark.parametrize("fault", [None, "before-pool", "boot", "elf", "image", "wrap",
                                   "stale", "reuse-generation", "rejected", "duplicate", "version", "few", "pending",
                                   "no-idle", "prior-work", "empty-window", "no-policy", "permissive-target",
                                   "retroactive-target", "crossed-session", "no-negative", "accept-all",
                                   "good-share-rejected", "unrelated-negative", "boolean-generation",
                                   "boolean-submit", "unanswered-before-clean", "no-submit", "submit-header",
                                   "submit-bits", "submit-after-clean", "submit-after-overwrite",
                                   "crossed-submit-session", "duplicate-submit", "submit-before-return"])
def test_xil_receipt_pair(fault):
    from xil_wire_share import verify_cold_trace
    events, identity = cold_tape()
    replies = [e for e in events if e["kind"] == "pool-reply"]
    policy = events[2]
    submits = [e for e in events if e["kind"] == "pool-submit"]
    txs = [e for e in events if e["kind"] == "tx"]
    returns = [e for e in events if e["kind"] == "rx"]
    if fault == "before-pool":
        events.pop(1)
    elif fault in ("boot", "elf", "image"):
        events[3][dict(boot="boot_id", elf="elf_sha256", image="image_sha256")[fault]] = "x"
    elif fault == "wrap":
        returns[1]["generation"] = 0
    elif fault == "stale":
        events.insert(4, dict(identity, kind="clean-notify"))
    elif fault == "reuse-generation":
        for row in (txs[1], returns[1], submits[1], replies[1]):
            row["generation"] = 0
    elif fault == "rejected":
        replies[1]["accepted"] = False
    elif fault == "duplicate":
        replies[1]["submit_id"] = 0
    elif fault == "version":
        replies[1]["version_bits"] = 0
    elif fault == "few":
        for row in (txs[-1], returns[-1], submits[-1], replies[-1]):
            events.remove(row)
    elif fault == "pending":
        events.remove(replies[-1])
    elif fault == "no-idle":
        events.pop(0)
    elif fault == "prior-work":
        events[0]["jobs_written"] = 1
    elif fault == "empty-window":
        events[0]["end_ns"] = 0
    elif fault == "no-policy":
        events.remove(policy)
    elif fault == "permissive-target":
        policy["pool_target"] = MAX
    elif fault == "retroactive-target":
        replies[1]["peer"]["ticket_target"] += 1
    elif fault == "crossed-session":
        replies[1]["session"] = "different"
    elif fault == "no-negative":
        events.pop()
    elif fault == "accept-all":
        events[-1]["accepted"] = True
    elif fault == "good-share-rejected":
        events[-1]["header"] = GENESIS
    elif fault == "unrelated-negative":
        events[-1]["header"] = bytes(80)
    elif fault == "boolean-generation":
        replies[0]["generation"] = False
    elif fault == "boolean-submit":
        replies[1]["submit_id"] = True
    elif fault == "no-submit":
        events.remove(submits[0])
    elif fault == "submit-header":
        submits[1]["header"] = GENESIS
    elif fault == "submit-bits":
        submits[1]["version_bits"] = False
    elif fault == "submit-after-clean":
        events.insert(events.index(submits[0]), dict(identity, kind="clean-notify"))
    elif fault == "submit-after-overwrite":
        events.insert(events.index(submits[0]), dict(txs[0], generation=9))
    elif fault == "crossed-submit-session":
        submits[1]["session"] = "crossed"
    elif fault == "duplicate-submit":
        events.insert(events.index(submits[1]), dict(submits[1]))
    elif fault == "submit-before-return":
        events.remove(submits[0])
        events.insert(events.index(returns[0]), submits[0])
    elif fault == "unanswered-before-clean":
        rx = next(row for row in reversed(events) if row["kind"] == "rx")
        events.extend([dict(rx, submit_id=19), dict(identity, kind="clean-notify")])
    if fault:
        with pytest.raises(ValueError):
            verify_cold_trace(events, **identity)
    else:
        assert len(verify_cold_trace(events, **identity)) == 3


def test_xil_cold_wire_observer_jsonl(tmp_path):
    import json
    import subprocess

    events, identity = cold_tape()
    for row in events:
        for frame in ("tx", "rx", "header"):
            if frame in row:
                row[frame] = row[frame].hex()
        if "peer" in row:
            peer = row["peer"]
            peer["pool_header"] = peer["pool_header"].hex()
            for key in ("ticket_target", "pool_target"):
                peer[key] = hex(peer[key])
        if row["kind"] == "notify-policy":
            for key in ("ticket_target", "pool_target"):
                row[key] = hex(row[key])
    tape = tmp_path / "wire.jsonl"
    tape.write_text("".join(json.dumps(row) + "\n" for row in events))
    command = [sys.executable, "-I", str(TWIN / "track-b/b2/xil_wire_share.py"), str(tape),
               "--boot-id", identity["boot_id"], "--image-sha256", identity["image_sha256"],
               "--elf-sha256", identity["elf_sha256"]]
    result = subprocess.run(command, text=True, capture_output=True, check=True, timeout=10)
    report = json.loads(result.stdout)
    assert len(set(report["verified_headers"])) == 3
    assert report["evidence_class"] == "S"
    assert all(report[k] == v for k, v in identity.items())


def test_clean_notify_preserves_an_in_flight_pool_response():
    from xil_wire_share import verify_cold_trace

    rows, identity = cold_tape()
    at = next(i for i, row in enumerate(rows) if row["kind"] == "pool-reply")
    rows.insert(at, dict(identity, kind="clean-notify"))
    rows.insert(at + 2, dict(rows[2]))  # policy for newly issued work
    assert len(verify_cold_trace(rows, **identity)) == 3


def test_echoed_notify_bits_do_not_demonstrate_a_negotiated_roll():
    from xil_wire_share import verify_cold_trace

    rows, identity = cold_tape()
    policy = rows[2]
    for reply in [event for event in rows if event["kind"] == "pool-reply"]:
        header = reply["peer"]["pool_header"]
        notify_version = struct.unpack_from("<I", header)[0]
        tx = next(event for event in rows if event["kind"] == "tx"
                  and event["generation"] == reply["generation"])
        tx["tx"], _, _ = vector(tx_version=notify_version)
        rows.insert(rows.index(tx), dict(policy, notify_version=notify_version))
        reply["peer"]["notify_version"] = notify_version
    # All three peer headers and accepted digests are still valid. Each
    # submitted mask field now just repeats bits already set by that notify.
    with pytest.raises(ValueError, match="incomplete independent pool observations"):
        verify_cold_trace(rows, **identity)
