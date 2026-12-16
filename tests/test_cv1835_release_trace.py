# SPDX-License-Identifier: GPL-3.0-only
"""Author-generated fixed SV1 vectors. The package and peer are synthetic."""
import hashlib
import io
import json
import tarfile

import pytest

from tests.fixtures.cv1835_b5.service_elf import structural_aarch64
from tests.fixtures.cv1835_b5.share_oracle import ELF_MEMBER, ledger_digest, reconstruct, sha256d, share_target, verify_trace


NOTIFY = ["cv-job", bytes(range(32)).hex(), "0102", "0304", [bytes(range(32, 64)).hex()],
          "20000000", "1d00ffff", "65ee0010", True]
DISPLAY_HASHES = [
    "55943dae6637b255298cf59687d5bfd21e5bfce77cae7151d0a7e34576be7698",
    "08a6631224aa8f52ca55df71400216a027c5725d42b1d6d13fdbb01551266ee4",
    "77857c45dbfbcdcf19f90f14a05361b5b5782799320b85cd83877e4799d80c46",
]


def submit(request_id, nonce, *, bits=None, accepted=True):
    fields = ["cv-job", "0102", "65ee0010", nonce]
    if bits is not None:
        fields.append(bits)
    return {"kind": "submit", "id": request_id, "fields": fields, "delivered": True,
            "reply": {"id": request_id, "result": accepted, "error": None if accepted else [23, "share-hash-above-target", None]}}


def capture(tmp_path, payload=None):
    executable = tmp_path / "observed"
    payload = structural_aarch64() if payload is None else payload
    executable.write_bytes(payload)
    candidate = tmp_path / "service.tar"
    with tarfile.open(candidate, "w") as archive:
        member = tarfile.TarInfo(ELF_MEMBER)
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    candidate_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
    events = [
        {"kind": "configure", "requested_mask": "1fffe000", "mask": "00002000"},
        {"kind": "subscribe", "en1": "a1b2c3d4", "width": 2},
        {"kind": "authorize", "accepted": True},
        {"kind": "difficulty", "convention": "bdiff", "difficulty": "0.0000000004656612873077392578125"},
        {"kind": "notify", "params": list(NOTIFY)},
        submit(10, "00000003"), submit(11, "00000004"), submit(12, "00000000", bits="00002000"),
        submit(13, "00000000", accepted=False),
    ]
    control = [dict(event) for event in events[:5]]
    control[1]["en1"] = "a1b2c3d7"
    control.append(submit(101, "00000000", accepted=False))
    trace = {"schema": "dcentos.cv1835-pool-replay.v1", "candidate_sha256": candidate_sha,
             "running_elf_sha256": hashlib.sha256(payload).hexdigest(), "connections": [events, control],
             "control": {"connection": 1, "request_id": 101}}
    return candidate, executable, candidate_sha, trace


def test_three_distinct_submissions_with_a_negotiated_roll(tmp_path):
    candidate, executable, expected, trace = capture(tmp_path)
    result = verify_trace(candidate, executable, expected, trace, ledger_digest(trace))
    assert [s["display_hash"] for s in result["accepted"]] == DISPLAY_HASHES
    assert [s["rolled"] for s in result["accepted"]] == [False, False, True]
    assert len({s["header_hex"] for s in result["accepted"]}) == 3
    assert all(len(bytes.fromhex(s["header_hex"])) == 80 for s in result["accepted"])
    assert result["above_target_refusals"] == 1
    print("B5_ORACLE " + json.dumps(result, sort_keys=True))


@pytest.mark.parametrize("case,reason", [
    ("candidate", "candidate digest"), ("executable", "running executable digest"),
    ("accept-all", "above-target"), ("no-rejected-control", "missing independently rejected"),
    ("zero-roll", "nonzero roll"), ("duplicate", "duplicate share"), ("stale", "stale share"),
    ("bad-version", "unnegotiated version bits"), ("bad-time", "ntime differs"),
    ("target", "above-target"), ("ban-mask", "version-mask negotiation"),
])
def test_trace_refusal(tmp_path, case, reason):
    candidate, executable, expected, trace = capture(tmp_path)
    events = trace["connections"][0]
    if case == "candidate":
        with candidate.open("ab") as stream:
            stream.write(b"different artifact")
        trace["candidate_sha256"] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    elif case == "executable":
        executable.write_bytes(b"substituted process")
        trace["running_elf_sha256"] = hashlib.sha256(executable.read_bytes()).hexdigest()
    elif case == "accept-all":
        events[-1] = submit(13, "00000000")
    elif case == "no-rejected-control":
        events.pop()
        trace["connections"][1].pop()
    elif case == "zero-roll":
        events[-2] = submit(12, "00000005", bits="00000000")
    elif case == "duplicate":
        events.append(submit(14, "00000003"))
    elif case == "stale":
        newer = list(NOTIFY)
        newer[0] = "next"
        events.extend([{"kind": "notify", "params": newer}, submit(14, "00000005")])
    elif case == "bad-version":
        events[-2] = submit(12, "00000000", bits="00004000")
    elif case == "bad-time":
        events[-2]["fields"][2] = "65ee0011"
    elif case == "target":
        events[3]["difficulty"] = "1"
    elif case == "ban-mask":
        events[0]["mask"] = "80000001"
    with pytest.raises(ValueError, match=reason):
        verify_trace(candidate, executable, expected, trace, ledger_digest(trace))

def test_trace_requires_original_pool_record_and_observed_hash_refusal(tmp_path):
    candidate, executable, expected, trace = capture(tmp_path)
    original_digest = ledger_digest(trace)
    bad = trace["connections"][0][-1]
    bad["reply"]["error"] = [24, "unauthorized", None]
    with pytest.raises(ValueError, match="external pool ledger digest"):
        verify_trace(candidate, executable, expected, trace, original_digest)
    with pytest.raises(ValueError, match="wrong pool refusal reason"):
        verify_trace(candidate, executable, expected, trace, ledger_digest(trace))
    bad["reply"]["error"] = [23, "share-hash-above-target", None]
    bad["delivered"] = False
    with pytest.raises(ValueError, match="missing observed wire reply"):
        verify_trace(candidate, executable, expected, trace, ledger_digest(trace))


def test_observer_control_needs_a_distinct_subscription(tmp_path):
    candidate, executable, expected, trace = capture(tmp_path)
    trace["connections"][1][1]["en1"] = trace["connections"][0][1]["en1"]
    with pytest.raises(ValueError, match="independently rejected"):
        verify_trace(candidate, executable, expected, trace, ledger_digest(trace))


def test_reference_bdiff_and_extranonce_widths_from_wp23():
    # Expected digests from the independent WP-23 public known-answer corpus.
    # See the pinned source and derivation in the B5-M1/share-oracle receipt.
    notify = ["kat", bytes(range(32)).hex(), "face", "cafe", ["42" * 32],
              "20002000", "1d00ffff", "12345678", True]
    answers = {
        "01": "e48b643d069604bec96c0f1041e9de478533b8b6895963801c4571d666a85ba0",
        "0001": "a2d3c10c4a41dfb65e954f52a91ed324d01803f95f93576e8ea9db6b0fbf1d7f",
        "00000001": "094d65196dc7e0e50e675cf8da264db116489b97aecd6fde08980f352eb8b08b",
        "0000000000000001": "eca8d416fe694cd2b390fbaf44eda46d67cdf8e18b52be8559326051493effa8",
    }
    for en2, expected in answers.items():
        fields = ["kat", en2, "12345678", "00000017", "00004000"]
        header, rolled = reconstruct(notify, bytes.fromhex("aabb"), len(en2)//2, 0x1fffe000, fields)
        assert rolled and len(header) == 80 and sha256d(header)[::-1].hex() == expected
    assert f"{share_target('0.5'):064x}" == "00000001fffe0000000000000000000000000000000000000000000000000000"


def test_matching_arbitrary_bytes_cannot_supply_cv_executable(tmp_path):
    candidate, exe, sha, trace = capture(tmp_path, b"these are not ELF bytes")
    with pytest.raises(ValueError):
        verify_trace(candidate, exe, sha, trace, ledger_digest(trace))
