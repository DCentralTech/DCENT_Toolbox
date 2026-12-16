"""Validate the redacted May BB session without importing daemon or Stratum code."""
import hashlib
import json
from pathlib import Path
import struct

import pytest


FIXTURE = (Path(__file__).resolve().parents[2] / "dcentos/dcentrald/dcentrald/tests/fixtures"
           / "b3_bm1362_accepted_v1.json")
CAPTURE = "e8d1bc0bcb56e1875e51de5b95f001a2e542a7bb488e0add6e6f53fe4cc38b37"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def reconstruct(job, sub, share):
    mask = int(sub["version_mask"], 16)
    roll = int(share["version_bits"], 16)
    assert share["job"] == job["job"] and share["ntime"] == job["ntime"]
    assert roll & ~mask == 0
    version = (int(job["version"], 16) & ~mask) | roll
    assert version == int(share["hashed_version"], 16)
    assert len(bytes.fromhex(share["extranonce2"])) == sub["extranonce2_size"]
    root = sha256d(bytes.fromhex(job["coinb1"] + sub["extranonce1"] + share["extranonce2"] + job["coinb2"]))
    for branch in job["merkle_branch"]:
        root = sha256d(root + bytes.fromhex(branch))
    words = struct.unpack(">8I", bytes.fromhex(job["prevhash"]))
    return (struct.pack("<9I", version, *words) + root
            + struct.pack("<3I", *(int(x, 16) for x in (share["ntime"], job["nbits"], share["nonce"]))))


@pytest.mark.parametrize("request_id", [11, 12, 13, 14])
def test_historical_bb_submit_matches_job_and_pool_ack(request_id):
    vector = json.loads(FIXTURE.read_text())
    assert vector["capture_sha256"] == CAPTURE
    [share] = [s for s in vector["shares"] if s["id"] == request_id]
    header = reconstruct(vector["notify"], vector["subscription"], share)
    assert len(header) == 80 and header.hex() == share["header"]
    digest = sha256d(header)[::-1]
    target = (0xffff << 208) // vector["difficulty"]
    assert digest.hex() == share["sha256d_display"]
    assert target == int(share["bitcoin_difficulty_target"], 16) and int.from_bytes(digest, "big") <= target
    target = ((1 << 224) - 1) // vector["difficulty"]
    assert target == int(share["pool_target"], 16) and int.from_bytes(digest, "big") <= target
    assert share["ack"] == {"id": request_id, "result": True, "error": None}
    assert int(share["version_bits"], 16) != 0
    assert int.from_bytes(sha256d(header[:-4] + bytes(4)), "little") > target


def test_job_specific_version_mismatch_is_refused():
    vector = json.loads(FIXTURE.read_text())
    share = vector["shares"][0]
    with pytest.raises(AssertionError):
        reconstruct(vector["notify"], {**vector["subscription"], "version_mask": "0"}, share)
    with pytest.raises(AssertionError):
        reconstruct(vector["notify"], vector["subscription"], {**share, "hashed_version": "20000000"})
