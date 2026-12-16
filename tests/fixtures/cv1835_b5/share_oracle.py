# SPDX-License-Identifier: GPL-3.0-only
"""Independent SV1 replay of externally recorded CV pool traffic.

The recorder removes the worker from each mining.submit and retains the wire
request ID, remaining fields, reply, preceding negotiation and ordered jobs.
Supply the candidate digest from independent custody, the observer’s canonical
ledger digest and a byte snapshot of the running executable. This reader covers fixed-ntime
sessions with a separate observer-controlled connection. It does not sign, launch a service or issue pool requests.
"""

from fractions import Fraction
import hashlib
import io
import json
import posixpath
import re
import struct
import tarfile

from dcent_toolbox.core.native_sd_image import read_regular_snapshot
from dcent_toolbox.core.signed_runtime_image import build_identity


ELF_MEMBER = "usr/sbin/dcentrald"
BIP320 = 0x1FFFE000


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def stream_sha256(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(65536), b""):
        digest.update(chunk)
    return digest.hexdigest()


def identity(candidate, running_executable, expected_candidate, trace):
    # Measure and inspect exactly one immutable snapshot of each observer input.
    max_daemon = 256 * 1024 * 1024
    raw = read_regular_snapshot(candidate, max_daemon + 64 * 1024, label="observed candidate")
    candidate_sha = hashlib.sha256(raw).hexdigest()
    require(candidate_sha == expected_candidate == trace["candidate_sha256"], "candidate digest")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        matching = [m for m in archive if posixpath.normpath(m.name).lstrip("/") == ELF_MEMBER]
        require(len(matching) == 1 and matching[0].name == ELF_MEMBER and matching[0].type == tarfile.REGTYPE
                and 0 < matching[0].size <= max_daemon, "packaged executable member")
        with archive.extractfile(matching[0]) as member:
            packaged_sha = stream_sha256(member)
    del raw
    observed = read_regular_snapshot(running_executable, max_daemon, label="observed executable")
    observed_sha = hashlib.sha256(observed).hexdigest()
    require(packaged_sha == observed_sha == trace["running_elf_sha256"], "running executable digest")
    build = build_identity(observed)
    require(observed[:6] == b"\x7fELF\x02\x01" and build["machine"] == 183
            and build["version"] == "0.11.0", "CV release executable identity")
    return candidate_sha, packaged_sha


def octets(text, width=None):
    require(isinstance(text, str) and re.fullmatch(r"(?:[a-fA-F0-9]{2})*", text), "malformed hex")
    require(width is None or len(text) == width * 2, "wrong field width")
    return bytes.fromhex(text)


def word(text):
    return int.from_bytes(octets(text, 4), "big")


def sha256d(value):
    return hashlib.sha256(hashlib.sha256(value).digest()).digest()


def share_target(difficulty):
    divisor = Fraction(str(difficulty))
    require(divisor > 0, "invalid difficulty")
    limit = (0xFFFF << 208) // divisor
    require(0 < limit < 2**256 - 1, "out-of-range bdiff target")
    return limit


def reconstruct(job, en1, width, mask, fields):
    job_id, previous, prefix, suffix, branches, version, nbits, ntime, _ = job
    require(isinstance(fields, list) and len(fields) in (4, 5) and fields[0] == job_id, "job mismatch")
    require(word(fields[2]) == word(ntime), "ntime differs from work")
    base = word(version)
    rolled = base
    if len(fields) == 5:
        bits = word(fields[4])
        require(mask and not bits & ~mask, "unnegotiated version bits")
        rolled = (base & ~mask) | bits
    coinbase = octets(prefix) + en1 + octets(fields[1], width) + octets(suffix)
    root = sha256d(coinbase)
    require(isinstance(branches, list), "merkle branches")
    for branch in branches:
        root = sha256d(root + octets(branch, 32))
    prev_le = struct.pack("<8I", *struct.unpack(">8I", octets(previous, 32)))
    header = struct.pack("<I", rolled) + prev_le + root + struct.pack("<III", word(ntime), word(nbits), word(fields[3]))
    return header, rolled != base and len(fields) == 5 and word(fields[4]) != 0


def replay_session(events, seen_headers):
    jobs, request_ids, accepted = {}, set(), []
    mask, limit, en1, width = 0, None, None, None
    authorized = False
    rejected_above_target = []
    for event in events:
        kind = event["kind"]
        if kind == "subscribe":
            require(en1 is None, "duplicate subscription")
            en1, width = octets(event["en1"]), event["width"]
            require(1 <= len(en1) <= 32 and type(width) is int and 1 <= width <= 32, "extranonce width")
        elif kind == "authorize":
            require(en1 is not None and event["accepted"] is True, "unauthorized session")
            authorized = True
        elif kind == "configure":
            # The final response mask must also be a subset of the client's request.
            require(not jobs, "version-mask change with live work")
            mask, requested = word(event["mask"]), word(event["requested_mask"])
            require(not mask & ~BIP320 and not mask & ~requested, "version-mask negotiation")
        elif kind == "difficulty":
            require(event["convention"] == "bdiff", "target convention")
            limit = share_target(event["difficulty"])
        elif kind == "notify":
            params = event["params"]
            require(en1 is not None and limit is not None and len(params) == 9
                    and isinstance(params[0], str) and params[0] and type(params[8]) is bool, "invalid notify")
            if params[8]:
                jobs.clear()
            require(params[0] not in jobs, "ambiguous live job ID")
            jobs[params[0]] = params, limit, mask
        elif kind == "submit":
            fields, reply, request_id = event["fields"], event["reply"], event["id"]
            require(authorized and type(request_id) is int and type(reply["id"]) is int
                    and reply["id"] == request_id and request_id not in request_ids, "submit identity")
            require(event["delivered"] is True, "missing observed wire reply")
            request_ids.add(request_id)
            require(isinstance(fields, list) and fields, "missing submit fields")
            verdict = "stale"
            if fields[0] in jobs:
                params, target, job_mask = jobs[fields[0]]
                header, rolled = reconstruct(params, en1, width, job_mask, fields)
                proof = sha256d(header)
                if int.from_bytes(proof, "little") > target:
                    verdict = "above-target"
                    rejected_above_target.append(request_id)
                elif header in seen_headers:
                    verdict = "duplicate"
                else:
                    verdict = "accepted"
                    seen_headers.add(header)
                    accepted.append({"header_hex": header.hex(), "display_hash": proof[::-1].hex(), "rolled": rolled})
            if verdict == "accepted":
                require(reply["result"] is True and reply["error"] is None, "valid share rejected")
            else:
                require((reply["result"] is False or reply["result"] is None) and isinstance(reply["error"], list)
                        and len(reply["error"]) == 3, f"pool accepted {verdict} share or omitted refusal")
                expected_reason = {"above-target": "share-hash-above-target", "stale": "unknown-job",
                                   "duplicate": "duplicate"}[verdict]
                require(reply["error"][:2] == [23, expected_reason], "wrong pool refusal reason")
        else:
            raise ValueError("unknown pool event")
    return accepted, rejected_above_target, en1


def ledger_digest(trace):
    """Hash the recorder’s sorted UTF-8 JSON fields without insignificant whitespace."""
    raw = json.dumps(trace, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def verify_trace(candidate, running_executable, expected_candidate_sha256, trace, expected_ledger_sha256):
    """Check artifact identity and replay a redacted ordered ledger per connection."""
    require(ledger_digest(trace) == expected_ledger_sha256, "external pool ledger digest")
    require(trace["schema"] == "dcentos.cv1835-pool-replay.v1", "trace schema")
    candidate_sha, elf_sha = identity(candidate, running_executable, expected_candidate_sha256, trace)
    seen_headers, accepted, candidate_en1 = set(), [], set()
    control = trace.get("control")
    require(isinstance(control, dict) and type(control.get("connection")) is int
            and type(control.get("request_id")) is int, "missing independently rejected control")
    rejected, control_en1 = 0, None
    for index, events in enumerate(trace["connections"]):
        if index == control["connection"]:
            # The observer's deliberately invalid submission must never give
            # the candidate accepted shares or prime its header replay cache.
            shares, refused, control_en1 = replay_session(events, set())
            require(not shares and refused == [control["request_id"]]
                    and sum(e["kind"] == "submit" for e in events) == 1,
                    "missing independently rejected above-target control")
            rejected = 1
        else:
            shares, _, en1 = replay_session(events, seen_headers)
            if shares:
                candidate_en1.add(en1)
            accepted.extend(shares)
    require(rejected == 1 and control_en1 not in candidate_en1,
            "missing independently rejected above-target control")
    require(len(accepted) >= 3 and any(s["rolled"] for s in accepted), "three distinct accepts and nonzero roll required")
    return {"candidate_sha256": candidate_sha, "elf_sha256": elf_sha, "ledger_sha256": expected_ledger_sha256,
            "accepted": accepted, "above_target_refusals": rejected}
