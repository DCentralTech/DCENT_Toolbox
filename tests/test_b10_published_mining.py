"""Mutation controls for the B10 gate; every input here is synthetic."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

import pytest


CONTRACT = Path(__file__).resolve().parents[3] / "tools/trackb/b10/contract"
spec = importlib.util.spec_from_file_location("b10_gate", CONTRACT / "check_published_mining.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
COMMIT = "a" * 40
TARGETS = [
    ("B1-S9SE", "am1-s9se", "C43"), ("B4", "am3-t21", "BHB68701"),
    ("B5", "cv1835-s19jpro", "BHB42601"), ("B5", "cv1835-s19jpro", "BHB42603"),
    ("B5", "cv1835-s19kpro", "BHB56902"), ("B6", "am2-s21-hydro", "hydro"),
    ("B6", "amlogic-s21plus", "air"), ("B6", "amlogic-s23", "hydro"), ("B6", "amlogic-s21imm", "imm"),
    ("B8", "avalon-nano3s", "MM319"), ("B9", "whatsminer-m30s", "M3x"),
    ("B9", "whatsminer-m50s", "M5x"), ("B9", "whatsminer-m60s", "M6x"),
    ("B1", "am1-s9", "S9"), ("B2", "am2-s19j", "BM1362"), ("B2", "am2-s17p", "S17"),
]


def put(root, name, data):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    path = root / name
    path.write_bytes(raw)
    return {"file": name, "sha256": hashlib.sha256(raw).hexdigest()}


def trace(subject, assets, gap, bits=0x2000):
    """Known synthetic wire job, target 1/8 full range and explicit below/above examples."""
    run = subject["board_target"] + "-" + subject["revision"] + "-run"
    trace = dict(run_id=run, session="synthetic", owner_pool_input=True, durable_commits=1, owner_starts=1,
                 fresh_process_readback=True, status="hashing", negotiated_mask="1fffe000", extranonce1="01",
                 extranonce2_size=1, diff1="bdiff", config_digest=assets["setup"]["sha256"],
                 device="modeled-board", consent=None, risk_shown_before_consent=gap)
    trace["interrupted_after_pool_commit"] = dict(reloaded_owner_state_consistent=True, reloaded_consent_valid=True,
                                                 unauthorized_starts=0, logical_pool_commits=1, total_authorized_starts=1)
    for surface in ("setup_disclosure", "status_disclosure"):
        trace[surface] = dict(evidence_class="S", risk_warning="Modeled only")
    if gap:
        trace["consent"] = dict(flag="--accept-crash-cut-gap", device=trace["device"],
                                revision=subject["revision"], route=subject["runtime_route"], image=subject["sha256"],
                                risk_version="crash-cut-gap/v1")
    trace["vetoes"] = {v: {"starts": 0, "work": 0} for v in (gate.VETO_CASES | (gate.GAP_CASES if gap else set()))}
    events = [dict(stage=s, run_id=run, config_digest=trace["config_digest"], source_sha256=subject["sha256"])
              for s in ("owner_save", "durable_commit", "fresh_reload", "risk_decision", "owner_start", "first_work", "status")]
    events[0]["asset"] = subject["setup_sha256"]
    events[4]["executable"] = subject["executable_sha256"]
    events[5].update(session="synthetic", job_id="job1")
    events[6]["asset"] = subject["status_sha256"]
    trace["events"] = events
    job = {"job_id": "job1", "difficulty": "1/536870912", "submits": [],
           "notify": ["job1", "00" * 32, "01", "02", [], "20000000", "1d00ffff", "12345678", True]}
    target = (0xffff << 208) * 536870912
    raw = bytes.fromhex("01010002")
    merkle = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    counts = {True: 0, False: 0}
    for nonce in range(512):
        header = struct.pack("<I", 0x20000000 | bits) + bytes(32) + merkle + struct.pack("<III", 0x12345678, 0x1d00ffff, nonce)
        value = int.from_bytes(hashlib.sha256(hashlib.sha256(header).digest()).digest(), "little")
        valid = value <= target
        if counts[valid] >= (3 if valid else 1):
            continue
        job["submits"].append(dict(job_id="job1", run_id=run, session="synthetic", extranonce2="00",
                                   version_bits=f"{bits:08x}", ntime="12345678", nonce=f"{nonce:08x}", accepted=valid))
        counts[valid] += 1
        if counts == {True: 3, False: 1}:
            break
    assert counts == {True: 3, False: 1}
    trace["post_start_cuts"] = {
        reason: dict(run_id=run, runtime_owner=subject["runtime_owner"], work_before_cut=1, work_after_cut=0,
                     restarts=0, cut_before_noise=True, reported_reason=reason,
                     ordered_events=["owner_work", reason, "safe_off_ack", "interlock_status"])
        for reason in ("thermal", "psu")
    }
    trace["jobs"] = [job]
    return trace


def inputs(root, phase):
    policy = json.loads(gate.POLICY.read_text())
    rows, reviews, channels, pins = [], [], [], []
    prereqs = {wp: put(root, wp + ".json", dict(wp=wp, candidate=COMMIT, accepted=True))
               for wp in policy["freeze_predecessors"]}
    assets = {k: put(root, k, k.encode()) for k in ("setup", "status", "executable")}
    original = put(root, "original.txt", b"synthetic fixture only")
    for group, target, revision in TARGETS:
        gap = target == "am2-s17p"
        ident = dict(board_target=target, revision=revision, starting_firmware="stock",
                     route_kind="sd_trial", runtime_route=target + "-native")
        row = dict(ident, family_ui={"B8": "avalon", "B9": "whatsminer"}.get(group, "antminer"), group=group, product_line="DCENT_OS", new_owner=not gap,
                   cut_policy="known-native-gap" if gap else "armed",
                   runtime_owner="s17_hybrid_mining::native" if gap else target + "-owner",
                   artifact=target + "-" + revision + ".img", signed_producer=target,
                   signed_hardware_recipe=revision, signed_install_route="sd_trial", channel="experimental", risk_warning="Modeled only", evidence_class="S",
                   protected_eeprom_surfaces=["hydro-fpga-iic"] if group == "B6" else [],
                   hydro_fpga_iic=group == "B6", s9_pic16_disable=group == "B1")
        rows.append(row)
        sha = hashlib.sha256(target.encode()).hexdigest()
        subject = dict(ident, sha256=sha, source_commit=COMMIT, runtime_build="release", runtime_owner=row["runtime_owner"],
                       **{k + "_sha256": ref["sha256"] for k, ref in assets.items()})
        channels.append(dict(row, hashes=True, crash_cut_gap=gap, source_commit=COMMIT, sha256=sha))
        pins.append(dict(board_target=target, path=row["artifact"], source_commit=COMMIT, sha256=sha, producer=target,
                         hardware_recipe=revision, install_route="sd_trial"))
        docs = dict(kat=dict(capture_provenance="synthetic", capture=original),
                    shutdown=dict(census_owner=row["runtime_owner"], cut_before_noise=True,
                                  address_census={k: copy.deepcopy(row[k]) for k in
                                      ("s9_pic16_disable", "hydro_fpga_iic", "protected_eeprom_surfaces")},
                                  max_home_pwm=30, armed_before_work=not gap, observed_safe_off=not gap,
                                  s9_pic16_disable=dict(identity="S9-PIC16", safe_off_addresses=[0x55, 0x56, 0x57],
                                                        observed_safe_off=True),
                                  bus_observations={"hydro-fpga-iic": {"identity": "hydro-fpga-iic",
                                      "denied": list(range(0x50, 0x58)), "downstream_writes": 0}}),
                    journey=trace(subject, assets, gap), package={"members": assets},
                    **{"RG-15": dict(boot_completed=True, http_status=200, rss_kib=400)})
        if target == "am2-s19j":
            docs["A6-release-levers"] = {
                "observed_release_levers": dict.fromkeys(
                    ("RE-018-cold-sequence", "board-control-bit-8", "FPGA-relay-park"), True),
                "release_broadcast_counts": {"0x2c": 0, "0x34": 0},
            }
        proofs = {}
        for role in (*docs, "RG-16"):
            fields = docs.get(role) or {"journey_sha256": proofs["journey"]["sha256"]}
            doc = dict(subject=subject, role=role, owner_commit=COMMIT, selector="synthetic", broker_id="fixture",
                       selected=1, passed=1, rc=0, originals=[original], **{"class": "S"}, **fields)
            proofs[role] = put(root, target + "-" + revision + "-" + role + ".json", doc)
        reviews.append(dict(ident, subject=subject, proofs=proofs))
    roster = {"release": "0.11.0", "source_commit": COMMIT, "rows": rows}
    return roster, {"phase": phase, "rows": reviews, "predecessors": prereqs}, channels, pins


def test_prefreeze_roster(tmp_path):
    roster, review, _, _ = inputs(tmp_path, "pre")
    assert gate.check("pre", roster, review, tmp_path, COMMIT) == len(TARGETS)
    r = put(tmp_path, "selection.json", roster)
    v = put(tmp_path, "review.json", review)
    argv = ["pre", "--candidate", COMMIT, "--receipt-root", str(tmp_path), "--roster", r["file"],
            "--roster-sha256", r["sha256"], "--review", v["file"], "--review-sha256", v["sha256"]]
    assert gate.main(argv) == 0
    assert gate.main([*argv[:-1], "0" * 64]) == 1
    original = copy.deepcopy(roster)
    for group in ("B1-S9SE", "B4", "B5", "B6", "B8", "B9"):
        r = copy.deepcopy(original)
        v = copy.deepcopy(review)
        indices = [i for i, row in enumerate(r["rows"]) if row["group"] == group]
        for ix in reversed(indices):
            del r["rows"][ix]
            del v["rows"][ix]
        with pytest.raises(ValueError, match="mandatory mining roster"):
            gate.check("pre", r, v, tmp_path, COMMIT)
    roster["rows"].pop()
    review["rows"].pop()
    assert gate.check("pre", roster, review, tmp_path, COMMIT) == len(TARGETS) - 1
    del review["predecessors"]["WP-01r"]
    with pytest.raises(ValueError, match="outstanding freeze predecessor"):
        gate.check("pre", roster, review, tmp_path, COMMIT)


def test_publication_faults(tmp_path):
    faults = json.loads((CONTRACT / "publication-controls.json").read_text())
    for fault in ("healthy", *faults):
        root = tmp_path / fault
        root.mkdir()
        roster, review, channels, pins = inputs(root, "post")
        row = review["rows"][0]
        proof = row["proofs"]
        if fault in {"missing_manifest", "double_deletion"}:
            pins.pop()
        if fault in {"missing_registry", "double_deletion"}:
            channels.pop()
        if fault == "extra_image":
            pins.append(dict(pins[0], path="unregistered.bin"))
        if fault == "empty":
            roster["rows"].clear()
        if fault == "duplicate":
            review["rows"].append(row)
        if fault == "esp":
            roster["rows"][0]["product_line"] = "ESP"
        if fault in {"old_image", "mining_disabled"}:
            channels[0].update({"old_image": {"sha256": "1" * 64}, "mining_disabled": {"hashes": False}}[fault])
        if fault in {"hydro_denials", "unarmed_owner"}:
            b6 = next(x for x in review["rows"] if x["board_target"] == "am2-s21-hydro")
            ref = b6["proofs"]["shutdown"]
            doc = gate.load(root / ref["file"])
            if fault == "hydro_denials":
                doc["bus_observations"]["hydro-fpga-iic"]["denied"].pop()
            else:
                doc["armed_before_work"] = False
            b6["proofs"]["shutdown"] = put(root, ref["file"], doc)
        if fault == "s9_pic_off":
            s9 = next(x for x in review["rows"] if x["board_target"] == "am1-s9")
            ref = s9["proofs"]["shutdown"]
            doc = gate.load(root / ref["file"])
            doc["s9_pic16_disable"]["safe_off_addresses"] = []
            s9["proofs"]["shutdown"] = put(root, ref["file"], doc)
        if fault == "fake_b5":
            roster["rows"][2]["board_target"] = "cv1835-invented"
        if fault == "swapped_families":
            roster["rows"][2]["group"], roster["rows"][5]["group"] = "B6", "B5"
        if fault == "deleted_immersion":
            ix = next(i for i, item in enumerate(roster["rows"]) if item["board_target"] == "amlogic-s21imm")
            for collection in (roster["rows"], review["rows"], channels, pins):
                del collection[ix]
        if fault == "swapped_signed_route":
            pins[0]["install_route"] = "ota"
        if fault == "missing_boot":
            del proof["RG-15"]
        if fault == "stale_member":
            (root / "setup").write_bytes(b"another package")
        if fault in {"fewer_shares", "accept_all", "all_zero_bits", "no_negative", "bad_accept",
                     "broken_lineage", "wrong_session", "stale_runtime", "duplicate_work", "bad_mask", "bad_retry", "missing_cut", "boolean_count"}:
            j = gate.load(root / proof["journey"]["file"])
            job = j["jobs"][0]
            submits = job["submits"]
            if fault == "accept_all":
                job["difficulty"] = "1/99999999999999"
            if fault == "fewer_shares":
                submits.remove(next(s for s in submits if s["accepted"]))
            if fault == "no_negative":
                job["submits"] = [s for s in submits if s["accepted"]]
            if fault == "bad_accept":
                next(s for s in submits if not s["accepted"])["accepted"] = True
            if fault == "duplicate_work":
                submits.append(next(s for s in submits if s["accepted"]))
            if fault == "all_zero_bits":
                j["jobs"] = trace(j["subject"], {"setup": {"sha256": j["config_digest"]}}, False, bits=0)["jobs"]
            if fault == "broken_lineage":
                j["events"][1]["run_id"] = "another-run"
            if fault == "wrong_session":
                submits[0]["session"] = "other"
            if fault == "stale_runtime":
                j["events"][4]["executable"] = "3" * 64
            if fault == "bad_retry":
                j["interrupted_after_pool_commit"]["total_authorized_starts"] = 2
            if fault == "missing_cut":
                j["post_start_cuts"]["thermal"]["ordered_events"].remove("safe_off_ack")
            if fault == "boolean_count":
                j["vetoes"]["thermal"]["starts"] = False
            if fault == "bad_mask":
                j["negotiated_mask"] = "ffffffff"
            proof["journey"] = put(root, proof["journey"]["file"], j)
            rg16 = gate.load(root / proof["RG-16"]["file"])
            rg16["journey_sha256"] = proof["journey"]["sha256"]
            proof["RG-16"] = put(root, proof["RG-16"]["file"], rg16)
        if fault == "healthy":
            assert gate.check("post", roster, review, root, COMMIT, channels, pins) == len(TARGETS)
        else:
            with pytest.raises((ValueError, KeyError), match=faults[fault]):
                gate.check("post", roster, review, root, COMMIT, channels, pins)


def test_wp23_share_lineage(tmp_path):
    """Witness that even matching signed image, run ID, and pool session cannot substitute another share."""
    _, review, _, _ = inputs(tmp_path, "post")
    r = next(row for row in review["rows"] if row["board_target"] == "am1-s9")
    subject = r["subject"]
    journey = gate.load(tmp_path / r["proofs"]["journey"]["file"])
    journey["session"] = "1"
    for share in journey["jobs"][0]["submits"]:
        share["session"] = "1"
    run = journey["run_id"]
    session = put(tmp_path, "session.json", {"run": run, "config_sha256": journey["config_digest"]})
    capsule = put(tmp_path, "capsule.json", {"elf_sha256": subject["executable_sha256"],
                                            "candidate_sha256": subject["sha256"]})
    ledger = [{"kind": "subscribe", "run": run, "session": 1, "en1": journey["extranonce1"],
               "width": journey["extranonce2_size"]}]
    for header, fields in gate.validate_work(journey, 3).items():
        ledger.append(dict(kind="submit", run=run, session=1, delivered=True, reply={"result": True},
                           proof={"header_hex": header}, fields=fields))

    def write_trace():
        raw = b"".join(json.dumps(row).encode() + b"\n" for row in ledger)
        pool = put(tmp_path, "pool.jsonl", raw)
        trace = dict(schema="dcentos.mining-trace.v1", tuple="am1-s9", run=run, source_commit=COMMIT,
                     identity="signed", files={ref["file"]: ref["sha256"] for ref in (pool, capsule, session)})
        ref = put(tmp_path, "trace.json", trace)
        journey["originals"] = [ref]
        return ref

    gate.bind_wp23(tmp_path, write_trace(), journey, subject)
    ledger[-1]["fields"][3] = "ffffffff"
    with pytest.raises(ValueError, match="accepted headers or submissions differ"):
        gate.bind_wp23(tmp_path, write_trace(), journey, subject)
    ledger[-1]["session"] = 2
    with pytest.raises(ValueError, match="accepted headers or submissions differ"):
        gate.bind_wp23(tmp_path, write_trace(), journey, subject)


def test_address_scope_cannot_disappear_from_selection(tmp_path):
    roster, review, _, _ = inputs(tmp_path, "pre")
    s9 = next(row for row in roster["rows"] if row["board_target"] == "am1-s9")
    s9["s9_pic16_disable"] = False
    with pytest.raises(ValueError, match="S9 PIC16"):
        gate.check("pre", roster, review, tmp_path, COMMIT)
    s9["s9_pic16_disable"] = True

    hydro = next(row for row in roster["rows"] if row["board_target"] == "am2-s21-hydro")
    hydro["hydro_fpga_iic"] = False
    hydro["protected_eeprom_surfaces"].clear()
    with pytest.raises(ValueError, match="WP-16 census"):
        gate.check("pre", roster, review, tmp_path, COMMIT)

    # The dedicated stock S19 Hydro owner has its own FPGA IIC portal.
    row = dict(s9, board_target="am2-s19-hydro", group="B2", s9_pic16_disable=False)
    roster["rows"].append(row)
    with pytest.raises(ValueError, match="S19 Hydro FPGA IIC"):
        gate.selection(roster, COMMIT)


@pytest.mark.parametrize("target,owner,allowed", [
    ("am2-s17pro", "s17_hybrid_mining::native", True),
    ("am2-s19pro", "s19_bm1398_native_mining", True),
    ("am2-s17p", "s19_bm1398_native_mining", False),
    ("am2-s19pro", "unclassified-owner", False),
])
def test_gap_exception_follows_existing_dispatch(tmp_path, target, owner, allowed):
    roster, _, _, _ = inputs(tmp_path, "pre")
    row = next(r for r in roster["rows"] if r["cut_policy"] == "known-native-gap")
    row.update(board_target=target, runtime_owner=owner)
    if allowed:
        assert len(gate.selection(roster, COMMIT)) == len(TARGETS)
    else:
        with pytest.raises(ValueError, match="unapproved crash-cut exception"):
            gate.selection(roster, COMMIT)


@pytest.mark.parametrize("fault", [
    "empty-device", "old-risk-version", "preselected", "revoked", "wrong_risk_version", "verified-cut",
])
def test_gap_requires_current_consent_and_uncut_route(tmp_path, fault):
    roster, review, _, _ = inputs(tmp_path, "pre")
    entry = next(r for r in review["rows"] if r["board_target"] == "am2-s17p")
    role = "shutdown" if fault == "verified-cut" else "journey"
    ref = entry["proofs"][role]
    doc = gate.load(tmp_path / ref["file"])
    if fault == "empty-device":
        doc["consent"]["device"] = doc["device"] = ""
    elif fault == "old-risk-version":
        doc["consent"]["risk_version"] = "crash-cut-gap/v0"
    elif fault == "verified-cut":
        doc.update(armed_before_work=True, observed_safe_off=True)
    else:
        doc["vetoes"][fault]["starts"] = 1
    entry["proofs"][role] = put(tmp_path, ref["file"], doc)
    with pytest.raises(ValueError, match="scoped owner consent|unauthorized work|verified cutoff"):
        gate.check("pre", roster, review, tmp_path, COMMIT)


@pytest.mark.parametrize("field,name,value", [
    ("observed_release_levers", "RE-018-cold-sequence", False),
    ("observed_release_levers", "board-control-bit-8", 1),
    ("observed_release_levers", "FPGA-relay-park", False),
    ("release_broadcast_counts", "0x2c", 1),
    ("release_broadcast_counts", "0x34", True),
])
def test_release_build_levers_and_broadcast_veto(tmp_path, field, name, value):
    roster, review, _, _ = inputs(tmp_path, "pre")
    entry = next(row for row in review["rows"] if row["board_target"] == "am2-s19j")
    ref = entry["proofs"]["A6-release-levers"]
    receipt = gate.load(tmp_path / ref["file"])
    receipt[field][name] = value
    entry["proofs"]["A6-release-levers"] = put(tmp_path, ref["file"], receipt)
    with pytest.raises(ValueError, match="A6 veto"):
        gate.check("pre", roster, review, tmp_path, COMMIT)
