# SPDX-License-Identifier: GPL-3.0-only
"""Offline contract and rejection tests. The pool fixture has no installed Nano 3S."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "projects/dcentos-avalon/scripts"))
import verify_nano3s_mining_trace as nano
from .test_b8_nano3s_mining import frame


@pytest.fixture
def recording(tmp_path, monkeypatch):
    # Prefer the merged owner oracle. Before merge use the owner's exact local source snapshot.
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    scripts = ROOT / "projects/dcentos/scripts"
    if not (scripts / "verify_mining_trace.py").exists():
        scripts = ROOT.parent / "stratum-0110/projects/dcentos/scripts"
        for name, digest in {
            "verify_mining_trace.py":"db42fd91cf70d3b2944082e81e9bbaca0cdd237ed6c47b4cb8ea6cfad2dac5b5",
            "mining_kat_oracle.py":"20e63cecb14ed9a628f014c177083e5ab587e8404094a2727029ffa10fa0458d",
            "tests/test_verify_mining_trace.py":"bf09d03136138af21f88786fefc3068e5cb54929914094188ddbc9094ea33660",
        }.items():
            assert hashlib.sha256((scripts / name).read_bytes()).hexdigest() == digest
    monkeypatch.syspath_prepend(str(scripts))
    import verify_mining_trace as wp23
    spec = importlib.util.spec_from_file_location("wp23_fixture", scripts / "tests/test_verify_mining_trace.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.make_run(tmp_path)  # stratum_stub in memory, literal independent low-difficulty KATs.
    shares = wp23.replay_pool(tmp_path, fixture.RUN, 0.001)
    assert len(shares) == 3
    chip, seq = 1, 9
    rows = []
    for fields, proof, _ in shares:
        header = bytes.fromhex(proof["header_hex"])
        n2 = int(fields[1], 16)
        common = dict(run=fixture.RUN,pid=46,chip=chip,seq=seq,nonce2=n2)
        note = struct.pack("<II", n2, seq) + struct.pack(">HHI", 0, chip, 0)
        if not rows:
            word = [header[i:i+4][::-1] for i in range(0,80,4)]
            work = [bytes(4)] + word[16:19] + word[15:0:-1] + [note[i:i+4] for i in range(0,16,4)]
            rows.append(dict(common, kind="dispatch", job=fields[0], frame=frame([1,0x84,0,23],work).hex()))
        fifo = note + struct.pack(">II", int(fields[3],16), int.from_bytes(header[:4],"little")) + bytes(4)
        rows.append(dict(common, kind="rx", poll=frame([1,0x80,2,24], []).hex(),
                         frame=frame([1,0x80,2,7], [fifo[i:i+4] for i in range(0,len(fifo),4)]).hex()))
    def write_rows():
        (tmp_path/"chip.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    write_rows()
    return wp23, fixture.RUN, shares, rows, write_rows


def test_independent_ledger_and_uart(tmp_path, recording):
    wp23, run, shares, rows, write_rows = recording
    assert nano.check_chip(tmp_path, run, shares, 46) == 3
    with pytest.raises(ValueError, match="three distinct"):
        nano.check_chip(tmp_path, run, shares[:2], 46)
    with pytest.raises(ValueError, match="negotiated roll"):
        nano.check_chip(tmp_path, run, [(f, p, int.from_bytes(bytes.fromhex(p["header_hex"])[:4],"little"))
                                        for f, p, base in shares], 46)
    original_poll = rows[1]["poll"]
    rows[1]["poll"] = original_poll[:-2] + f"{int(original_poll[-2:],16) ^ 1:02x}"
    write_rows()
    with pytest.raises(ValueError, match="checksum"):
        nano.check_chip(tmp_path, run, shares, 46)
    rows[1]["poll"] = original_poll
    rows[1]["seq"] += 1
    write_rows()
    with pytest.raises(ValueError, match="stale"):
        nano.check_chip(tmp_path, run, shares, 46)


def test_rejects_accept_all_negative_control(tmp_path, recording):
    wp23, run, shares, rows, write_rows = recording
    path = tmp_path / "pool.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines()]
    control = next(row for row in events if row["kind"] == "submit" and row["reply"]["result"] is False)
    control["reply"]["result"] = True
    path.write_text("".join(json.dumps(row) + "\n" for row in events))
    with pytest.raises(ValueError, match="pool verdict"):
        wp23.replay_pool(tmp_path, run, 0.001)


def test_rejects_source_wrong_role_and_unsigned(tmp_path):
    identity = {"profile":"production", "aup_sha256":"a"*64, "kdimg_gz_sha256":"b"*64,
                "volumes":{"rootfs":"c"*64,"app":"d"*64},
                "installed":{p:{"sha256":"e"*64} for paths in nano.PATHS.values() for p in paths.values()}}
    trace = {"schema":"dcentos.mining-trace.v1","tuple":nano.TUPLE,"identity":"source",
             "evidence":"simulated","oracle":"sha256d-bdiff-v1", "run":"unit", "artifact_identity":identity}
    custody = {"tuple":nano.TUPLE, "signature_verified":True, "roles":{"aup":"a"*64,"kdimg.gz":"b"*64}}
    observer = {"run":"unit","tuple":nano.TUPLE,"roles":dict(custody["roles"]),
                "volumes":identity["volumes"],"kind":"source-replay"}
    def never_replay(*args):
        pytest.fail("source or mismatched identities reached the pool oracle")
    def check():
        return nano.check_trace(identity, trace, custody, observer, tmp_path, never_replay)
    with pytest.raises(ValueError, match="signed Nano"):
        check()
    trace["identity"] = "signed"
    with pytest.raises(ValueError, match="installed run"):
        check()
    for role in ("aup", "kdimg.gz"):
        original = custody["roles"][role]
        custody["roles"][role] = "f"*64
        with pytest.raises(ValueError, match="signing role"):
            check()
        custody["roles"][role] = original
    custody["signature_verified"] = False
    with pytest.raises(ValueError, match="signing role"):
        check()
    # RFC 8032, section 7.1, test 1 public bytes. An inert zero signature cannot admit a manifest.
    public = bytes.fromhex("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a"
                           "0ee172f3daa62325af021a68f707511a")
    with pytest.raises(ValueError, match="signature mismatch"):
        nano.signed_roles(b"{}", bytes(64), public, identity, custody)
    fixture = tmp_path/"observation.json"
    fixture.write_text('{"kind":"source-replay"}')
    with pytest.raises(ValueError, match="pinned evidence"):
        nano.pinned_json(fixture, "a"*64)


def test_pre_freeze_cli_replays_test_capture(tmp_path, recording, monkeypatch, capsys):
    # Exercise the CLI with an inert identity provider. The pool and UART bytes
    # are synthetic contract fixtures, with the real independent WP-23 replay.
    wp23, run, shares, _, _ = recording
    paths = ["/etc/init.d/avalon-miner", "/mntapp/release/linux/app/mm_miner",
             "/mntapp/release/linux/app/core_miner", "/mntapp/release/asic/asic_miner"]
    service = {"run":run, "entry":paths[0], "pool_client_pid":45, "exec":[]}
    identity = {"profile":"lab", "sdk":{"version":"1.1.2"}, "aup_sha256":"a"*64, "kdimg_gz_sha256":"b"*64,
                "volumes":{"app":"c"*64,"rootfs":"d"*64}, "installed":{}}
    for path, pid, ppid in zip(paths, (43,44,45,46), (1,43,44,44)):
        digest = nano.sha(path.encode())
        identity["installed"][path] = {"sha256":digest, "mode":"0o755", "bytes":70}
        service["exec"].append({"path":path, "pid":pid, "ppid":ppid, "sha256":digest})
    (tmp_path / "service.json").write_text(json.dumps(service))
    roles = {"aup":identity["aup_sha256"], "kdimg.gz":identity["kdimg_gz_sha256"]}
    files = {name:nano.sha((tmp_path / name).read_bytes()) for name in nano.EVIDENCE}
    common = {"source_commit":"e"*40, "artifact_identity":identity, "tuple":nano.TUPLE}
    producer = dict(common, schema="dcentos.nano3s.pre-freeze-producer.v1")
    observer = dict(common, schema="dcentos.nano3s.pre-freeze-observer.v1", run=run, files=files,
                    kind="installed-service", roles=roles, volumes=identity["volumes"])
    trace = dict(common, schema="dcentos.mining-trace.v1", run=run, identity="pre-freeze-lab",
                 evidence="simulated", oracle="sha256d-bdiff-v1", files=files, difficulty=0.001)
    producer_path, observer_path, trace_path = [tmp_path / name for name in ("producer.json","observer.json","trace.json")]
    for file, value in [(producer_path,producer),(observer_path,observer),(trace_path,trace)]:
        file.write_text(json.dumps(value))
    def fixture_identity(bundle, public, profile):
        assert bundle == tmp_path and public == nano.SDK_LAB_PUBLIC and profile == "lab"
        return identity
    monkeypatch.setattr(nano, "identify", fixture_identity)
    args = ["pre-freeze-rehearsal","--bundle",tmp_path,"--trace",trace_path,
            "--producer-receipt",producer_path,"--producer-sha256",nano.sha(producer_path.read_bytes()),
            "--observation-receipt",observer_path,"--observation-sha256",nano.sha(observer_path.read_bytes())]
    args = [str(arg) for arg in args]
    capsys.readouterr()
    nano.main(args)
    result = json.loads(capsys.readouterr().out)
    assert result == dict(accepted=3, nonzero_roll=True, run=run, tuple=nano.TUPLE, evidence_class="S",
                          scope="pre-freeze-lab-rehearsal", aup_sha256=roles["aup"], kdimg_gz_sha256=roles["kdimg.gz"],
                          producer_sha256=args[8], observation_sha256=args[-1], source_commit=common["source_commit"])
    for i in (8,12):
        forged = args.copy()
        forged[i] = "0"*64
        with pytest.raises(ValueError, match="pinned evidence"):
            nano.main(forged)
    for wrong in ("signed", "source"):
        with pytest.raises(ValueError, match="pre-freeze Nano"):
            nano.check_rehearsal(identity, dict(trace,identity=wrong), producer, observer, tmp_path, wp23.replay_pool)
    with pytest.raises(ValueError, match="production image identity"):
        nano.check_trace(identity, trace, producer, observer, tmp_path, wp23.replay_pool)
    for field in ("aup_sha256", "kdimg_gz_sha256", "installed", "volumes"):
        swapped = dict(producer, artifact_identity=dict(identity, **{field: {}}))
        with pytest.raises(ValueError, match="producer or installed"):
            nano.check_rehearsal(identity, trace, swapped, observer, tmp_path, wp23.replay_pool)
    for wrong in (dict(observer,kind="source-replay"),dict(observer,source_commit="0"*40),
                  dict(observer,artifact_identity=dict(identity,profile="production"))):
        with pytest.raises(ValueError):
            nano.check_rehearsal(identity, trace, producer, wrong, tmp_path, wp23.replay_pool)
    (tmp_path/"service.json").write_text("{}")
    with pytest.raises(ValueError, match="trace capture differ"):
        nano.main(args)


def test_retained_lab_pair_refuses_unrelated_producer(tmp_path, recording, monkeypatch):
    # Verify actual archived lab image bytes at the public entry point, then
    # supply a producer receipt with a mismatched image. No execution is claimed.
    from qualify_nano3s_ota import LAB, NEXT
    monkeypatch.syspath_prepend(str(LAB / "sdk/build/.pack-venv/lib/python3.10/site-packages"))
    producer = tmp_path / "producer.json"
    producer.write_text(json.dumps({"tuple":nano.TUPLE, "schema":"dcentos.nano3s.pre-freeze-producer.v1",
                                    "artifact_identity":{"aup_sha256":"0"*64}}))
    observer = tmp_path / "observer.json"
    observer.write_text("{}")
    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps({"tuple":nano.TUPLE,"schema":"dcentos.mining-trace.v1","identity":"pre-freeze-lab",
                                 "oracle":"sha256d-bdiff-v1","evidence":"simulated"}))
    with pytest.raises(ValueError, match="producer or installed"):
        nano.main(["pre-freeze-rehearsal","--bundle",str(NEXT),"--trace",str(trace),
                   "--producer-receipt",str(producer),"--producer-sha256",nano.sha(producer.read_bytes()),
                   "--observation-receipt",str(observer),"--observation-sha256",nano.sha(observer.read_bytes())])
