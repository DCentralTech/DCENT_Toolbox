"""B8 host-only source qualification. Uses the release's separately held pinned SDK."""
import csv
import hashlib
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

SDK = (Path.home() / "dcent-projects/projects/dcentos-avalon/build"
       / "sdk-native-jammy.rrQA8JtK/sdk")
REVISION = "07fe73fae805007c8d84a268dfbbcb6ed669658f"
MINER = SDK / "apps/miner"
ROOT = Path(__file__).resolve().parents[3]
LAYER = ROOT / "projects/dcentos-avalon/meta-dcent-nano3s/recipes-apps"
FIXTURES = Path(__file__).parent / "fixtures/b8_nano3s"
PATCH = LAYER / "avalon-miner/files/0002-start-mining-from-owner-pool.patch"


@pytest.fixture(scope="module")
def build(tmp_path_factory):
    path = tmp_path_factory.mktemp("b8-policy")
    head = subprocess.check_output(["git", "-C", SDK, "rev-parse", "HEAD"], text=True).strip()
    assert head == REVISION
    for diff in PATCH.read_text().splitlines():
        if diff.startswith("--- a/"):
            relative = diff.removeprefix("--- a/")
            output = path / relative
            output.parent.mkdir(exist_ok=True, parents=True)
            # The overlay is applied to exactly the object that the Yocto recipe archives.
            with output.open("wb") as stream:
                subprocess.run(["git", "-C", SDK, "show", f"{REVISION}:apps/miner/{relative}"],
                               stdout=stream, check=True)
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", PATCH], cwd=path, check=True)
    subprocess.run([sys.executable, MINER / "tools/gen_boardconf.py",
                    SDK / "product/k230/miner/avalon-home/nano3s/conf/product/boardconf.ini",
                    path / "boardconf.h"], check=True)
    return path


def compiler(build, release):
    includes = [build]
    if release:
        includes += [build / "app", build / "common/proto"]
    includes += [MINER / item for item in (
        "app", "common/proto", "common/log", "common/util", "common/ini", "common/json",
        "common/sha", "common/pool", "common/cfgwr", "miner_core", "miner_core/api",
        "miner_core/stratum", "miner_mgmt/api", "miner_mgmt/ctrl", "miner_mgmt/cali", "osif", "hal",
        "hal/board", "hal/asic/a3197s", "hal/platform/linux")]
    command = ["cc", "-std=gnu11", "-O1", "-ffunction-sections", "-fdata-sections",
               "-DTST_SKIP=77", "-DFW_TYPE=\"test\"", "-DMM_MINER_VERSION=\"test\"", "-DCORE_MINER_VERSION=\"test\"",
               "-DCORE_MINER_SEMVER=\"0.0.0\"", "-DASIC_MINER_VERSION=\"test\"",
               "-DMINER_PROTO_VER=\"0\"", "-Wl,--gc-sections"]
    if release:
        command += ["-DDCENT_NANO3S_RELEASE=1"]
    return command + [f"-I{directory}" for directory in includes]


@pytest.mark.parametrize("profile", ["upstream", "release"])
def test_dispatch_same_input(build, profile):
    exe = build / f"dispatch-{profile}"
    cmd = compiler(build, profile == "release")
    subprocess.run(cmd + [FIXTURES / "dispatch.c", MINER / "miner_core/tests/stub_asic_hw.c",
                          MINER / "miner_core/nonce_ring.c", MINER / "hal/board/board_tables.c",
                          MINER / "common/proto/ctrl_cmds.c", "-o", exe], check=True)
    subprocess.run([exe], check=True, timeout=8)


def test_packaged_pool_form(tmp_path):
    """Apply the same patch as the recipe's do_install task to the SDK page."""
    target = tmp_path / "pools.html"
    shutil.copyfile(SDK / "apps/miner-web/assets/pools.html", target)
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                    LAYER / "miner-web/files/0001-live-pool-save.patch"], cwd=tmp_path, check=True)
    page = target.read_text()
    assert 'action="/api/v1/pools" method="post"' in page
    assert "Pool configuration options cannot be empty" in page
    assert "Waiting for usable work and confirmation from the safety controller" in page
    assert "Physical boot, mining and stock restoration remain unverified" in page
    assert "Restart the device now" not in page
    assert 'href="https://d-central.tech/fund/"' in page


@pytest.fixture(scope="module")
def router(build):
    web = SDK / "apps/miner-web"
    tree = build / "web-source"
    (tree / "web").mkdir(parents=True)
    shutil.copyfile(web / "web/router.c", tree / "web/router.c")
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                    LAYER / "miner-web/files/0002-live-pool-result.patch"], cwd=tree, check=True)
    includes = ["web", "tests"]
    sources = [tree / "web/router.c", FIXTURES / "pools_post.c"]
    sources += [web / "web" / f"{name}.c" for name in
                ("webform", "webcred", "web_plugin_stub", "webstatus")]
    sources += [MINER / file for file in
                ("common/pool/pool.c", "common/pool/pool_config.c", "miner_mgmt/api/webauth.c",
                 "miner_mgmt/api/status.c", "common/json/jread.c", "common/json/jwrite.c",
                 "common/ini/ini.c", "common/ini/ini_file.c", "common/sha/sha256.c")]
    exe = build / "post"
    subprocess.run(compiler(build, True) + [f"-I{web / name}" for name in includes]
                   + sources + ["-pthread", "-lcrypto", "-o", exe], check=True)
    return exe


@pytest.fixture(scope="module")
def replay(build):
    # Separate compilation preserves production translation units and drops unused device code.
    cmd = compiler(build, True)
    main_obj = build / "core-main.o"
    subprocess.run(cmd + ["-Dmain=core_service", "-c", build / "app/core_miner_main.c",
                          "-o", main_obj], check=True)
    sources = [FIXTURES / f"{name}.c" for name in ("pool", "job", "uart")]
    for name in ("core_stats.c", "core_pool_cmds.c"):
        shutil.copyfile(MINER / "app" / name, build / "app" / name)
        sources.append(build / "app" / name)
    sources += [build / "app/core_nonce.c", build / "miner_core/stratum/stratum_net.c", main_obj]
    sources += [MINER / path for path in (
        "miner_core/driver_avalon.c",
        "miner_core/avalon_gen.c", "miner_core/work.c", "miner_core/share.c",
        "miner_core/pipeline.c", "miner_core/stratum/sv1.c", "common/sha/sha256.c",
        "common/pool/pool.c", "common/pool/pool_config.c", "common/json/jread.c",
        "common/json/jwrite.c", "common/ini/ini_file.c", "common/ini/ini.c")]
    exe = build / "replay"
    wrappers = ["-Wl,--wrap=stratum_tcp_" + op for op in ("connect","close","shutdown")]
    subprocess.run(cmd + sources + wrappers + ["-lm", "-pthread", "-o", exe], check=True)
    return exe


def test_incremental_wire_kat(replay):
    lines = subprocess.check_output([replay, "kat"], text=True).splitlines()
    assert lines == [
        "work 5a5a5a5a5a2a850017de"
        "000000000043424140be47464544de4b4a49487e"
        "3f3e3d3c603b3a39380037363534a033323130c02f2e2d2c352b2a29285527262524f5"
        "23222120951f1e1d1cca1b1a1918aa171615140a131211106a0f0e0d0c9f0b0a0908ff070605045f"
        "785634120befbeaddea55678012a7b0000000000",
        "poll 5a5a5a5a5a2a81021878",
    ]


def checked(data):
    crc = 0
    for byte in reversed(data):
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ (0xd5 if crc & 0x80 else 0)) & 255
    return data + bytes([crc])


def frame(command, words):
    return b"\x5a" * 5 + checked(bytes(command)) + b"".join(checked(w) for w in words)


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def header(job, version, ntime, nonce):
    cb = bytes.fromhex(job["coinb1"] + job["xnonce1"] + job["xnonce2"] + job["coinb2"])
    merkle = sha256d(cb)
    for branch in job["merkle"].split(",") if job["merkle"] else []:
        merkle = sha256d(merkle + bytes.fromhex(branch))
    prev = bytes.fromhex(job["prevhash"])
    prev = b"".join(prev[i:i+4][::-1] for i in range(0,32,4))
    return struct.pack("<I",version) + prev + merkle + struct.pack(
        "<III",ntime,int(job["nbits"],16),nonce)


def admit(job, submission, *, mask, base, difficulty, ledger):
    """Rebuild the share exclusively from the wire and the job advertised by this pool."""
    if submission.get("method") != "mining.submit":
        return False
    fields = submission.get("params", [])
    if len(fields) != (6 if mask else 5) or fields[:2] != ["b8", job["job_id"]]:
        return False
    if tuple(fields) in ledger or any(
        len(s) != 8 or any(c not in "0123456789abcdef" for c in s) for s in fields[2:]
    ):
        return False
    bits = int(fields[5], 16) if mask else 0
    if bits & ~mask:
        return False
    ntime = int(fields[3], 16)
    if not 0 <= ntime - int(job["ntime_job"],16) <= 255:
        return False
    rebuilt = header(dict(job, xnonce2=fields[2]), (base & ~mask) | bits, ntime, int(fields[4],16))
    if int.from_bytes(sha256d(rebuilt), "little") > (0xffff << 208) // difficulty:
        return False
    ledger.add(tuple(fields))
    return True


def test_genesis_oracle():
    # Bitcoin genesis transaction. The reviewed Rust replay splits the null outpoint for xnonce.
    job = {"coinb1": "0100000001", "xnonce1":"00000000", "xnonce2":"00000000",
           "coinb2": "00"*24 + "ffffffff4d04ffff001d010445"
           + "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks".encode().hex()
           + "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909"
           + "a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf"
           + "11d5fac00000000", "merkle": "", "prevhash": "00"*32, "nbits": "1d00ffff"}
    assert sha256d(header(job, 1, 0x495fab29, 0x7c2bac1d))[::-1].hex() == (
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")


def capture(index):
    path = MINER / "tests/harness/fixtures/stratum/happy.shares.tsv"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == (
        "14604380448e48817f981f351cef7e87dd8f534602787dad4722c63e45696c16")
    with path.open() as stream:
        job = list(csv.DictReader(stream, delimiter="\t"))[index]
    assert job.pop("accepted") == "1"
    # SDK assigns a four-byte counter. Move the fixed prefix into extranonce1;
    # the coinbase bytes, header and target remain identical.
    job["xnonce1"] += job["xnonce2"][:-8]
    job["xnonce2"] = job["xnonce2"][-8:]
    assert job["xnonce2"] == "00000000"
    return job


@pytest.mark.parametrize("case,index", [
    ("rolled", 0), ("masked-base", 1), ("different-roll", 2), ("zero-mask", 5),
    ("wrong-nonce", 0), ("above-target", 1), ("wrong-board", 2),
])
def test_pool_to_submission(replay, router, tmp_path, case, index):
    job = capture(index)
    conf = tmp_path / "pools.conf"
    mask = int(job["mask"],16)
    bits = int(job["version_bits"],16)
    base = int(job["version"],16)
    if case == "masked-base":
        base |= bits
        assert bits != 0
    if case == "zero-mask":
        assert bits == 0
        mask = 0
    version = base & ~mask | bits
    nonce = int(job["nonce"],16) + int(case == "wrong-nonce")
    ntime = int(job["ntime"],16)
    diff = int(job["diff"]) if case != "above-target" else 2**32
    board = int(case == "wrong-board")
    h = header(job,version,ntime,nonce)
    digest = sha256d(h)[::-1]
    acceptable = board == 0 and int.from_bytes(digest,"big") <= (0xffff << 208) // diff
    assert acceptable == (case not in ("wrong-nonce", "above-target", "wrong-board"))

    notify = {"method": "mining.notify", "params": [
        job["job_id"], job["prevhash"], job["coinb1"], job["coinb2"],
        job["merkle"].split(",") if job["merkle"] else [],
        f"{base:08x}", job["nbits"], job["ntime_job"], True], "id": None}
    job_time = int(job["ntime_job"],16)
    # ASIC user-note words followed by the nonce FIFO fields for one modeled chip.
    note = struct.pack("<II", 0, 1) + struct.pack(">HHI",board,1,0)
    raw = note + struct.pack(">II",nonce,version) + bytes([ntime-job_time, 0, 0, 0])
    assert len(raw) == 28
    response = tmp_path / "nonce-reply.bin"
    response.write_bytes(frame([1,0x80,2,7], [raw[i:i+4] for i in range(0,28,4)]))
    proc = subprocess.run([replay, conf, job["xnonce1"], f"{mask:08x}", str(diff), response,
                           str(int(acceptable)), router], input=json.dumps(notify)+"\n", text=True, cwd=tmp_path,
                          stdout=subprocess.PIPE, check=True)
    lines = proc.stdout.splitlines()
    initial = header(job,base,job_time,0)
    words = [initial[i:i+4][::-1] for i in range(0,80,4)]
    work = [bytes(4)] + words[16:19] + words[15:0:-1] + [
        bytes(4), struct.pack("<I",1), bytes.fromhex("00000001"), bytes(4)]
    assert lines[0] == "work " + frame([1,0x84,0,23],work).hex()
    assert lines[1] == "poll " + frame([1,0x80,2,24],[]).hex()
    if acceptable:
        assert len(lines) == 3 and lines[2].startswith("submit ")
        submission = json.loads(lines[2].split(" ",1)[1])
        assert submission["method"] == "mining.submit"
        fields = ["b8", job["job_id"], job["xnonce2"], job["ntime"], job["nonce"]]
        if mask:
            fields += [f"{bits:08x}"]
        assert submission["params"] == fields
        ledger = set()
        def check(message):
            return admit(job, message, mask=mask, base=base, difficulty=diff, ledger=ledger)
        assert check(submission)
        assert not check(submission)
        for slot, bad in [(1, "retired-job"), (3, "00000000"), (4, "ffffffff")]:
            corrupted = fields.copy()
            corrupted[slot] = bad
            assert not check(dict(submission, params=corrupted))
        assert not check(dict(submission, params=fields[:5] + ["ffffffff"]))
    else:
        assert len(lines) == 2
    print("B8_TRACE " + json.dumps({
        "case": case, "sdk_fixture_row": index, "job": job["job_id"], "base": f"{base:08x}",
        "mask": f"{mask:08x}", "version_bits": f"{bits:08x}", "bdiff": diff,
        "target_be": f"{(0xffff << 208) // diff:064x}", "header_sha256d_be": digest.hex(),
        "nonce": f"{nonce:08x}", "ntime": f"{ntime:08x}", "accepted": acceptable,
        "work_sha256": hashlib.sha256(bytes.fromhex(lines[0][5:])).hexdigest(),
        "poll_hex": lines[1][5:], "reply_sha256": hashlib.sha256(response.read_bytes()).hexdigest(),
        "submission": json.loads(lines[2].split(" ",1)[1]) if acceptable else None,
    }, sort_keys=True))
    print(f"{case} job={job['job_id']} header_sha256d_be={digest.hex()} "
          f"accepted={int(acceptable)} mask={mask:08x} rolled_bits={bits:08x}")


def test_recorded_failover(replay, router, tmp_path):
    trace = MINER / "tests/harness/fixtures/stratum/happy.frames"
    assert hashlib.sha256(trace.read_bytes()).hexdigest() == (
        "341be35011a8a9ca5c63bf02ac85ef7f6a0c254e6bb9c8388c2187478b90ecb7")
    events = trace.read_text().splitlines()
    assert events.index("tx mining.configure") < events.index("tx mining.subscribe")
    assert events.index("tx mining.subscribe") < events.index("tx mining.authorize")
    assert events.index("rx mining.notify") < events.index("tx mining.submit")
    assert events.count("tx mining.subscribe") == 5
    assert events.count("rx mining.notify") == 31
    assert events.count("tx mining.submit") == 13
    job = capture(0)
    notify = {"method":"mining.notify", "id":None, "params":[job["job_id"],job["prevhash"],
              job["coinb1"],job["coinb2"],job["merkle"].split(","),job["version"],job["nbits"],
              job["ntime_job"], True]}
    for transition in ("failover", "ended-session", "malformed-session"):
        subprocess.run([replay, transition, tmp_path / f"{transition}.conf", router],
                       input=json.dumps(notify) + "\n", text=True, cwd=tmp_path, check=True)
