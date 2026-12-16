"""PRIVATE TEST-only ordinary files: no entropy helper, formatter or device.

The successful strict decoder uses a hand-built canonical ext4 TEST image,
deterministic public TEST bytes and TEST signing-control-plane seam. This is
not an actual release/signature integration proof or real bootstrap material.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import threading
import uuid

import pytest

if sys.platform != "linux":
    pytest.skip("Linux ordinary-file rehearsal only", allow_module_level=True)

from dcent_toolbox.core import native_sd_entropy_delivery as m

TARGET = "am2-s19"
UUID = "954980cc-ef16-5f77-99b2-2686c984b077"
BOOT = "11111111-1111-4111-8111-111111111111"
TRANSACTION = "22222222-2222-4222-8222-222222222222"
SEED = bytes(range(256)) * 2
BIRTH = ("v1 " + BOOT + " " + hashlib.sha256(SEED).hexdigest()).encode()
START = 8 * 1024 * 1024  # Deliberately outside the existing first-chunk sample.
TAIL = b"TEST-NONDATA-TAIL" * 32


def write(path, raw, mode=0o600):
    path.write_bytes(raw)
    path.chmod(mode)


def document(path, value):
    write(path, json.dumps(value).encode())


def change_json(path, callback):
    value = json.loads(path.read_text())
    callback(value)
    document(path, value)


@pytest.fixture(scope="module")
def synthetic_data():
    """Assemble TEST ext4 bytes directly, without mkfs, a host helper or credit."""
    block = 4096
    raw = bytearray(64 * 1024 * 1024)
    fields = {0:("I",4096), 4:("I",16384), 12:("I",16384-1289),
              16:("I",4096-14), 20:("I",0), 24:("I",2), 28:("I",2),
              32:("I",32768), 36:("I",32768), 40:("I",4096),
              56:("H",0xEF53), 58:("H",1), 72:("I",0), 76:("I",1),
              84:("I",11), 88:("H",256), 92:("I",4), 96:("I",0x42),
              100:("I",0x43), 224:("I",8), 228:("I",0), 232:("I",0)}
    for off, (kind, value) in fields.items():
        struct.pack_into("<"+kind, raw, 1024+off, value)
    raw[1128:1144] = uuid.UUID(UUID).bytes
    raw[1144:1160] = b"DCENT_SD_DATA\0\0\0"
    struct.pack_into("<III", raw, block, 2, 3, 4)
    struct.pack_into("<HHH", raw, block+12, 16384-1289, 4096-14, 3)
    for n in range(1289):
        raw[2*block+n//8] |= 1 << (n%8)
    raw[2*block+2048:3*block] = b"\xff" * 2048
    for n in range(14):
        raw[3*block+n//8] |= 1 << (n%8)
    raw[3*block+512:4*block] = b"\xff" * (block-512)

    def inode(n, mode, links, size, start, blocks):
        at = 4*block+(n-1)*256
        struct.pack_into("<HHI", raw, at, mode, 0, size)
        struct.pack_into("<HHII", raw, at+24, 0, links, blocks*8, 0x80000)
        struct.pack_into("<HHHHI", raw, at+40, 0xF30A, 1, 4, 0, 0)
        struct.pack_into("<IHHI", raw, at+52, 0, blocks, 0, start)

    for row in [(2,0o40755,4,block,260,1), (11,0o40700,2,block,261,1),
                (12,0o40700,2,block,262,1), (13,0o100600,1,512,263,1),
                (14,0o100600,1,104,264,1), (8,0o100600,1,4*1024**2,265,1024)]:
        inode(*row)

    def directory(number, entries):
        at = number*block
        for index, (name, inode_number, kind) in enumerate(entries):
            body = name.encode()
            count = ((8+len(body)+3)//4)*4 if index < len(entries)-1 else (number+1)*block-at
            struct.pack_into("<IHBB", raw, at, inode_number, count, len(body), kind)
            raw[at+8:at+8+len(body)] = body
            at += count

    directory(260, [(".",2,2),("..",2,2),("lost+found",11,2),("keys",12,2)])
    directory(261, [(".",11,2),("..",2,2)])
    directory(262, [(".",12,2),("..",2,2),("random-seed",13,1),(".random-seed.born",14,1)])
    raw[263*block:263*block+512] = SEED
    raw[264*block:264*block+104] = BIRTH
    at = 265*block
    struct.pack_into(">II", raw, at, 0xC03B3998, 4)
    struct.pack_into(">III", raw, at+12, block, 1024, 1)
    raw[at+48:at+64] = uuid.UUID(UUID).bytes
    struct.pack_into(">I", raw, at+64, 1)
    return bytes(raw)


def auth(snapshot, name, target, version, channel):
    base = Path(f"/proc/self/fd/{snapshot}")
    assert (base/"release.pub").read_bytes() == b"TEST-ONLY-NOT-A-REAL-PUBLIC-KEY"
    return {"source_sha256": m.prep.digest((base/name).read_bytes()), "board_target":target,
            "version":version,"channel":channel,"data_bytes":m.prep.DATA_BYTES,
            "data_uuid":UUID,"data_label":"DCENT_SD_DATA","data_start_sector":START//512,
            "consumer":m.prep.CONSUMER}


@pytest.fixture
def job(tmp_path, synthetic_data):
    inputs=tmp_path/"inputs"; inputs.mkdir(mode=0o700)
    image=inputs/"original.img"
    write(image, b"TEST-ORIGINAL-BOOT-ROOT".ljust(START,b"\x5a") + b"\0"*len(synthetic_data) + TAIL)
    public=inputs/"test-key.pem"; write(public,b"TEST-ONLY-NOT-A-REAL-PUBLIC-KEY")
    for suffix in (".manifest.json",".sig",".runtime-image.json",".runtime-image.sig"):
        write(Path(str(image)+suffix),("TEST-ONLY"+suffix).encode())
    declaration=m.prep.entropy._declaration("TEST-ONLY-PUBLIC-DECLARATION",TARGET,TRANSACTION)
    package=tmp_path/"package"; package.mkdir(mode=0o700)
    keys=package/"keys"; keys.mkdir(mode=0o700)
    write(keys/"random-seed",SEED); write(keys/".random-seed.born",BIRTH)
    fd=os.open(keys,os.O_RDONLY|os.O_DIRECTORY)
    try: pair=m.prep.entropy._pair(fd)
    finally: os.close(fd)
    document(package/"state.json",{"profile":m.prep.entropy.PROFILE,"state":"claimed"})
    document(package/"private-manifest.json",{"profile":m.prep.entropy.PROFILE,
             "declaration":declaration,"pair":pair,"seed_bytes":512,
             "requested_helper_mode":"--initialize-if-missing-at"})
    prepared=tmp_path/"prepared"; prepared.mkdir(mode=0o700)
    write(prepared/"data.ext4",synthetic_data)
    snapshot=os.open(inputs,os.O_RDONLY|os.O_DIRECTORY)
    # The test auth source projection uses its explicit TEST key name.
    write(inputs/"release.pub",public.read_bytes())
    try: selected=auth(snapshot,image.name,TARGET,"0.10.0","beta")
    finally: os.close(snapshot)
    supplied={image.name:{"bytes":image.stat().st_size,"sha256":m.prep.digest(image.read_bytes())},
              "release.pub":{"bytes":public.stat().st_size,"sha256":m.prep.digest(public.read_bytes())}}
    for suffix in (".manifest.json",".sig",".runtime-image.json",".runtime-image.sig"):
        f=Path(str(image)+suffix);supplied[f.name]={"bytes":f.stat().st_size,"sha256":m.prep.digest(f.read_bytes())}
    checked=m.prep.strict_data(synthetic_data,selected,SEED,BIRTH)
    document(prepared/"private-receipt.json",{"profile":m.prep.PROFILE,
             "status":"private_data_prepared_and_verified","source":selected,
             "declaration":declaration,"source_inputs":supplied,"public_key_sha256":supplied["release.pub"]["sha256"],
             "private_pair":pair,"readback":checked,"source_inputs_unchanged":True,
             "claim_consumed_before_copy":True,"physical_identity_verified":False,
             "installation_performed":False,"output_kind":"detached-private-data-only",
             "loaded_sources":{"/TEST-HISTORICAL-PREPARATION/old-generation.py":{"bytes":1,"sha256":"a"*64}}})
    outputs=tmp_path/"outputs";outputs.mkdir(mode=0o700)
    return dict(image=image,target=TARGET,version="0.10.0",channel="beta",public=public,
                prepared=prepared,package=package,declaration=declaration,output=outputs/"first")


def run(job, **kw):
    return m.rehearse(**job, authenticate_source=auth, **kw)


def no_delivery(job):
    assert not (job["prepared"]/m.CLAIM).exists()
    assert not (job["output"]/"personalized.img").exists()


def test_complete_transfer_real_strict_decoder_and_truthful_inventories(job):
    before=job["image"].read_bytes()
    result=run(job)
    original=job["image"].read_bytes();actual=(job["output"]/"personalized.img").read_bytes()
    assert original==before
    assert actual[:START]==original[:START] and actual[-len(TAIL):]==TAIL
    assert actual[START:START+m.prep.DATA_BYTES]==(job["prepared"]/"data.ext4").read_bytes()
    receipt=json.loads((job["output"]/"private-delivery-receipt.json").read_text())
    assert receipt["verification"]["full_complement_equal"]
    assert receipt["verification"]["strict_data"]["entries"]==5
    assert receipt["preparation_source_inventory_historical"] != receipt["delivery_loaded_sources_after_authentication"]
    assert not receipt["preparation_and_delivery_inventories_identical"]
    assert str(Path(m.__file__).resolve()) in receipt["delivery_loaded_sources_after_authentication"]
    for f in [job["output"]/"personalized.img",job["output"]/"private-delivery-receipt.json",job["prepared"]/m.CLAIM]:
        assert f.stat().st_mode&0o777==0o600 and f.stat().st_nlink==1
    assert result["delivery_claim_performed"] is True
    assert json.loads((job["package"]/"state.json").read_text())["state"]=="claimed"
    assert not list(job["output"].glob("personalized.img.*"))


def test_plan_repeated_no_claim_carrier_or_writer(job, monkeypatch):
    def forbidden(*args,**kwargs): raise AssertionError("TEST writer invoked")
    monkeypatch.setattr(m.sdcard_writer,"_stream_copy_blocking",forbidden)
    for n in range(2):
        job["output"]=job["output"].parent/f"plan{n}"
        result=run(job,plan=True)
        assert result["delivery_claim_performed"] is False
        assert (job["output"]/"plan.json").is_file()
        no_delivery(job)
    assert json.loads((job["package"]/"state.json").read_text())["state"]=="claimed"


def test_bad_authentication_precedes_every_private_open(job,monkeypatch):
    original=m.prep.directory;opened=[]
    def observe(path,**kwargs):
        opened.append(Path(path));return original(path,**kwargs)
    monkeypatch.setattr(m.prep,"directory",observe)
    def reject(*args): raise ValueError("TEST secret error /private/path")
    with pytest.raises(m.DeliveryError,match="^Optional file rehearsal incomplete; inspect private output\\.$"):
        m.rehearse(**job,authenticate_source=reject)
    assert job["prepared"] not in opened and job["package"] not in opened
    no_delivery(job)


@pytest.mark.parametrize("change",["receipt-list","receipt-duplicate","receipt-source","receipt-bool",
    "data-corrupt","data-short","manifest-pair","package-prepared","package-partial",
    "birth","historical-list","historical-bool","uuid","sector-bool","offset-outside","consumer"])
def test_invalid_preparation_before_claim(job,change):
    receipt=job["prepared"]/"private-receipt.json"
    if change=="receipt-list": document(receipt,[])
    elif change=="receipt-duplicate": write(receipt,b'{"profile":1,"profile":2}')
    elif change=="receipt-source": change_json(receipt,lambda v:v["source"].update(source_sha256="0"*64))
    elif change=="receipt-bool": change_json(receipt,lambda v:v.update(installation_performed=0))
    elif change=="data-corrupt":
        with (job["prepared"]/"data.ext4").open("r+b") as f:f.seek(1024+58);f.write(b"\x02")
    elif change=="data-short":
        with (job["prepared"]/"data.ext4").open("r+b") as f:f.truncate(4096)
    elif change=="manifest-pair": change_json(job["package"]/"private-manifest.json",lambda v:v.update(pair={}))
    elif change=="package-prepared": change_json(job["package"]/"state.json",lambda v:v.update(state="prepared"))
    elif change=="package-partial": write(job["package"]/".state.new",b"TEST partial")
    elif change=="birth": write(job["package"]/"keys/.random-seed.born",b"TEST invalid birth")
    elif change=="historical-list": change_json(receipt,lambda v:v.update(loaded_sources=[]))
    elif change=="historical-bool": change_json(receipt,lambda v:v.update(loaded_sources={"/TEST":{"bytes":True,"sha256":"a"*64}}))
    else:
        def changed(*args):
            selected=auth(*args)
            if change=="uuid":selected["data_uuid"]="not-a-uuid"
            elif change=="sector-bool":selected["data_start_sector"]=True
            elif change=="offset-outside":selected["data_start_sector"]=10**10
            else:selected["consumer"]={}
            return selected
        with pytest.raises(m.DeliveryError):m.rehearse(**job,authenticate_source=changed)
        no_delivery(job);return
    with pytest.raises(m.DeliveryError):run(job)
    no_delivery(job)


@pytest.mark.parametrize("kind",["data-symlink","data-hardlink","receipt-hardlink","keys-symlink","source-hardlink"])
def test_aliases_refused(job,tmp_path,kind):
    target=job["prepared"]/"data.ext4"
    if kind=="receipt-hardlink":target=job["prepared"]/"private-receipt.json"
    elif kind=="source-hardlink":target=job["image"]
    elif kind=="keys-symlink":target=job["package"]/"keys"
    if kind.endswith("hardlink"):os.link(target,tmp_path/"extra")
    else:
        moved=target.with_name(target.name+"-held");target.rename(moved);target.symlink_to(moved,target_is_directory=moved.is_dir())
    with pytest.raises(m.DeliveryError):run(job)
    no_delivery(job)


@pytest.mark.parametrize("point",["claim_start","claimed","before_copy","copied_original","personalized","verified","receipt_staged"])
def test_crash_boundaries_retain_output_and_claim_policy(job,point):
    def fault(name):
        if name==point:raise RuntimeError("TEST hard-stop analogue; no real process killed")
    with pytest.raises(m.DeliveryError):run(job,fault=fault)
    assert (job["output"]/"delivery-failed.json").is_file()
    assert not (job["output"]/"private-delivery-receipt.json").exists()
    assert (job["prepared"]/m.CLAIM).exists()==(point!="claim_start")
    if point!="claim_start":
        job["output"]=job["output"].parent/"retry"
        with pytest.raises(m.DeliveryError):run(job)
        assert not (job["output"]/"personalized.img").exists()


def test_success_reuse_and_partial_claim_refused(job):
    write(job["prepared"]/m.CLAIM,b"TEST partial durable claim")
    with pytest.raises(m.DeliveryError):run(job)
    assert (job["prepared"]/m.CLAIM).read_bytes()==b"TEST partial durable claim"
    assert not (job["output"]/"personalized.img").exists()


def test_race_only_one_delivery_claim_and_carrier(job):
    reached=threading.Event();release=threading.Event()
    def paused(name):
        if name=="claimed":reached.set();assert release.wait(20)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        first=pool.submit(run,job,fault=paused)
        assert reached.wait(20)
        rival={**job,"output":job["output"].parent/"rival"}
        try:
            with pytest.raises(m.DeliveryError):run(rival)
            assert not (rival["output"]/"personalized.img").exists()
        finally:release.set()
        assert first.result(timeout=30)["status"]=="private_file_delivery_verified"


@pytest.mark.parametrize("where",["unsampled-root","data","tail","extra-tail","destination-replaced"])
def test_full_readback_catches_corruption(job,where):
    def mutate(name):
        if name!="personalized":return
        path=job["output"]/"personalized.img"
        if where=="destination-replaced":
            path.rename(path.with_suffix(".held"));write(path,b"TEST replacement");return
        with path.open("r+b") as f:
            offset={"unsampled-root":5*1024**2,"data":START+2*1024**2,"tail":path.stat().st_size-1,
                    "extra-tail":path.stat().st_size}[where]
            f.seek(offset);f.write(b"\xff")
    with pytest.raises(m.DeliveryError):run(job,fault=mutate)
    assert (job["prepared"]/m.CLAIM).is_file()
    assert not (job["output"]/"private-delivery-receipt.json").exists()


def test_short_pwrite_retried_and_zero_write_refused(job,monkeypatch):
    actual=m.os.pwrite;counts=[]
    def short(fd,body,off):
        counts.append(len(body));return actual(fd,body[:131071],off)
    monkeypatch.setattr(m.os,"pwrite",short)
    assert run(job)["status"]=="private_file_delivery_verified" and len(counts)>2
    job["output"]=job["output"].parent/"reused"
    with pytest.raises(m.DeliveryError):run(job)


@pytest.mark.parametrize("failure",["zero-write","short-read","copy-short","fsync"])
def test_io_failure_never_accepts(job,monkeypatch,failure):
    if failure=="zero-write":monkeypatch.setattr(m.os,"pwrite",lambda *args:0)
    elif failure=="short-read":
        original=m.os.pread
        def read(fd,n,off):
            if os.fstat(fd).st_size==job["image"].stat().st_size:return b""
            return original(fd,n,off)
        monkeypatch.setattr(m.os,"pread",read)
    elif failure=="copy-short":monkeypatch.setattr(m.sdcard_writer,"_stream_copy_blocking",lambda *args:(1,"0"*64))
    else:
        original=m.os.fsync
        def sync(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("/personalized.img"):
                raise OSError("TEST personalized carrier fsync failure")
            return original(fd)
        monkeypatch.setattr(m.os,"fsync",sync)
    with pytest.raises(m.DeliveryError):run(job)
    assert (job["prepared"]/m.CLAIM).exists()
    assert not (job["output"]/"private-delivery-receipt.json").exists()


def test_claim_sync_failure_retains_ambiguous_claim_and_refuses_reuse(job,monkeypatch):
    original=m.os.fsync
    def sync(fd):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("/"+m.CLAIM):
            raise OSError("TEST delivery claim sync failure")
        return original(fd)
    monkeypatch.setattr(m.os,"fsync",sync)
    with pytest.raises(m.DeliveryError):run(job)
    assert (job["prepared"]/m.CLAIM).exists()
    assert not (job["output"]/"personalized.img").exists()
    monkeypatch.setattr(m.os,"fsync",original)
    job["output"]=job["output"].parent/"retry-after-sync-failure"
    with pytest.raises(m.DeliveryError):run(job)
    assert not (job["output"]/"personalized.img").exists()


def test_staged_receipt_recheck_failure_does_not_publish_success(job):
    def change(name):
        if name=="receipt_staged":
            with job["image"].open("r+b") as f:f.seek(77);f.write(b"X")
    with pytest.raises(m.DeliveryError):run(job,fault=change)
    assert (job["output"]/".delivery-receipt.new").exists()
    assert not (job["output"]/"private-delivery-receipt.json").exists()


def test_default_authenticator_rejects_unsigned_TEST_source_before_private_open(job,monkeypatch):
    original=m.prep.directory;opened=[]
    def observe(path,**kwargs):
        opened.append(Path(path));return original(path,**kwargs)
    monkeypatch.setattr(m.prep,"directory",observe)
    with pytest.raises(m.DeliveryError):m.rehearse(**job)
    assert job["prepared"] not in opened and job["package"] not in opened
    no_delivery(job)


def test_ancestor_rename_cannot_redirect_output_or_touch_sentinel(job):
    original=job["output"].parent;held=original.with_name("held-output-parent")
    def swap(name):
        if name!="claimed":return
        original.rename(held);original.mkdir(mode=0o700)
        impostor=original/job["output"].name;impostor.mkdir(mode=0o700)
        write(impostor/"sentinel",b"TEST SENTINEL")
    with pytest.raises(m.DeliveryError):run(job,fault=swap)
    assert (job["output"]/"sentinel").read_bytes()==b"TEST SENTINEL"
    assert not (job["output"]/"personalized.img").exists()
    assert not (held/job["output"].name/"personalized.img").exists()
    assert (held/job["output"].name/"delivery-failed.json").exists()


def test_source_inventory_drift_without_actual_source_mutation(job,monkeypatch):
    original=m._inventory;changed=False
    def observed():
        result=original()
        if changed:result[str(Path(m.__file__).resolve())]={"bytes":1,"sha256":"0"*64}
        return result
    monkeypatch.setattr(m,"_inventory",observed)
    def drift(name):
        nonlocal changed
        if name=="before_claim":changed=True
    with pytest.raises(m.DeliveryError):run(job,fault=drift)
    no_delivery(job)


def test_input_mutation_after_claim_retains_consumed_state(job):
    def fault(name):
        if name=="claimed":write(job["package"]/"keys/random-seed",b"TEST corrupted")
    with pytest.raises(m.DeliveryError):run(job,fault=fault)
    assert (job["prepared"]/m.CLAIM).exists()
    assert not (job["output"]/"personalized.img").exists()


def test_public_summary_has_no_private_material_hash_path_or_declaration(job,capsys):
    result=run(job);receipt=json.loads((job["output"]/"private-delivery-receipt.json").read_text())
    public=json.dumps(result).encode()
    for item in [SEED,BIRTH,SEED.hex().encode(),hashlib.sha256(SEED).hexdigest().encode(),
                 receipt["private_data"]["sha256"].encode(),
                 receipt["verification"]["private_personalized_sha256"].encode(),
                 str(job["output"]).encode(),TRANSACTION.encode(),b"TEST-ONLY-PUBLIC-DECLARATION"]:
        assert item not in public
    assert capsys.readouterr()==("","")


def test_wrong_platform_does_not_open_or_create_output(job,monkeypatch):
    monkeypatch.setattr(m.sys,"platform","win32")
    with pytest.raises(m.DeliveryError,match="requires Linux"):run(job)
    assert not job["output"].exists()
