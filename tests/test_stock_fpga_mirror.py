"""Execute S9 phase-1 FPGA mirror/readback on ordinary-file NAND adapters."""

import asyncio
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import stage1_builder as stage1
from dcent_toolbox.core import stock_installer as stock
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.uboot_env import build_install_env, build_uboot_env


MODEL = r'''
import binascii,json,os,pathlib,struct,sys
root=pathlib.Path(os.environ['CASE'])
mode,*args=sys.argv[1:]
with (root/'trace').open('a') as trace:trace.write(json.dumps([mode,*args])+'\n')
STOCK3_ROLES={
    'fsbl': ('/dev/mtd0', 0x000000, 0x080000, False),
    'uboot': ('/dev/mtd0', 0x080000, 0x280000, False),
    'fpga1': ('/dev/mtd0', 0x300000, 0x200000, False),
    'fpga2': ('/dev/mtd0', 0x500000, 0x200000, False),
    'env1': ('/dev/mtd0', 0x700000, 0x020000, True),
    'env2': ('/dev/mtd0', 0x720000, 0x020000, True),
    'fit': ('/dev/mtd2', 0x000000, 0x1600000, False),
}
def _validate_env(data):
    if len(data)!=0x20000 or data[4]==0xff:
        sys.exit(1)
    if (binascii.crc32(data[5:]) & 0xffffffff)!=struct.unpack('<I',data[:4])[0]:
        sys.exit(1)
    end=data.find(b'\x00\x00',5)
    if end<0 or b'\n' in data[5:end] or b'\r' in data[5:end]:
        sys.exit(1)
if mode=='bounded':
    command,slot,*rest=args
    if command=='check':
        assert slot in ('fpga1','fpga2')
        sys.exit(1 if os.environ.get('BAD_SLOT')==slot else 0)
    elif command=='write':
        assert slot in ('fpga1','fpga2')
        mode='write';args=['-p','-s','0x300000' if slot=='fpga1' else '0x500000','/dev/mtd0',*rest]
    elif command=='stock3-boot-check':
        assert slot in ('fsbl','uboot','fit','env1','env2')
        if os.environ.get('BAD_SLOT')==slot:
            sys.exit(1)
        device,off,limit,is_env=STOCK3_ROLES[slot]
        data=pathlib.Path(rest[0]).read_bytes()
        padded=((len(data)+2047)//2048)*2048
        if not data or padded>limit:
            sys.exit(1)
        if is_env:
            _validate_env(data)
        sys.exit(0)
    elif command=='stock3-boot-program':
        assert slot in ('fsbl','uboot','fit','env1','env2')
        device,off,limit,is_env=STOCK3_ROLES[slot]
        data=pathlib.Path(rest[0]).read_bytes()
        padded=((len(data)+2047)//2048)*2048
        if not data or padded>limit:
            sys.exit(1)
        if is_env:
            _validate_env(data)
        mode='write';args=['-p','-s',hex(off),device,rest[0]]
    elif command=='stock3-boot-verify':
        assert slot in STOCK3_ROLES
        device,off,limit,is_env=STOCK3_ROLES[slot]
        data=pathlib.Path(rest[0]).read_bytes()
        if is_env:
            _validate_env(data)
        destination=root/device.rsplit('/',1)[1]
        with destination.open('rb') as source:
            source.seek(off);actual=source.read(len(data))
        if actual!=data:
            sys.exit(1)
        sys.exit(0)
    else:
        raise AssertionError(f'unexpected helper command: {command}')
device=args[-1] if mode=='read' else next(a for a in args if a.startswith('/dev/mtd'))
assert device in ('/dev/mtd0','/dev/mtd2')
destination=root/device.rsplit('/',1)[1]
if mode=='erase':
    size=32*1024*1024 if device=='/dev/mtd0' else 80*1024*1024
    with destination.open('wb') as out:
        out.truncate(size)
elif mode=='write':
    off=int(args[args.index('-s')+1],0) if '-s' in args else 0
    data=pathlib.Path(args[-1]).read_bytes()
    if os.environ.get('CORRUPT_SECOND')=='1' and off==0x500000:data=bytes([data[0]^1])+data[1:]
    with destination.open('r+b') as out:out.seek(off);out.write(data)
elif mode=='read':
    offset=int(args[args.index('-s')+1],0)
    count=int(args[args.index('-l')+1],0)
    with destination.open('rb') as source:source.seek(offset);data=source.read(count)
    pathlib.Path(args[args.index('-f')+1]).write_bytes(data)
'''


def run_phase1(tmp_path, *, size=None, corrupt_second=False, bad_slot=''):
    env_bin = build_uboot_env(
        {"firmware": "1", "ethaddr": "02:00:00:00:00:01"},
        header_size=5,
        flags_byte=b"\x01",
    )
    files = {"boot.bin": b"source FSBL fixture", "u-boot.img": b"source U-Boot fixture",
             "system.bit.gz": gzip.compress(b"source-authored fabric fixture", mtime=0),
             "fit.itb": b"source FIT fixture", "uboot_env.bin": env_bin}
    if size is not None:
        files["system.bit.gz"] = files["system.bit.gz"].ljust(size, b"\0") if size else b""
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    (tmp_path / "nand-model.py").write_text(MODEL)
    helper=tmp_path/'s9-nand-window'
    helper.write_text('#!/bin/sh\nexec "$PYTHON" "$CASE/nand-model.py" bounded "$@"\n')
    helper.chmod(0o755)
    body = stage1._STOCK_PHASE1_BODY.replace("{boot_sha256_checks}", "")
    # Only the temporary readback pathname is redirected. Production extent
    # checks, writes, readback calls and SHA comparisons run unchanged.
    body = body.replace("/tmp/dcent_stock_phase1_readback_", str(tmp_path / "readback_"))
    adapter = r'''
set -eu
stage() { :; }
progress() { :; }
error() { printf '%s\n' "$*" >&2; exit 1; }
flash_erase() { "$PYTHON" "$CASE/nand-model.py" erase "$@"; }
nandwrite() { "$PYTHON" "$CASE/nand-model.py" write "$@"; }
nanddump() { "$PYTHON" "$CASE/nand-model.py" read "$@"; }
'''
    result = subprocess.run(["sh", "-c", adapter + body], env=os.environ | {
        "CASE": str(tmp_path), "STAGING": str(tmp_path), "PYTHON": sys.executable,
        "CORRUPT_SECOND": "1" if corrupt_second else "0",
        "BAD_SLOT": bad_slot,
    }, capture_output=True, text=True, timeout=20)
    return result, files


def test_phase1_writes_and_readback_verifies_both_fpga_slots(tmp_path):
    result, files = run_phase1(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    flash = (tmp_path / "mtd0").read_bytes()
    payload = files["system.bit.gz"]
    assert flash[0x300000:0x300000 + len(payload)] == payload
    assert flash[0x500000:0x500000 + len(payload)] == payload
    assert flash[0x700000:0x700000 + len(files["uboot_env.bin"])] == files["uboot_env.bin"]
    assert "label=system-bit-gz-slot2" in result.stdout
    assert f"label=system-bit-gz-slot2 bytes={len(payload)} sha256={hashlib.sha256(payload).hexdigest()}" in result.stdout
    assert "device=/dev/mtd0 offset=0x500000" in result.stdout


@pytest.mark.parametrize("size", [0, 2 * 1024 * 1024 + 1])
def test_bad_gzip_extent_refuses_before_any_erase_or_write(tmp_path, size):
    result, _ = run_phase1(tmp_path, size=size)
    assert result.returncode != 0
    assert "2 MiB" in result.stderr
    assert not (tmp_path / "trace").exists()
    assert not (tmp_path / "mtd0").exists()


def test_second_fpga_readback_corruption_is_not_accepted(tmp_path):
    result, _ = run_phase1(tmp_path, corrupt_second=True)
    assert result.returncode != 0
    assert "system-bit-gz-slot2 readback mismatch" in result.stderr
    assert "label=system-bit-gz-slot2" not in result.stdout


@pytest.mark.parametrize('slot',['fpga1','fpga2'])
def test_unreadable_or_insufficient_physical_window_refuses_before_boot_erase(tmp_path,slot):
    result,_=run_phase1(tmp_path,bad_slot=slot)
    assert result.returncode!=0
    assert 'physical capacity failed before erase' in result.stderr
    assert not (tmp_path/'mtd0').exists()
    assert not (tmp_path/'mtd2').exists()


def test_full_partition_gzip_does_not_overlap_the_environment(tmp_path):
    result, files = run_phase1(tmp_path, size=2 * 1024 * 1024)
    assert result.returncode == 0, result.stdout + result.stderr
    flash = (tmp_path / "mtd0").read_bytes()
    assert flash[0x500000:0x700000] == files["system.bit.gz"]
    assert flash[0x700000:0x700000 + len(files["uboot_env.bin"])] == files["uboot_env.bin"]


def test_stock_caller_binds_actual_donor_fit_and_refuses_foreign_rescue_before_flash(monkeypatch):
    donor_fit = b"source-authored donor FIT binding fixture"
    donor = SimpleNamespace(firmware={"boot.bin": b"boot", "u-boot.img": b"uboot",
        "system.bit.gz": gzip.compress(b"fabric", mtime=0), "fit.itb": donor_fit})
    monkeypatch.setattr(stock, "resolve_package_path", lambda *a, **k: Path("fixture.tar.gz"))
    monkeypatch.setattr(stock, "_extract_package", lambda p: donor)
    calls = []

    def build_final(**kwargs):
        calls.append(kwargs)
        return build_install_env(**kwargs)

    monkeypatch.setattr(stock, "build_install_env", build_final)
    monkeypatch.setattr(stock, "resolve_s9_nand_tool", lambda *a: b'source-authored helper transport adapter')
    class Session:
        def __init__(self):
            self.uploads=[]
            self.closed=False
        async def upload_bytes(self, data, path, **kwargs):
            self.uploads.append(path)
        async def exec_command(self, command, **kwargs):
            if "dcent_validate.sh" in command:
                return 0, ("CTRL_BD=XILINX\nMTD_HASH=8bc020c6db888c7e8062fbbd4a6fb2a6\n"
                           "MODEL=Antminer S9\nMAC=02:00:00:00:00:01\nMTD_COUNT=3\nDATA_FREE_KB=204800\n")
            raise AssertionError('foreign rescue must refuse before any writer or reboot')
        async def exec_streaming(self, *a, **k):
            raise AssertionError('foreign rescue reached a writer')
        def close(self):
            self.closed=True

    session=Session()
    async def connect(*a, **k): return session
    monkeypatch.setattr(stock, "_connect_with_creds", connect)
    package = InstallPackage(rootfs=b"rootfs", kernel=b"DCENT kernel differs from recovery FIT",
                             manifest=PackageManifest(version="fixture", model="S9"))
    result = asyncio.run(stock.install_stock_to_dcentos("10.0.0.9", "", package))
    # The old donor-binding test's tiny synthetic FIT has no recovery
    # authority. Its actual bytes must reach the final-env builder, and the
    # strict fresh recovery author must refuse before payload upload or flash.
    assert not result.success
    assert 'fresh install requires the exact admitted phase-1 recovery FIT size/digest' in result.error
    assert session.uploads==['/tmp/dcent_validate.sh'] and session.closed
    assert len(calls) == 1
    assert calls[0]["recovery_fit_size"] == len(donor_fit)
    assert calls[0]["recovery_fit_sha256"] == hashlib.sha256(donor_fit).hexdigest()
