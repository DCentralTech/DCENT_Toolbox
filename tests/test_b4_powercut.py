"""Interrupt the emitted S21 writer against an ordinary backing file.

The separate reader reports persisted bytes. This model has no boot selector.
"""
import asyncio
import hashlib
import json
import shlex
import subprocess
import sys

import pytest
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb

from .test_amlogic_window_geometry import SIX, SIX_MTD_ROWS, ERASE_BYTES, run_shell

START = int(fb.AMLOGIC_ROOTFS_OFFSET_HEX, 16)
WINDOW = fb.AMLOGIC_ROOTFS_WINDOW_BYTES
SIZE = SIX_MTD_ROWS[5][1]
PAGE = 2048
OLD = b"old!" * 1024
NEW = b"new!" * 1024
FRESH = """
import hashlib, json, sys
p, start, length = sys.argv[1:]
start, length = int(start), int(length)
with open(p, "rb") as f:
    print(json.dumps([hashlib.sha256(region).hexdigest() for region in
                      (f.read(start), f.read(length), f.read())]))
"""


def observe(path):
    return json.loads(subprocess.check_output(
        [sys.executable, "-I", "-c", FRESH, str(path), str(START), str(WINDOW)], text=True))


@pytest.mark.parametrize("cut", ["before-erase", "during-erase", "after-erase",
                                 "during-program", "after-program", "complete"])
def test_s21_file_backed_writer_cut(monkeypatch, tmp_path, cut):
    backing = tmp_path / "system.regular"
    staged = tmp_path / "staged"
    image = tmp_path / "candidate"
    image.write_bytes(NEW)
    empty = tmp_path / "empty"
    empty.touch()
    with backing.open("wb") as medium:
        medium.truncate(SIZE)
        medium.seek(START - 1)
        medium.write(b"L" + OLD)
        medium.seek(START + WINDOW)
        medium.write(b"R")
    before = observe(backing)
    uploaded = []
    outcomes = []

    async def upload(_ip, _user, _password, source, remote, **_kwargs):
        staged.write_bytes(source.read_bytes())
        uploaded.append(remote)
        return True

    async def command(_ip, _user, _password, script, **_kwargs):
        if script.startswith("df -Pk /tmp"):
            return "Filesystem 1K-blocks Used Available Use% Mounted on\n/tmp 95232 16384 78848 17% /tmp\n"
        assert len(uploaded) == 1 and "flash_erase" in script
        medium = shlex.quote(str(backing))
        script = script.replace("[ -c /dev/mtd5 ]", f"[ -f {medium} ]")
        script = script.replace("/dev/mtd5", medium).replace(uploaded[0], shlex.quote(str(staged)))
        erase_count = ERASE_BYTES if cut == "during-erase" else WINDOW
        eraser = ("import os,sys; f=open(sys.argv[1],'r+b'); f.seek(int(sys.argv[2])); "
                  "f.write(b'\\xff'*int(sys.argv[3])); f.flush(); os.fsync(f.fileno()); f.close()")
        writer = ("import os,sys; d=open(sys.argv[1],'rb').read()[:int(sys.argv[4])]; "
                  "f=open(sys.argv[2],'r+b'); f.seek(int(sys.argv[3])); "
                  "f.write(d); f.flush(); os.fsync(f.fileno()); f.close()")
        fixture = f"""
flash_erase() {{
    [ "$1" = {medium} ] && [ "$2" = {fb.AMLOGIC_ROOTFS_OFFSET_HEX} ] && [ "$3" = {WINDOW // ERASE_BYTES} ] || return 19
    [ {cut} != before-erase ] || kill -KILL "$$"
    {shlex.quote(sys.executable)} -I -c {shlex.quote(eraser)} {medium} {START} {erase_count} || return 20
    case {cut} in during-erase|after-erase) kill -KILL "$$";; esac
}}
nandwrite() {{
    [ "$1" = "-p" ] && [ "$2" = "-s" ] && [ "$3" = {fb.AMLOGIC_ROOTFS_OFFSET_HEX} ] && [ "$4" = {medium} ] && [ "$5" = {shlex.quote(str(staged))} ] || return 23
    if [ {cut} = during-program ]; then
        {shlex.quote(sys.executable)} -I -c {shlex.quote(writer)} "$5" "$4" {START} {PAGE} || return 21
        kill -KILL "$$"
        return 0
    fi
    {shlex.quote(sys.executable)} -I -c {shlex.quote(writer)} "$5" "$4" {START} {len(NEW)} || return 22
    [ {cut} != after-program ] || kill -KILL "$$"
}}
"""
        outcome = run_shell(fixture + script, SIX)
        outcomes.append(outcome.returncode)
        return outcome.stdout

    monkeypatch.setattr(fb, "ssh_upload", upload)
    monkeypatch.setattr(fb, "ssh_command", command)
    ok = asyncio.run(fb._flash_amlogic_window(
        Miner(ip="192.0.2.4", model="Antminer S21"), "", "", image, len(NEW),
        hashlib.sha256(NEW).hexdigest(), tmp_path / fb.AMLOGIC_WINDOW_PENDING))
    assert outcomes == ([0] if cut == "complete" else [-9])
    assert ok is (cut == "complete")
    prefix, window, suffix = observe(backing)
    assert (prefix, suffix) == (before[0], before[2])
    if cut == "before-erase":
        expected = OLD + bytes(WINDOW - len(OLD))
    elif cut == "during-erase":
        expected = bytes([255]) * ERASE_BYTES + bytes(WINDOW - ERASE_BYTES)
    else:
        programmed = {"after-erase": b"", "during-program": NEW[:PAGE],
                      "after-program": NEW, "complete": NEW}[cut]
        expected = programmed + bytes([255]) * (WINDOW - len(programmed))
    assert window == hashlib.sha256(expected).hexdigest()
    print(json.dumps({"cut": cut, "writer_rc": outcomes[0], "completed": ok,
                      "prefix": prefix, "window": window, "suffix": suffix,
                      "restart": "unobserved"}))
