import gzip
import hashlib
import json
from pathlib import Path
import stat

import pytest

from dcent_toolbox.core import am3_bb_recovery_ramdisk as ramdisk

ROOT = Path(__file__).resolve().parents[3]


def newc(members):
    output = bytearray()
    for number, (name, mode, data) in enumerate([*members, ("TRAILER!!!", 0, b"")]):
        name_bytes = name.encode()+b"\0"
        fields = [number+1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0]
        output.extend(b"070701"+b"".join(f"{field:08x}".encode() for field in fields)+name_bytes)
        output.extend(bytes((-len(output)) % 4))
        output.extend(data)
        output.extend(bytes((-len(output)) % 4))
    return gzip.compress(output, mtime=0)


def runtime_members():
    files = {
        "init": (ROOT/"projects/dcentos/scripts/first_install/am3_bb_recovery_init").read_bytes(),
        "usr/bin/dcent-bb-recovery-service": b"#!/usr/bin/python3 -I\nfrom dcent_toolbox.core.am3_bb_recovery_service import main\nraise SystemExit(main())\n",
        "usr/lib/python3.13/site-packages/dcent_toolbox/core/am3_bb_recovery_service.py":
            (ROOT/"projects/dcent-toolbox/src/dcent_toolbox/core/am3_bb_recovery_service.py").read_bytes(),
        ramdisk.HELPER: b"helper bytes are a declared non-executable test fixture",
    }
    manifest = {"schema": ramdisk.PROFILE, "automatic_installation": False,
                "files": {"/"+name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
    files.update({"etc/inittab": ramdisk.INITTAB, "etc/dcentos/board_target": b"am3-bb-s19jpro\n",
                  ramdisk.METADATA: json.dumps(manifest).encode()})
    return [(name, stat.S_IFREG | 0o755, data) for name, data in files.items()]


def test_reviewed_startup_and_pinned_helper_are_admitted_without_extraction():
    members = runtime_members()
    helper = next(data for name, _mode, data in members if name == ramdisk.HELPER)
    result = ramdisk.inspect_runtime(newc(members), expected_helper_sha256=hashlib.sha256(helper).hexdigest())
    assert result["reviewed_startup"] is True
    assert result["automatic_installation"] is False


@pytest.mark.parametrize("name,data", [("init", b"#!/bin/sh\nflash_erase /dev/mtd5 0 0\n"),
                                       ("etc/inittab", b"::sysinit:/etc/init.d/rcS\n"),
                                       ("etc/dcentos/board_target", b"generic-bb\n")])
def test_autoflash_init_stock_inittab_and_wrong_board_are_refused(name, data):
    members = [(path, mode, data if path == name else body) for path, mode, body in runtime_members()]
    with pytest.raises(ValueError):
        ramdisk.inspect_runtime(newc(members))


def test_hidden_path_alias_and_duplicate_entry_cannot_replace_checked_init():
    for name in ("./init", "etc/./inittab", "../init"):
        with pytest.raises(ValueError, match="duplicate or unsafe"):
            ramdisk.inspect_runtime(newc(runtime_members()+[(name, stat.S_IFREG | 0o755, b"evil")]))


def test_declared_file_symlink_and_world_writable_custody_refuse():
    for mode in (stat.S_IFLNK | 0o777, stat.S_IFREG | 0o777):
        members = [(path, mode if path == "init" else original, data) for path, original, data in runtime_members()]
        with pytest.raises(ValueError, match="custody"):
            ramdisk.inspect_runtime(newc(members))


def test_stream_crc_concatenation_and_decompression_bound_refuse(monkeypatch):
    good = newc(runtime_members())
    corrupt = bytearray(good); corrupt[-8] ^= 1
    for data in (good+gzip.compress(bytes(10)), bytes(corrupt), good[:-6]):
        with pytest.raises(ValueError):
            ramdisk.inspect_runtime(data)
    monkeypatch.setattr(ramdisk, "LIMIT", 128)
    with pytest.raises(ValueError, match="RAM footprint"):
        ramdisk.GzipReader(gzip.compress(bytes(129))).read(130)


def test_other_signed_helper_cannot_match_recovery_runtime():
    with pytest.raises(ValueError, match="signed transition helper"):
        ramdisk.inspect_runtime(newc(runtime_members()), expected_helper_sha256="0"*64)


def test_duplicate_metadata_cannot_hide_automatic_installation():
    members = []
    for path, mode, data in runtime_members():
        if path == ramdisk.METADATA:
            data = b'{"automatic_installation": true,'+data[1:]
        members.append((path, mode, data))
    with pytest.raises(ValueError, match="metadata"):
        ramdisk.inspect_runtime(newc(members))
