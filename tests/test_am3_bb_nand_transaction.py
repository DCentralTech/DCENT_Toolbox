# SPDX-License-Identifier: GPL-3.0-only
"""Signed boot recipe and original-source transaction fault injection.

All NAND is ordinary temporary files. Fixture boot components are independent
format vectors, not a bootable release or physical recovery witness.
"""
import contextlib
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tarfile
import tempfile
import uuid
import zipfile
import zlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import am3_bb_nand_transaction as tx
from dcent_toolbox.core.am3_bb_bootenv import parse_environment
from dcent_toolbox.core import am3_bb_nand_first_install as capsule_contract

MODEL = "BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0"
COMPATIBLE = ["ti,am335x-bone-black", "ti,am33xx"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def environment():
    body = (b"ethaddr=02:00:00:00:00:79\0serial#=BB-79\0bootcmd=run original\0"
            b"bootargs=console=ttyO0,115200n8 root=/dev/ram0 rw\0\0").ljust(tx.ERASE-4, b"\0")
    return struct.pack("<I", zlib.crc32(body)) + body


def uimage(payload, kind):
    load = 0x80008000 if kind == 2 else 0
    header = struct.pack(">7I4B32s", 0x27051956, 0, 1, len(payload), load, load,
                         zlib.crc32(payload), 5, 2, kind, 0 if kind == 2 else 1, b"BB fixture")
    return header[:4]+struct.pack(">I", zlib.crc32(header))+header[8:]+payload


def bootloader():
    payload = b"independent bootloader fixture; not a held release"
    header = struct.pack(">7I4B32s", 0x27051956, 0, 1, len(payload), 0x80800000, 0,
                         zlib.crc32(payload), 17, 2, 5, 0, b"U-Boot fixture")
    return header[:4]+struct.pack(">I", zlib.crc32(header))+header[8:]+payload


def dtb():
    names = b"model\0compatible\0"
    structure = struct.pack(">I", 1) + bytes(4)
    for name_offset, value in ((0, MODEL.encode()+b"\0"),
                               (6, b"\0".join(v.encode() for v in COMPATIBLE)+b"\0")):
        structure += struct.pack(">III", 3, len(value), name_offset)
        structure += value.ljust((len(value)+3)//4*4, b"\0")
    structure += struct.pack(">II", 2, 9)
    total = 56+len(structure)+len(names)
    return struct.pack(">10I", 0xd00dfeed, total, 56, 56+len(structure), 40,
                       17, 16, 0, len(names), len(structure))+bytes(16)+structure+names


@pytest.fixture
def signing_key(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    public = tmp_path/"release.pub"
    public.write_text(key.public_key().public_bytes(serialization.Encoding.Raw,
                      serialization.PublicFormat.Raw).hex())
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    # Fixture trust is local to the test process, like the temporary release
    # key. Production admits only the two independently decoded held images.
    monkeypatch.setattr(tx, "KNOWN_BOOTLOADER_IMAGES", frozenset({digest(bootloader())}))
    return key


def build_capsule(path, key, *, plan_changes=None, payload_changes=None, sign=True):
    old = parse_environment(environment()).values()
    plan = {"schema": tx.BOOT_PLAN_SCHEMA, "source_layout": capsule_contract.SOURCE_STOCK_BBCTRL,
            "bootloader_sha256": digest(bootloader().ljust(tx.SIZES[4], b"\xff")),
            "bootloader_image_sha256": digest(bootloader()),
            "source_bootcmd_sha256": digest(old["bootcmd"].encode()),
            "source_bootargs_sha256": digest(old["bootargs"].encode()),
            "model": MODEL, "compatible": COMPATIBLE, "console": "ttyO0",
            "sd_recovery_files": {name: digest(b"independent recovery file fixture "+name.encode())
                                  for name in tx.RECOVERY_FILES}}
    plan.update(plan_changes or {})
    files = {"transition/stage1.sh": b"#!/bin/sh\nexit 99\n",
             "payload/uImage": uimage(b"ARM kernel format fixture", 2),
             "payload/devicetree.dtb": dtb(),
             "payload/uramdisk.image.gz": uimage(gzip.compress(b"newc fixture", mtime=0), 3)}
    files.update(payload_changes or {})
    manifest = {"schema": capsule_contract.CAPSULE_SCHEMA,
                "package_type": capsule_contract.CAPSULE_PACKAGE_TYPE,
                "version": "test", "board_target": capsule_contract.BB_NAND_TARGET,
                "accepted_source_layouts": [capsule_contract.SOURCE_STOCK_BBCTRL],
                "transition_mechanism": capsule_contract.MECHANISM_NVDATA_KERNEL_WINDOW,
                "post_install_artifact": "bb-fixture-only", "migration_scope": "preserve-original-unit-backup",
                "checksums": {name: digest(data) for name, data in files.items()}, "bb_boot_plan": plan}
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    files["manifest.json"] = manifest_bytes
    if sign:
        files["MANIFEST.sig"] = key.sign(manifest_bytes)
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


class PowerLoss(BaseException):
    """Process death that cannot execute an exception rollback handler."""


class FileNand:
    def __init__(self, directory):
        self.directory = directory
        directory.mkdir()
        self.unit = {"board_target": tx.BB_NAND_TARGET, "mac": "02:00:00:00:00:79",
                     "boot_id": str(uuid.uuid4()), "model": MODEL,
                     "compatible": COMPATIBLE, "helper_sha256": "1"*64}
        self.writes = []
        self.locked = False
        self.fault = ""
        self.failed = False
        for part, size in enumerate(tx.SIZES):
            with (directory/f"mtd{part}").open("wb") as handle:
                handle.truncate(size)
        (directory/"mtd5").write_bytes(environment())
        (directory/"mtd4").write_bytes(bootloader().ljust(tx.SIZES[4], b"\xff"))
        self.initial = {part: tx._file_sha(directory/f"mtd{part}") for part in range(12)}

    def identity(self):
        return dict(self.unit)

    @contextlib.contextmanager
    def lock(self):
        assert not self.locked
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def require_external_storage(self, path):
        assert path.is_dir()

    def verify_recovery(self, plan):
        assert set(plan["sd_recovery_files"]) == set(tx.RECOVERY_FILES)

    def capture(self, part, destination):
        assert self.locked
        if destination.exists():
            raise FileExistsError(destination)
        shutil.copyfile(self.directory/f"mtd{part}", destination)

    def capture_reserved(self, part, destination):
        assert self.locked and destination.stat().st_size == tx.SIZES[part]
        with destination.open("r+b") as target, (self.directory/f"mtd{part}").open("rb") as source:
            shutil.copyfileobj(source, target)
            target.flush()
            os.fsync(target.fileno())

    def replace(self, part, before, after):
        assert self.locked and part in (5, 11)
        current = self.directory/f"mtd{part}"
        assert tx._file_sha(before) == tx._file_sha(current)
        self.writes.append(part)
        should_fail = self.fault in (f"write-{part}", f"power-{part}", f"lie-{part}") and not self.failed
        if self.fault == "restore-fails" and len(self.writes) >= 2:
            raise OSError("restore unavailable")
        if self.fault == "restore-fails" and len(self.writes) == 1:
            should_fail = True
        with current.open("wb") as target, after.open("rb") as source:
            shutil.copyfileobj(source, target)
            remaining = tx.SIZES[part]-target.tell()
            while remaining:
                chunk = min(remaining, 1024*1024)
                target.write(b"\xff"*chunk)
                remaining -= chunk
        if should_fail:
            self.failed = True
            # Model a torn/nonverified destination after the operation began.
            with current.open("r+b") as target:
                target.write(b"BROKEN")
            if self.fault.startswith("power-"):
                raise PowerLoss()
            if not self.fault.startswith("lie-"):
                raise OSError("injected NAND write failure")

    def assert_original(self):
        assert all(tx._file_sha(self.directory/f"mtd{part}") == self.initial[part] for part in range(12))


def prepared_fixture(tmp_path, key):
    adapter = FileNand(tmp_path/"nand")
    capsule = build_capsule(tmp_path/"capsule.tar.gz", key)
    directory = tmp_path/"transaction"
    prepared = tx.prepare_transaction(capsule, directory, adapter)
    return adapter, directory, prepared


def execute(adapter, directory, prepared, *, restore=False, token=None, nonce=None):
    nonce = nonce or str(uuid.uuid4())
    token = token or tx.confirmation_token(prepared["prepared_sha256"], adapter.identity(),
                                         "restore" if restore else "install", nonce)
    return tx.execute_transaction(directory, adapter, token=token, nonce=nonce, restore=restore)


def test_signed_boot_recipe_generates_only_fixed_loads_and_bootm(tmp_path, signing_key):
    capsule = build_capsule(tmp_path/"capsule.tar.gz", signing_key)
    bundle = tx.load_boot_capsule(capsule)
    assert bundle["bootcmd"].startswith("gpio set 53; i2c mw 0x24 1 0x3e; if mmc dev 0 && mmc rescan && fatload mmc 0:1 ")
    assert all(name in bundle["bootcmd"] for name in tx.RECOVERY_FILES)
    assert "run " not in bundle["bootcmd"] and "uEnv" not in bundle["bootcmd"]
    assert bundle["bootcmd"].endswith("nand read 0x80200000 0x2000000 0x800000 && "
        "nand read 0x80f80000 0x2800000 0x20000 && "
        "nand read 0x81000000 0x2820000 0x20000 && bootm 0x80200000 0x81000000 0x80f80000")
    assert bundle["nvdata"][:4] == bytes.fromhex("27051956")
    assert bundle["nvdata"][0x800000:0x800004] == bytes.fromhex("d00dfeed")
    assert bundle["nvdata"][0x820000:0x820004] == bytes.fromhex("27051956")
    assert tx.PRODUCTION_EXECUTION_READY is False


@pytest.mark.parametrize("plan_changes,payload_changes,sign", [
    ({}, {}, False), ({"shell": "erase everything"}, {}, True),
    ({"console": "ttyO0; reset"}, {}, True), ({"bootloader_sha256": "guessed"}, {}, True),
    ({"bootloader_image_sha256": "0"*64}, {}, True),
    ({"model": "other board"}, {}, True), ({"compatible": ["other,board"]}, {}, True),
    ({"source_layout": "luxos-bb-nvdata-rootfs"}, {}, True),
    ({"sd_recovery_files": {}}, {}, True),
    ({}, {"payload/uImage": b"garbage"}, True),
    ({}, {"payload/devicetree.dtb": b"garbage"}, True),
    ({}, {"payload/uramdisk.image.gz": uimage(b"not gzip", 3)}, True),
    ({}, {"payload/uImage": uimage(b"x"*0x800000, 2)}, True),
])
def test_signature_and_structured_boot_contract_refuse_invalid_input(tmp_path, signing_key, plan_changes, payload_changes, sign):
    path = build_capsule(tmp_path/"bad.tar.gz", signing_key, plan_changes=plan_changes,
                         payload_changes=payload_changes, sign=sign)
    with pytest.raises(ValueError):
        tx.load_boot_capsule(path)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_prepare_write_commit_restore_keeps_every_original_partition(tmp_path, signing_key):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    assert adapter.writes == []
    result = execute(adapter, directory, prepared)
    assert result == {"state": "write_verified_boot_pending", "reboot_performed": False}
    assert adapter.writes == [11,5]
    after = parse_environment((adapter.directory/"mtd5").read_bytes()).values()
    assert after["serial#"] == "BB-79"
    assert after["ethaddr"] == adapter.unit["mac"]
    result = execute(adapter, directory, prepared, restore=True)
    assert result["state"] == "original_source_restored_boot_pending"
    assert adapter.writes == [11,5,11,5]
    adapter.assert_original()
    assert not result["reboot_performed"]
    assert all((directory/f"mtd{part}.before").exists() for part in range(12))


@pytest.mark.parametrize("fault", ["write-11", "write-5", "lie-11", "lie-5"])
@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_failed_or_lying_writer_restores_nvdata_before_environment(tmp_path, signing_key, fault):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    adapter.fault = fault
    result = execute(adapter, directory, prepared)
    assert result["state"] == "original_source_restored_boot_pending"
    assert result["error"]
    adapter.assert_original()
    if "5" in fault:
        assert adapter.writes == [11,5,11,5]
    else:
        assert adapter.writes == [11,11]


@pytest.mark.parametrize("fault", ["power-11", "power-5"])
@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_process_loss_requires_explicit_restore_on_fresh_recovery_boot(tmp_path, signing_key, fault):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    adapter.fault = fault
    with pytest.raises(PowerLoss):
        execute(adapter, directory, prepared)
    assert tx._history(directory)[-1]["state"] in ("mtd11_write_started", "mtd5_write_started")
    with pytest.raises(ValueError, match="fresh prepared"):
        execute(adapter, directory, prepared)
    adapter.unit["boot_id"] = str(uuid.uuid4())
    result = execute(adapter, directory, prepared, restore=True)
    assert result["state"] == "original_source_restored_boot_pending"
    adapter.assert_original()


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_failed_rollback_retains_backups_and_reports_recovery_required(tmp_path, signing_key):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    adapter.fault = "restore-fails"
    result = execute(adapter, directory, prepared)
    assert result["state"] == "recovery_required"
    assert result["recovery_error"]
    assert tx._history(directory)[-1]["state"] == "recovery_required"
    adapter.fault = ""
    result = execute(adapter, directory, prepared, restore=True)
    assert result["state"] == "original_source_restored_boot_pending"
    adapter.assert_original()


@pytest.mark.parametrize("rollback_fails", [False, True])
@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_publication_enospc_after_torn_write_does_not_prevent_recovery(tmp_path, signing_key, monkeypatch, rollback_fails):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    adapter.fault = "restore-fails" if rollback_fails else "write-5"
    original_link = tx.os.link
    failed_publications = []
    def no_space_after_nand_failure(source, destination):
        # Exercise the real journal serialization/reserved-inode publication,
        # not a stubbed _event. Every publication after torn NAND fails.
        if adapter.failed and Path(destination).name.startswith("event-"):
            failed_publications.append(Path(destination).name)
            raise OSError(errno.ENOSPC, "injected full journal directory")
        return original_link(source, destination)
    monkeypatch.setattr(tx.os, "link", no_space_after_nand_failure)
    result = execute(adapter, directory, prepared)
    assert failed_publications and result["journal_durable"] is False
    assert result["journal_errors"]
    if rollback_fails:
        assert result["state"] == "recovery_required" and result["recovery_error"]
        assert adapter.writes == [11, 11]
    else:
        assert result["state"] == "original_source_restored_boot_pending"
        assert adapter.writes == [11, 5, 11, 5]
        adapter.assert_original()
    assert len(list(directory.glob(".scratch-mtd*"))) == 12
    assert not list(directory.glob("verify-*")) and not list(directory.glob("restore-*.current"))


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_workspace_allocation_failure_prevents_first_erase(tmp_path, signing_key, monkeypatch):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    original_reserve = tx._reserve_file
    def exhausted(path, size):
        if path.name == ".scratch-mtd11":
            raise OSError(errno.ENOSPC, "insufficient allocated scratch")
        original_reserve(path, size)
    monkeypatch.setattr(tx, "_reserve_file", exhausted)
    with pytest.raises(OSError, match="scratch"):
        execute(adapter, directory, prepared)
    assert adapter.writes == []
    adapter.assert_original()


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_scratch_inodes_and_extents_are_reused_after_power_loss(tmp_path, signing_key):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    adapter.fault = "power-5"
    with pytest.raises(PowerLoss):
        execute(adapter, directory, prepared)
    files = {path.name: (path.stat().st_ino, path.stat().st_size) for path in directory.glob(".scratch-mtd*")}
    assert len(files) == 12 and sum(size for _inode, size in files.values()) == sum(tx.SIZES)
    assert execute(adapter, directory, prepared, restore=True)["state"] == "original_source_restored_boot_pending"
    assert files == {path.name: (path.stat().st_ino, path.stat().st_size) for path in directory.glob(".scratch-mtd*")}
    adapter.assert_original()


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_restore_is_bound_to_the_freshly_authorized_boot_between_phases(tmp_path, signing_key, monkeypatch):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    assert execute(adapter, directory, prepared)["state"] == "write_verified_boot_pending"
    adapter.unit["boot_id"] = str(uuid.uuid4())
    original_replace = adapter.replace
    def changed_boot_after_nvdata(part, before, after):
        original_replace(part, before, after)
        if part == 11:
            adapter.unit["boot_id"] = str(uuid.uuid4())
    monkeypatch.setattr(adapter, "replace", changed_boot_after_nvdata)
    result = execute(adapter, directory, prepared, restore=True)
    assert result["state"] == "recovery_required"
    assert "identity differs" in result["error"]
    assert adapter.writes == [11, 5, 11]


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_wrong_authority_unit_backup_and_repeated_install_are_refused(tmp_path, signing_key):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    with pytest.raises(ValueError, match="operator confirmation"):
        execute(adapter, directory, prepared, token="not authorized")
    adapter.unit["mac"] = "02:00:00:00:00:80"
    with pytest.raises(ValueError, match="identity differs"):
        execute(adapter, directory, prepared)
    adapter.unit["mac"] = "02:00:00:00:00:79"
    before = directory/"mtd5.before"
    original = before.read_bytes()
    before.write_bytes(bytes(tx.ERASE))
    with pytest.raises(ValueError, match="artifact changed"):
        execute(adapter, directory, prepared)
    before.write_bytes(original)
    assert adapter.writes == []
    assert execute(adapter, directory, prepared)["state"] == "write_verified_boot_pending"
    with pytest.raises(ValueError, match="fresh prepared"):
        execute(adapter, directory, prepared)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_changed_destination_after_preparation_is_not_overwritten(tmp_path, signing_key):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    with (adapter.directory/"mtd11").open("r+b") as handle:
        handle.write(b"new unrelated data")
    result = execute(adapter, directory, prepared)
    assert result["state"] == "refused_before_write"
    assert adapter.writes == []


def test_wrong_signed_source_bootloader_refuses_preparation_without_write(tmp_path, signing_key):
    adapter = FileNand(tmp_path/"nand")
    capsule = build_capsule(tmp_path/"capsule.tar.gz", signing_key,
                            plan_changes={"bootloader_sha256": "0"*64})
    with pytest.raises(ValueError, match="original bootloader"):
        tx.prepare_transaction(capsule, tmp_path/"transaction", adapter)
    assert adapter.writes == []


def test_journal_tamper_and_external_backup_requirement_refuse_write(tmp_path, signing_key, monkeypatch):
    adapter, directory, prepared = prepared_fixture(tmp_path, signing_key)
    (directory/"event-000000.json").write_text('{"state":"prepared","previous_sha256":"bad","detail":""}')
    with pytest.raises(ValueError, match="journal chain"):
        execute(adapter, directory, prepared)
    def absent(_path):
        raise tx.BbTransactionError("external backup unavailable")
    monkeypatch.setattr(adapter, "require_external_storage", absent)
    with pytest.raises(ValueError, match="external backup"):
        execute(adapter, directory, prepared)
    assert adapter.writes == []


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_concrete_adapter_uses_pinned_executable_and_structured_argv(tmp_path, monkeypatch):
    helper = tmp_path/"bb-helper"
    helper.write_bytes(b"fixture executable")
    helper.chmod(0o500)
    adapter = tx.LocalNandWindowAdapter.__new__(tx.LocalNandWindowAdapter)
    adapter.helper = helper
    adapter.helper_sha256 = digest(helper.read_bytes())
    calls = []
    def run(args, **kwargs):
        calls.append((args, kwargs))
        return type("Result", (), {"returncode": 0})()
    monkeypatch.setattr(tx.subprocess, "run", run)
    adapter.replace(11, Path("before with spaces"), Path("after; not shell"))
    assert calls[0][0] == [str(helper), "replace", "mtd11", "before with spaces", "after; not shell"]
    assert not calls[0][1].get("shell", False)
    helper.chmod(0o700)
    helper.write_bytes(b"changed executable")
    with pytest.raises(ValueError, match="pin differs"):
        adapter.replace(11, Path("before"), Path("after"))
    assert len(calls) == 1


def test_journal_publication_is_complete_and_never_replaces_existing_record(tmp_path, monkeypatch):
    destination = tmp_path/"event-000000.json"
    original_link = tx.os.link
    def failed_link(_source, _destination):
        raise OSError("publication interrupted")
    monkeypatch.setattr(tx.os, "link", failed_link)
    with pytest.raises(OSError, match="interrupted"):
        tx._create(destination, b"complete record")
    assert not destination.exists()
    monkeypatch.setattr(tx.os, "link", original_link)
    tx._create(destination, b"first complete record")
    with pytest.raises(FileExistsError):
        tx._create(destination, b"must not replace")
    assert destination.read_bytes() == b"first complete record"


def test_retained_original_bootloaders_and_stock_ramdisk_wrapper_are_admitted():
    root = Path(__file__).resolve().parents[3]
    stock = root/"research/firmware-archive/vnish-farm-2026-05-01/stock/x19/s19j/Antminer-S19j-Release-sd2nand-BBCtrl-20210622.zip"
    factory = root/"research/extractions/vnish-firmware/s19jpro-bb-nand/ramdisk/etc/factory/boot/u-boot.img"
    if not stock.exists() or not factory.exists():
        pytest.skip("held firmware corpus is not part of standalone exports")
    with zipfile.ZipFile(stock) as archive:
        bmu = archive.read("bin/update.bmu")
        size = struct.unpack_from(">I", bmu, 2048+12)[0]
        original = bmu[2048:2048+64+size]
        tx._check_bootloader(original.ljust(tx.SIZES[4], b"\xff"), digest(original))
        tx._legacy_image(archive.read("uImage"), 2)
        ramdisk = archive.read("update.image.gz")
        assert ramdisk[31] == 0 and ramdisk[64:66] == b"\x1f\x8b"
        tx._legacy_image(ramdisk, 3)
    original = factory.read_bytes()
    tx._check_bootloader(original.ljust(tx.SIZES[4], b"\xff"), digest(original))


def test_concrete_recovery_transport_checks_card_files_and_external_partition(tmp_path, monkeypatch):
    card = tmp_path/"card with spaces"
    backup = tmp_path/"durable backup"
    card.mkdir()
    backup.mkdir()
    payloads = (uimage(b"kernel fixture", 2), dtb(), uimage(gzip.compress(b"recovery fixture", mtime=0), 3))
    for name, data in zip(tx.RECOVERY_FILES, payloads):
        path = card/name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    plan = {"schema": "dcentos.am3-bb-legacy-nvdata-boot/v1", "model": MODEL, "compatible": COMPATIBLE,
            "sd_recovery_files": {name: digest(data) for name, data in zip(tx.RECOVERY_FILES, payloads)}}
    mounts = tmp_path/"mounts"
    card_mount = card.as_posix().replace(" ", "\\040")
    backup_mount = backup.as_posix().replace(" ", "\\040")
    mounts.write_text(f"/dev/mmcblk0p1 {card_mount} vfat ro 0 0\n/dev/mmcblk0p2 {backup_mount} ext4 rw 0 0\n")
    device_type = tmp_path/"type"
    device_type.write_text("SD\n")
    def mapped_path(value):
        return {"/proc/mounts": mounts, "/sys/class/block/mmcblk0/device/type": device_type}.get(str(value), Path(value))
    monkeypatch.setattr(tx, "Path", mapped_path)
    adapter = tx.LocalNandWindowAdapter.__new__(tx.LocalNandWindowAdapter)
    adapter.require_external_storage(backup)
    adapter.verify_recovery(plan)
    device_type.write_text("MMC\n")
    with pytest.raises(ValueError, match="not an SD"):
        adapter.verify_recovery(plan)
    device_type.write_text("SD\n")
    (card/tx.RECOVERY_FILES[2]).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="differs from signed"):
        adapter.verify_recovery(plan)
    mounts.write_text(f"/dev/mmcblk1p2 {backup_mount} ext4 rw 0 0\n")
    with pytest.raises(ValueError, match="partition 2"):
        adapter.require_external_storage(backup)


@pytest.mark.skipif(os.name != "posix" or not shutil.which("gcc"), reason="Linux C helper integration")
@pytest.mark.parametrize("journal_enospc", [False, True])
@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0,
    reason="root-only fixture: the BB NAND transaction workspace admission "
    "requires root-owned (uid 0, mode 077-masked) private workspace files by "
    "design (am3_bb_nand_transaction.py exact-allocated-workspace gate). "
    "Documented root-context baseline (root the project docs 2026-10-10; PROJECT_LOG "
    "baseline table): these suites pass under sudo and fail unprivileged for "
    "that reason alone. Full assertions run unchanged as root.",
)
def test_coordinator_executes_actual_c_helper_and_restores_after_env_fault(tmp_path, signing_key, monkeypatch, request, journal_enospc):
    source = Path(__file__).resolve().parents[2]/"dcentos/scripts/first_install/test_am3_bb_nand_shim.c"
    if not source.is_file():
        pytest.skip("monorepo firmware helper integration source absent")
    # The repository's cross-platform tmp_path fixture lives on the Windows
    # mount, whose modes are synthesized. Real helper custody/fsync is checked
    # on Linux ext4 scratch, independently of that fixture location.
    scratch = tempfile.TemporaryDirectory(prefix="dcent-bb-helper-integration-")
    request.addfinalizer(scratch.cleanup)
    tmp_path = Path(scratch.name)
    helper = tmp_path/"bb-fixture-helper"
    tx.subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                       str(source), "-o", str(helper)], capture_output=True, check=True)
    nand = FileNand(tmp_path/"nand")
    fixture = tmp_path/"syscall-root"
    for name in ("dev", "proc", "etc/dcentos", "sys/class/mtd"):
        (fixture/name).mkdir(parents=True, exist_ok=True)
    names = ("spl", "spl_backup1", "spl_backup2", "spl_backup3", "u-boot",
             "bootenv", "fdt", "kernel", "root", "config", "sig", "nvdata")
    rows = ["dev: size erasesize name\n"]
    for part, size in enumerate(tx.SIZES):
        os.link(nand.directory/f"mtd{part}", fixture/f"dev/mtd{part}")
        rows.append(f'mtd{part}: {size:08x} 00020000 "{names[part]}"\n')
        directory = fixture/f"sys/class/mtd/mtd{part}"
        directory.mkdir()
        (directory/"name").write_text(names[part]+"\n")
        (directory/"dev").write_text(f"90:{part*2}\n")
    (fixture/"proc/mtd").write_text("".join(rows))
    (fixture/"proc/mounts").write_text("rootfs / rootfs rw 0 0\n")
    (fixture/"etc/dcentos/board_target").write_text(tx.BB_NAND_TARGET+"\n")
    import importlib.util
    native_tests = source.parent.parent/"test_am3_bb_nand_window.py"
    spec = importlib.util.spec_from_file_location("bb_native_fixture", native_tests)
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    native.physical_sysfs_fixture(fixture)
    monkeypatch.setenv("BB_FIXTURE_ROOT", str(fixture))
    nand.unit["helper_sha256"] = tx._file_sha(helper)

    class RecoveryFixture(tx.LocalNandWindowAdapter):
        def identity(self):
            self._validate_helper()
            return nand.identity()

        def lock(self):
            return nand.lock()

        def require_external_storage(self, path):
            assert path.is_dir()

        def verify_recovery(self, plan):
            nand.verify_recovery(plan)

        def replace(self, part, before, after):
            # Inject exactly one C write failure during environment commit;
            # restoration then runs the same unmodified helper successfully.
            if part == 5 and not self.failed:
                self.failed = True
                monkeypatch.setenv("BB_FAULT", "write")
                try:
                    super().replace(part, before, after)
                finally:
                    monkeypatch.delenv("BB_FAULT", raising=False)
            else:
                super().replace(part, before, after)

    adapter = RecoveryFixture(helper, nand.unit["helper_sha256"])
    adapter.failed = False
    capsule = build_capsule(tmp_path/"capsule.tar.gz", signing_key)
    directory = tmp_path/"transaction"
    prepared = tx.prepare_transaction(capsule, directory, adapter)
    if journal_enospc:
        original_link = tx.os.link
        def no_journal_space(source, destination):
            if adapter.failed and Path(destination).name.startswith("event-"):
                raise OSError(errno.ENOSPC, "injected directory publication ENOSPC after C torn write")
            return original_link(source, destination)
        monkeypatch.setattr(tx.os, "link", no_journal_space)
    result = execute(adapter, directory, prepared)
    assert result["state"] == "original_source_restored_boot_pending"
    assert "NAND helper failed" in result["error"]
    if journal_enospc:
        assert result["journal_durable"] is False and result["journal_errors"]
    nand.assert_original()
    events = (fixture/"events").read_text().splitlines()
    assert all(" mtd5 " in event or " mtd11 " in event for event in events)
