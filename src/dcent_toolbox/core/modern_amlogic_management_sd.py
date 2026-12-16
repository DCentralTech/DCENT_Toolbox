"""Assemble the separate S21 128 MiB SD layout using ordinary files only.

The first partition is an explicit, unchanged FAT16 inventory. The second is
the exact pristine ext4 format consumed by the retained S21 session protocol.
This storage producer does not admit a runtime, embed a profile in a ramdisk,
sign an image, or claim that its supplied boot inventory implements management.
The profile and actual role identities remain external, non-authorizing data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys

from . import modern_amlogic_management_profile as protocol
from .pristine_ext4 import EPOCH, inspect_pristine_ext4

SCHEMA = "dcentos.modern-S21-management-sd-storage/v1"
BOOT_BYTES = protocol.PARTITIONS[0][1] * 512
BOOT_OFFSET = protocol.PARTITIONS[0][0] * 512
DATA_OFFSET = protocol.PARTITIONS[1][0] * 512
ROLE_NAMES = ("daemon", "init", "discovery", "dashboard")
MKFS_CONFIG = b"""[defaults]
    default_mntopts = acl,user_xattr
    enable_periodic_fsck = 0
    blocksize = 4096
    inode_size = 256
    inode_ratio = 16384
[fs_types]
    ext4 = {
        features = has_journal,extent,filetype,sparse_super,large_file,extra_isize
    }
    small = {
        inode_ratio = 4096
    }
"""


def pin(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _boot_inventory(raw: bytes) -> dict:
    """Check the inherited partition geometry, without asserting its file roster."""
    protocol.need(type(raw) is bytes and len(raw) == BOOT_BYTES,
                  "complete exact 63 MiB FAT16 boot partition required")
    bps, spc, reserved, fats, roots = struct.unpack_from("<HBHBH", raw, 11)
    sectors = struct.unpack_from("<H", raw, 19)[0] or struct.unpack_from("<I", raw, 32)[0]
    fat_sectors = struct.unpack_from("<H", raw, 22)[0]
    protocol.need(raw[510:512] == b"\x55\xaa" and raw[54:62] == b"FAT16   "
                  and bps == 512 and spc in (1, 2, 4, 8, 16, 32, 64, 128)
                  and reserved > 0 and fats == 2 and roots > 0 and fat_sectors > 0
                  and sectors == protocol.PARTITIONS[0][1]
                  and struct.unpack_from("<I", raw, 28)[0] == protocol.PARTITIONS[0][0],
                  "boot partition FAT16 geometry differs from the retained first partition")
    data_sector = reserved + fats * fat_sectors + (roots * 32 + 511) // 512
    clusters = (sectors - data_sector) // spc
    protocol.need(4085 <= clusters < 65525 and fat_sectors * 512 >= (clusters + 2) * 2,
                  "boot partition FAT16 allocation geometry differs")
    first = reserved * 512
    count = fat_sectors * 512
    protocol.need(raw[first:first + count] == raw[first + count:first + 2 * count],
                  "boot partition FAT copies differ")
    return {**pin(raw), "fat_bits": 16, "fat_copies_equal": True,
            "file_roster_verified": False, "runtime_or_boot_chain_admitted": False}


def inspect_data(raw: bytes, profile: dict) -> dict:
    """Verify every pristine byte with the existing independent ext4 reader.

    The new label is the sole on-disk delta from that reader's fixed format.
    Verify it first, then normalize only that label in the reader's private
    immutable input. No disk or legacy format definition is changed.
    """
    protocol.need(type(raw) is bytes and len(raw) == protocol.DATA_BYTES,
                  "complete exact 64 MiB data filesystem required")
    protocol.superblock_identity(raw[1024:2048], profile)
    normalized = raw[:1144] + b"DCENT_SD_DATA".ljust(16, b"\0") + raw[1160:]
    result = inspect_pristine_ext4(normalized, expected_uuid=profile["data"]["uuid"])
    return {**result, **pin(raw), "label": protocol.DATA_LABEL,
            "schema": "dcentos.modern-S21-pristine-data/v1",
            "independent_reader": "dcentos.pristine_ext4_data.v1",
            "independent_reader_normalization": "only verified 16-byte superblock label"}


def inspect_card(raw: bytes, profile_raw: bytes, operator_public: bytes, release: dict,
                 *, expected_boot_sha256: str) -> dict:
    """Read an immutable card against explicit external, non-authorizing inputs."""
    profile = protocol.parse_profile(profile_raw, operator_public, release)
    protocol.need(type(expected_boot_sha256) is str
                  and re.fullmatch(r"[0-9a-f]{64}", expected_boot_sha256),
                  "explicit whole boot-partition SHA-256 required")
    protocol.need(type(raw) is bytes and len(raw) == protocol.IMAGE_BYTES,
                  "complete exact 128 MiB storage image required")
    protocol.need(raw[:512] == protocol.mbr() and not any(raw[512:BOOT_OFFSET]),
                  "S21 storage MBR or reserved gap differs")
    boot = _boot_inventory(raw[BOOT_OFFSET:DATA_OFFSET])
    protocol.need(boot["sha256"] == expected_boot_sha256,
                  "whole boot partition differs from the explicit inventory")
    data = inspect_data(raw[DATA_OFFSET:], profile)
    return {"schema": SCHEMA, "storage_layout_verified": True,
            "board_target": protocol.TARGET, "image": pin(raw),
            "profile": pin(profile_raw), "operator_public_key": profile["operator_public_key"],
            "release": profile["release"], "boot_partition": boot, "data_partition": data,
            "partitions": profile["partitions"], "boot_partition_byte_identical": True,
            "profile_embedded_in_runtime_verified": False,
            "runtime_management_entry_verified": False, "image_signature_verified": False,
            "runtime_or_boot_chain_admitted": False, "hardware_authority": "none",
            "physical_boot_verified": False, "persistent_install_performed": False,
            "mount_performed": False, "device_contact": "none"}


def assemble(boot: bytes, data: bytes, profile_raw: bytes, operator_public: bytes,
             release: dict) -> tuple[bytes, dict]:
    """Build only the distinct storage layout, preserving the entire first partition."""
    _boot_inventory(boot)
    profile = protocol.parse_profile(profile_raw, operator_public, release)
    inspect_data(data, profile)
    raw = protocol.mbr() + bytes(BOOT_OFFSET - 512) + boot + data
    return raw, inspect_card(raw, profile_raw, operator_public, release,
                             expected_boot_sha256=pin(boot)["sha256"])


def _read(path: Path, maximum: int) -> bytes:
    path = Path(path)
    protocol.need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
                  "absolute input with direct existing parents required")
    selected = path.lstat()
    protocol.need(stat.S_ISREG(selected.st_mode) and selected.st_nlink == 1
                  and 0 < selected.st_size <= maximum, "bounded unique regular input required")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        protocol.need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                      and 0 < before.st_size <= maximum, "bounded unique regular input required")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    current = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    protocol.need(len(raw) == before.st_size and all(
        getattr(selected, field) == getattr(before, field) == getattr(after, field)
        == getattr(current, field) for field in fields),
        "regular input changed while reading")
    return raw


def _write(path: Path, raw: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _filesystem_tools():
    tools = {name: shutil.which(name) for name in ("mke2fs", "e2fsck")}
    missing = [name for name, path in tools.items() if path is None]
    protocol.need(not missing, "storage preparation needs Linux e2fsprogs: " + ", ".join(missing))
    return {name: Path(path).resolve() for name, path in tools.items()}


def _format_pristine_data(output, identity, tools, commands):
    """Format one owned ordinary file using the selected, canonical data UUID."""
    protocol.canonical_uuid(identity)
    config = output / "mke2fs.conf"
    data_path = output / "data.ext4"
    _write(config, MKFS_CONFIG)
    with data_path.open("xb") as stream:
        stream.truncate(protocol.DATA_BYTES)
    environment = {**os.environ, "MKE2FS_CONFIG": str(config), "LC_ALL": "C",
                   "E2FSPROGS_FAKE_TIME": str(EPOCH), "SOURCE_DATE_EPOCH": str(EPOCH)}
    arguments = [str(tools["mke2fs"]), "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256",
        "-N", "4096", "-m", "0", "-L", protocol.DATA_LABEL, "-U", identity,
        "-O", "none,has_journal,extent,filetype,sparse_super,large_file,extra_isize",
        "-E", "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=" + identity,
        str(data_path)]
    for index, argv in enumerate((arguments, [str(tools["e2fsck"]), "-f", "-n", str(data_path)])):
        before = pin(_read(data_path, protocol.DATA_BYTES))
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=environment, timeout=60, check=False)
        _write(output / f"command-{index}.log", result.stdout)
        after = pin(_read(data_path, protocol.DATA_BYTES))
        commands.append({"arguments": argv, "exit_code": result.returncode,
                         "log": pin(result.stdout), "image_after": after,
                         "read_only_bytes_unchanged": before == after if index else None})
        protocol.need(result.returncode == 0 and (index == 0 or before == after),
                      "filesystem command failed or read-only check modified data")
    protocol.need(_read(config, 16384) == MKFS_CONFIG, "private formatter configuration differs")
    return _read(data_path, protocol.DATA_BYTES)


def prepare(boot_partition: Path, operator_key: Path, roles: dict[str, Path],
            source_commit: str, output: Path, *, data_uuid: str = None) -> dict:
    """Create a new private ordinary-file job using real, pinned e2fsprogs.

    Role bytes identify the caller's release; they are not admitted as a
    management executable. The generated profile is deliberately a sidecar.
    Failed jobs remain available for review. No existing job or media is opened
    for writing, and there is no device, mount, network, or signing adapter.
    """
    protocol.need(os.name == "posix", "storage preparation needs Linux e2fsprogs")
    protocol.need(type(roles) is dict and set(roles) == set(ROLE_NAMES),
                  "exact four actual role-file paths required")
    boot = _read(boot_partition, BOOT_BYTES)
    _boot_inventory(boot)
    operator = _read(operator_key, 1024)
    bodies = {name: _read(roles[name], 64 * 1024**2) for name in ROLE_NAMES}
    release = {"source_commit": source_commit, **{name: pin(body) for name, body in bodies.items()}}
    profile = protocol.build_profile(operator, release, data_uuid=data_uuid)
    profile_raw = protocol.canonical(profile)
    tools = _filesystem_tools()
    tool_bodies = {name: _read(path, 64 * 1024**2) for name, path in tools.items()}
    output = Path(output)
    protocol.need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
                  "absolute fresh job with direct existing parent required")
    parent = output.parent.stat()
    protocol.need(parent.st_uid == os.geteuid() and not stat.S_IMODE(parent.st_mode) & 0o022,
                  "caller-owned parent without group/other write required")
    output.mkdir(mode=0o700)  # Exclusive creation preserves every existing job.
    commands = []
    try:
        data = _format_pristine_data(output, profile["data"]["uuid"], tools, commands)
        raw, inspected = assemble(boot, data, profile_raw, operator, release)
        _write(output / "management-storage.img", raw)
        _write(output / "management-profile.json", profile_raw)
        _write(output / "operator-authorized-key.pub", operator)
        _write(output / "release-identity.json", protocol.canonical(release))
        readback = inspect_card(_read(output / "management-storage.img", protocol.IMAGE_BYTES),
            _read(output / "management-profile.json", 16384),
            _read(output / "operator-authorized-key.pub", 1024), release,
            expected_boot_sha256=pin(boot)["sha256"])
        protocol.need(readback == inspected and _read(output / "mke2fs.conf", 16384) == MKFS_CONFIG,
                      "published storage readback or private formatter configuration differs")
        for path, maximum, body in [(boot_partition, BOOT_BYTES, boot), (operator_key, 1024, operator),
                                   *[(roles[name], 64 * 1024**2, bodies[name]) for name in ROLE_NAMES],
                                   *[(tools[name], 64 * 1024**2, tool_bodies[name]) for name in tools]]:
            protocol.need(_read(path, maximum) == body, "selected source or filesystem tool changed")
        receipt = {**readback, "commands": commands, "tools": {
            name: {"path": str(tools[name]), **pin(tool_bodies[name])} for name in tools},
            "formatter_config": pin(MKFS_CONFIG), "profile_location": "external sidecar only",
            "ordinary_file_readback_verified": True}
        _write(output / "STORAGE.json", protocol.canonical(receipt))
        _sync(output)
        _sync(output.parent)
        return receipt
    except BaseException:
        _write(output / "FAILED.json", protocol.canonical({"storage_layout_verified": False,
            "device_contact": "none", "commands": commands}))
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
        epilog="Support DCENT_OS: https://d-central.tech/fund/")
    commands = parser.add_subparsers(dest="action", required=True)
    build = commands.add_parser("prepare", help="Create only a new ordinary-file storage job")
    for name in ("boot-partition", "operator-key", *ROLE_NAMES, "output"):
        build.add_argument("--" + name, type=Path, required=True)
    build.add_argument("--source-commit", required=True)
    build.add_argument("--data-uuid")
    read = commands.add_parser("inspect", help="Verify storage against explicit external inputs")
    for name in ("image", "profile", "operator-key", "release-identity"):
        read.add_argument("--" + name, type=Path, required=True)
    read.add_argument("--boot-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "prepare":
            result = prepare(args.boot_partition, args.operator_key,
                {name: getattr(args, name) for name in ROLE_NAMES}, args.source_commit,
                args.output, data_uuid=args.data_uuid)
        else:
            release = json.loads(_read(args.release_identity, 16384), object_pairs_hook=protocol.unique)
            result = inspect_card(_read(args.image, protocol.IMAGE_BYTES),
                _read(args.profile, 16384), _read(args.operator_key, 1024), release,
                expected_boot_sha256=args.boot_sha256)
        print(protocol.canonical(result).decode(), end="")
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
