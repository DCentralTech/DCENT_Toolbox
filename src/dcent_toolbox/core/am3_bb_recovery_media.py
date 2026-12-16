# SPDX-License-Identifier: GPL-3.0-only
"""Compose and independently inspect local BBCtrl RAM-recovery media.

The authenticated object is the retained recovery-only bundle. Transport keys
and the complete image are local operator material, not release-signed objects.
No miner, block device, mount, or NAND transaction is used by this module.
"""
from __future__ import annotations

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
import tempfile
import uuid

from .am3_bb_recovery_bundle import HELPER_MEMBER, MAX_BYTES, RECOVERY_FILES, load_bundle
from .am3_bb_recovery_keys import host_key_identity
from .am3_bb_recovery_service import authorized_key
from .native_sd_image import _open_regular, _regular, _unique
from .vnish_sd_builder import repo_root_from_here

MIB = 1024 * 1024
P2_SECTOR = 262144
MAX_IMAGE_BYTES = 8192 * MIB
FAT_LABEL = b"DCENTRESCUE"
SCHEMA = "dcentos.bbctrl-local-recovery-media/v1"
BUILDER = "projects/dcentos/scripts/build_am3_bb_nand_recovery_media.py"
TOOLS = ("fsck.fat", "e2fsck", "mcopy", "mdir", "debugfs")
# Independent literal reader pin; do not import the producer's renderer.
UENV_SHA256 = "79c0a262e032106ec678625098e5fc05da0451ca8cdf4f40dfd02a115fb63e52"
LIMITS = {name: 64 * MIB for name in RECOVERY_FILES}
LIMITS["uEnv.txt"] = 4096
FACTS = {"board_target": "am3-bb-s19jpro", "automatic_installation": False,
         "native_install_authority": False, "persistent_install_ready": False,
         "physical_boot_validated": False, "resident_bootloader_verified": False, "device_contact": "none",
         "block_device_write": "none", "authentication_scope": "retained_recovery_bundle"}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _direct(path: Path) -> Path:
    path = Path(path).absolute()
    if path.resolve() != path:
        raise ValueError("direct paths without symlink aliases required")
    return path


def _read(path: Path, maximum: int) -> bytes:
    path = _direct(path)
    before = _regular(path, maximum)
    with _open_regular(path, before) as source:
        opened = os.fstat(source.fileno())
        data = source.read(maximum + 1)
        after = os.fstat(source.fileno())
    if len(data) != before.st_size or any(
        getattr(opened, field) != getattr(after, field)
        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    ) or not os.path.samestat(after, path.lstat()):
        raise ValueError("recovery input changed while reading")
    return data


def has_recovery_label(image: Path) -> bool:
    """Recognize the recovery producer's profile for normal installer dispatch."""
    image = _direct(image)
    with _open_regular(image, _regular(image, MAX_IMAGE_BYTES)) as source:
        source.seek(512 + 43)
        return source.read(len(FAT_LABEL)) == FAT_LABEL


def _tools() -> None:
    if os.name != "posix" or any(shutil.which(name) is None for name in TOOLS):
        raise ValueError("Linux dosfstools, mtools and e2fsprogs are required for media inspection")


def _run(argv: list[str], directory: Path) -> str:
    # Filesystem errors can be large. Bound retained tool output independently
    # of image size, and never include extracted key contents in diagnostics.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(argv, cwd=directory, stdout=output, stderr=subprocess.STDOUT,
                                timeout=120, check=False, env=dict(os.environ, LC_ALL="C"))
        output.seek(0)
        raw = output.read(65537)
    if result.returncode or len(raw) > 65536:
        raise ValueError("read-only filesystem tool failed: " + Path(argv[0]).name)
    return raw.decode("utf-8", errors="strict")


def _partitions(mbr: bytes, size: int) -> list[tuple[int, int]]:
    if (size % MIB or not 1024 <= size // MIB <= 8192 or len(mbr) != 512 or
            mbr[:446] != bytes(446) or mbr[478:510] != bytes(32) or mbr[510:] != b"\x55\xaa"):
        raise ValueError("exact bounded BBCtrl recovery image geometry required")
    result = []
    expected = ((0x80, 0x0C, 1, P2_SECTOR - 1),
                (0, 0x83, P2_SECTOR, size // 512 - P2_SECTOR))
    for index, wanted in enumerate(expected):
        status, _first, kind, _last, start, count = struct.unpack_from(
            "<B3sB3sII", mbr, 446 + index * 16)
        if (status, kind, start, count) != wanted:
            raise ValueError("BBCtrl recovery partition map differs")
        result.append((start * 512, count * 512))
    return result


def _copy_partition(source, destination: Path, offset: int, size: int, *, image_digest=None) -> None:
    source.seek(offset)
    with destination.open("xb") as output:
        output.truncate(size)
        for position in range(0, size, MIB):
            data = source.read(min(MIB, size - position))
            if len(data) != min(MIB, size - position):
                raise ValueError("recovery partition is truncated")
            if image_digest is not None:
                image_digest.update(data)
            if data.strip(b"\0"):
                output.seek(position)
                output.write(data)


def _fat_bounds(raw: bytes) -> int:
    """Bound extraction using actual FAT16 directory sizes and chains.

    fsck and mtools independently validate names/content. This small decoder
    prevents a forged directory size from requesting unbounded extraction.
    """
    bps, spc, reserved, fats = struct.unpack_from("<HBHB", raw, 11)
    roots, short_total = struct.unpack_from("<HH", raw, 17)
    fat_sectors = struct.unpack_from("<H", raw, 22)[0]
    total = short_total or struct.unpack_from("<I", raw, 32)[0]
    if (bps != 512 or spc not in (1, 2, 4, 8, 16, 32, 64, 128) or
            not 1 <= reserved <= 128 or fats != 2 or not 32 <= roots <= 4096 or
            not fat_sectors or total * bps > len(raw) or
            len(raw) - total * bps >= 128 * bps or any(raw[total * bps:]) or
            raw[43:54] != FAT_LABEL or raw[54:62] != b"FAT16   " or
            raw[510:512] != b"\x55\xaa"):
        raise ValueError("BBCtrl recovery FAT16 geometry or label differs")
    root_start = (reserved + fats * fat_sectors) * bps
    data_start = root_start + ((roots * 32 + bps - 1) // bps) * bps
    clusters = (total * bps - data_start) // (spc * bps)
    if not 4085 <= clusters < 65525 or fat_sectors * bps < (clusters + 2) * 2:
        raise ValueError("invalid recovery FAT16 cluster geometry")
    fat = raw[reserved * bps:(reserved + fat_sectors) * bps]
    if fat != raw[(reserved + fat_sectors) * bps:root_start]:
        raise ValueError("recovery FAT copies disagree")

    def entries(data, root):
        files, directories, volume = [], [], 0
        for position in range(0, len(data), 32):
            row = data[position:position + 32]
            if row[0] == 0:
                if any(data[position:]):
                    raise ValueError("hidden recovery FAT entries after directory end")
                break
            if row[0] == 0xE5:
                raise ValueError("deleted FAT entries are outside new recovery media")
            if row[11] == 0x0F:
                continue
            if row[11] == 8 and root and row[:11] == FAT_LABEL:
                volume += 1
                continue
            if struct.unpack_from("<H", row, 20)[0]:
                raise ValueError("FAT16 directory has a high cluster word")
            first = struct.unpack_from("<H", row, 26)[0]
            size = struct.unpack_from("<I", row, 28)[0]
            if row[11] == 0x10 and not size:
                directories.append((row[:11], first))
            elif row[11] == 0x20 and 0 < size <= 64 * MIB:
                files.append(size)
            else:
                raise ValueError("recovery FAT entry type or extraction bound differs")
        if root:
            if len(files) != 1 or files[0] > 4096 or len(directories) != 1 or volume != 1:
                raise ValueError("closed recovery FAT root required")
        elif len(files) != 3 or [name for name, _ in directories] != [b".          ", b"..         "]:
            raise ValueError("closed recovery FAT payload directory required")
        return directories

    directory = entries(raw[root_start:root_start + roots * 32], True)[0][1]
    seen, content = set(), bytearray()
    while 2 <= directory < 0xFFF8:
        if directory > clusters + 1 or directory in seen or len(content) >= 65536:
            raise ValueError("recovery FAT directory chain leaves its bound")
        seen.add(directory)
        start = data_start + (directory - 2) * spc * bps
        content.extend(raw[start:start + spc * bps])
        directory = struct.unpack_from("<H", fat, directory * 2)[0]
    if directory < 0xFFF8:
        raise ValueError("invalid recovery FAT directory terminator")
    entries(bytes(content), False)
    return struct.unpack_from("<I", raw, 39)[0]


def _ext4_header(path: Path, size: int) -> bytes:
    with path.open("rb") as source:
        source.seek(1024)
        sb = source.read(1024)
    compat, incompat, rocompat = struct.unpack_from("<III", sb, 92)
    log_block = struct.unpack_from("<I", sb, 24)[0]
    if log_block not in (0, 1, 2):
        raise ValueError("bounded ext4 block size required")
    block = 1024 << log_block
    if (struct.unpack_from("<H", sb, 56)[0] != 0xEF53 or
            struct.unpack_from("<H", sb, 58)[0] != 1 or block not in (1024, 2048, 4096) or
            struct.unpack_from("<I", sb, 4)[0] * block != size or
            struct.unpack_from("<I", sb, 8)[0] or
            compat & ~0x103C or not compat & 4 or incompat & ~0x242 or
            incompat & 0x42 != 0x42 or rocompat & ~0x6B or
            sb[120:136] != b"DCENT_BACKUP\0\0\0\0"):
        raise ValueError("clean bounded BBCtrl ext4 profile required")
    return sb[104:120]


def _ext_directory(ext: Path, name: str, directory: Path) -> dict:
    rows = _run(["debugfs", "-R", "ls -p " + name, str(ext)], directory)
    result = {}
    for line in rows.splitlines():
        if not line.startswith("/"):
            continue
        parts = line.split("/")
        if len(parts) != 8 or not all(parts[i].isdigit() for i in (1, 2, 3, 4)):
            raise ValueError("bounded ext4 directory inventory required")
        inode, mode, uid, gid = int(parts[1]), int(parts[2], 8), int(parts[3]), int(parts[4])
        leaf = parts[5]
        if not inode:
            if leaf:
                raise ValueError("invalid ext4 empty directory slot")
            continue
        if leaf in (".", ".."):
            continue
        if not leaf or leaf in result or any(c in leaf for c in "/\\\0\r\n"):
            raise ValueError("unknown or aliased recovery ext4 entry")
        result[leaf] = {"inode": inode, "mode": mode, "uid": uid, "gid": gid,
                        "size": int(parts[6]) if parts[6] else 0}
    return result


def _custody(row: dict, mode: int, *, maximum: int = 0) -> None:
    if (row["mode"] != mode or row["uid"] or row["gid"] or
            (maximum and not 0 < row["size"] <= maximum)):
        raise ValueError("recovery ext4 type, owner, mode or size differs")


def _ext_files(ext: Path, directory: Path) -> dict[str, bytes]:
    root = _ext_directory(ext, "/", directory)
    if set(root) != {"lost+found", "dcent-backups", "dcent-recovery-tools"}:
        raise ValueError("closed recovery ext4 root required")
    for name, mode in (("lost+found", 0o40700), ("dcent-backups", 0o40700),
                       ("dcent-recovery-tools", 0o40755)):
        _custody(root[name], mode)
    if _ext_directory(ext, "/lost+found", directory) or _ext_directory(ext, "/dcent-backups", directory):
        raise ValueError("new recovery backup directories must be empty")
    members = _ext_directory(ext, "/dcent-recovery-tools", directory)
    expected = {"MEDIA.json": (0o100644, 65536), "am3-bb-nand-window": (0o100755, 64 * MIB),
                "operator.pub": (0o100600, 1024), "ssh_host_ed25519_key": (0o100600, 4096),
                "recovery-bundle.tar.gz": (0o100644, MAX_BYTES)}
    if set(members) != set(expected):
        raise ValueError("closed recovery-only tools directory required")
    inodes = [row["inode"] for row in [*root.values(), *members.values()]]
    if len(set(inodes)) != len(inodes):
        raise ValueError("recovery ext4 inode aliases are refused")
    files = {}
    for number, (name, (mode, maximum)) in enumerate(expected.items()):
        _custody(members[name], mode, maximum=maximum)
        detail = _run(["debugfs", "-R", "stat /dcent-recovery-tools/" + name, str(ext)], directory)
        if not re.search(r"Links:\s+1\s", detail):
            raise ValueError("recovery files cannot have hard-link aliases")
        # Relative controlled output names avoid debugfs command quoting and
        # never incorporate a caller-supplied image or key path into -R.
        output = directory / ("ext-file-" + str(number))
        _run(["debugfs", "-R", "dump -p /dcent-recovery-tools/" + name + " " + output.name,
              str(ext)], directory)
        files[name] = _read(output, maximum)
        if len(files[name]) != members[name]["size"]:
            raise ValueError("ext4 extraction differs from its inode size")
    return files


def inspect_recovery_media(image: Path, *, signing_preparation: bool = False) -> dict:
    """Inspect an immutable regular-file RAM-recovery card without mounting."""
    image = _direct(image)
    before = _regular(image, MAX_IMAGE_BYTES)
    if type(signing_preparation) is not bool:
        raise ValueError("explicit Boolean signing-preparation state required")
    _tools()
    with _open_regular(image, before) as source, tempfile.TemporaryDirectory(
            prefix="dcent-bb-inspect-") as raw:
        opened = os.fstat(source.fileno())
        mbr = source.read(512)
        partitions = _partitions(mbr, before.st_size)
        # These two adjacent partitions and the MBR cover the entire image.
        image_digest = hashlib.sha256(mbr)
        directory = Path(raw)
        fat, ext = directory / "boot.fat", directory / "data.ext4"
        for path, (offset, size) in zip((fat, ext), partitions):
            _copy_partition(source, path, offset, size, image_digest=image_digest)
        serial = _fat_bounds(fat.read_bytes())
        identity = _ext4_header(ext, partitions[1][1])
        _run(["fsck.fat", "-n", str(fat)], directory)
        _run(["e2fsck", "-f", "-n", str(ext)], directory)
        names = _run(["mdir", "-a", "-b", "-s", "-i", str(fat), "::"], directory)
        if set(names.splitlines()) != {"::/dcent-recovery/", *("::/" + name for name in LIMITS)}:
            raise ValueError("closed recovery FAT namespace required")
        boot = {}
        for number, (name, maximum) in enumerate(LIMITS.items()):
            output = directory / ("fat-file-" + str(number))
            _run(["mcopy", "-i", str(fat), "::" + name, str(output)], directory)
            boot[name] = _read(output, maximum)
        if _sha(boot["uEnv.txt"]) != UENV_SHA256:
            raise ValueError("independently pinned recovery boot environment differs")
        files = _ext_files(ext, directory)
        bundle_path = directory / "retained-bundle.tar.gz"
        bundle_path.write_bytes(files["recovery-bundle.tar.gz"])
        bundle = load_bundle(bundle_path, signing_preparation=signing_preparation)
        digest = bundle["capsule_sha256"]
        if serial != int(digest[:8], 16) or identity != uuid.uuid5(uuid.NAMESPACE_URL, digest).bytes:
            raise ValueError("filesystem identities differ from the retained bundle")
        if any(boot[name] != bundle["files"][name] for name in RECOVERY_FILES):
            raise ValueError("FAT payload differs from the authenticated recovery bundle")
        if files["am3-bb-nand-window"] != bundle["files"][HELPER_MEMBER]:
            raise ValueError("recovery helper differs from the retained bundle/runtime")
        authorized_key(files["operator.pub"])
        transport = host_key_identity(files["ssh_host_ed25519_key"])
        metadata = json.loads(files["MEDIA.json"], object_pairs_hook=_unique)
        expected = {"schema": "dcentos.am3-bb-nand-recovery-media/v2",
                    "board_target": FACTS["board_target"], "input_artifact_sha256": digest,
                    "helper_sha256": _sha(files["am3-bb-nand-window"]),
                    "bootloader_image_sha256": bundle["plan"]["bootloader_image_sha256"],
                    "image_bytes": before.st_size, "uenv_sha256": UENV_SHA256,
                    "partition1": {"start_sector": 1, "sectors": P2_SECTOR - 1,
                                   "filesystem": "FAT16"},
                    "partition2": {"start_sector": P2_SECTOR,
                                   "sectors": before.st_size // 512 - P2_SECTOR,
                                   "filesystem": "ext4", "disabled_features": ["metadata_csum", "64bit"]},
                    "recovery_files": {name: _sha(boot[name]) for name in RECOVERY_FILES},
                    "transport": transport, "operator_public_key_sha256": _sha(files["operator.pub"]),
                    "signature_state": bundle["signature_state"],
                    "verified_signer_public_key_sha256": bundle["verified_signer_public_key_sha256"],
                    "native_install_capsule_retained": False, "automatic_installation": False,
                    "persistent_install_ready": False, "physical_validation_required": True,
                    "boot_validation": "not_performed", "device_contact": "none",
                    "scope": "recovery-only RAM boot and identity"}
        if not isinstance(metadata, dict) or set(metadata) != set(expected) or any(
                type(metadata.get(name)) is not type(value) or metadata[name] != value
                for name, value in expected.items()):
            raise ValueError("internal recovery metadata contradicts inspected content or authority")
        after = os.fstat(source.fileno())
    if any(getattr(opened, field) != getattr(after, field) for field in (
            "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")) or not os.path.samestat(
                after, image.lstat()):
        raise ValueError("recovery image changed during inspection")
    image_sha256 = image_digest.hexdigest()
    return {"schema": SCHEMA, **FACTS, "state": "inspected", "image_path": str(image),
            "image_bytes": before.st_size, "image_sha256": image_sha256,
            "signature_state": bundle["signature_state"],
            "verified_signer_public_key_sha256": bundle["verified_signer_public_key_sha256"],
            "recovery_bundle_sha256": digest, "recovery_files": expected["recovery_files"],
            "recovery_profile": bundle["plan"]["recovery_profile"],
            "load_profile": bundle["plan"]["load_profile"],
            "helper_sha256": expected["helper_sha256"],
            "loader_evidence_image_sha256": expected["bootloader_image_sha256"],
            "transport": transport, "operator_public_key_sha256": expected["operator_public_key_sha256"],
            "runtime_media_receipt": {**expected, "image_sha256": image_sha256},
            "filesystem_checks": {"fat": "passed", "ext4": "passed"}}


def copy_signed_recovery_media(image: Path, output: Path, *, resume=False,
                               expected_image_sha256=None) -> dict:
    """Copy the ordinary recovery image after verifying its retained signed bundle."""
    from .am3_bb_execution_media import _copy_bbctrl_image

    return _copy_bbctrl_image(image, output, inspect_recovery_media, MAX_IMAGE_BYTES, "bbctrl-recovery.img",
                              resume=resume, expected_image_sha256=expected_image_sha256)


def compose_recovery_media(bundle: Path, output: Path, *, operator_key: Path, host_key: Path,
                           image_mib: int = 1024, signing_preparation: bool = False,
                           repo_root: Path | None = None, runner=subprocess.run) -> dict:
    """Invoke the existing local builder, then independently inspect its image."""
    bundle, output = _direct(bundle), _direct(output)
    _read(bundle, MAX_BYTES)
    admitted = load_bundle(bundle, signing_preparation=signing_preparation)
    operator_key, host_key = _direct(operator_key), _direct(host_key)
    operator = _read(operator_key, 1024)
    authorized_key(operator)
    host = _read(host_key, 4096)
    transport = host_key_identity(host)
    if os.name == "posix" and host_key.stat().st_mode & 0o077:
        raise ValueError("private recovery host key must have mode 0600")
    if type(image_mib) is not int or not 1024 <= image_mib <= 8192:
        raise ValueError("recovery image size must be 1024..8192 MiB")
    receipt = Path(str(output) + ".json")
    if output.exists() or output.is_symlink() or receipt.exists() or receipt.is_symlink():
        raise ValueError("new image and receipt paths required; no replacement")
    if not output.parent.is_dir():
        raise ValueError("existing direct output directory required")
    root = _direct(repo_root or repo_root_from_here())
    builder = root / BUILDER
    if not builder.is_file():
        raise ValueError("recovery host builder unavailable; pass --repo-root for a matching checkout")
    _regular(builder, MIB)
    command = [sys.executable, str(builder), "--recovery-only-bundle", str(bundle),
               "--output", str(output), "--operator-key", str(operator_key),
               "--host-key", str(host_key), "--size-mib", str(image_mib)]
    if signing_preparation:
        command.append("--signing-preparation")
    result = runner(command, cwd=root, capture_output=True, text=True, timeout=900, check=False)
    if result.returncode:
        detail = "check the private builder output and Linux filesystem-tool requirements"
        if isinstance(result.stderr, str) and "requires Linux root" in result.stderr:
            detail = "composition requires Linux root so embedded files have ownership 0:0"
        raise ValueError("local recovery builder failed: " + detail)
    inspected = inspect_recovery_media(output, signing_preparation=signing_preparation)
    if (inspected["recovery_bundle_sha256"] != admitted["capsule_sha256"] or
            inspected["transport"] != transport or
            inspected["operator_public_key_sha256"] != _sha(operator)):
        raise ValueError("composed media differs from the supplied bundle or transport keys")
    return dict(inspected, state="composed", image_path=str(output))
