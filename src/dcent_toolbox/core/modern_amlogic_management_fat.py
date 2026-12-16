# SPDX-License-Identifier: GPL-3.0-only
"""Read the separate S21 management BOOT tree from immutable ordinary bytes.

This is a bounded FAT16 consumer, not a filesystem producer or installer.
``read_signed_base`` verifies the caller's explicit publisher key before it
parses the 128 MiB image. File contents, runtime eligibility, loader admission
and hardware behavior need their own consumers. No process, file, device or
network is opened by this module.
"""
from __future__ import annotations

import hashlib
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import modern_amlogic_management_profile as profile
from . import modern_amlogic_management_sd as storage

MAX_FILE_BYTES = 32 * 1024**2
MAX_DIRECTORY_BYTES = 64 * 1024
MAX_ENTRIES = 256
MAX_DIRECTORIES = 32
MAX_DEPTH = 8
_SFN_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")


def _need(value, message):
    if not value:
        raise ValueError("S21 management FAT16: " + message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _checksum(short):
    value = 0
    for byte in short:
        value = (((value & 1) << 7) + (value >> 1) + byte) & 255
    return value


def _short_name(row):
    """Resolve the on-disk 8.3 name, including its two NT lowercase flags."""
    _need(row[12] & ~0x18 == 0, "reserved short-name case flags")
    try:
        stem, suffix = row[:8].decode("ascii"), row[8:11].decode("ascii")
    except UnicodeError as error:
        raise ValueError("S21 management FAT16: ASCII short name required") from error
    stem, suffix = stem.rstrip(" "), suffix.rstrip(" ")
    _need(stem and all(char in _SFN_CHARACTERS for char in stem + suffix),
          "invalid short-name characters or padding")
    if row[12] & 8:
        stem = stem.lower()
    if row[12] & 16:
        suffix = suffix.lower()
    return stem + ("." + suffix if suffix else "")


def _long_name(parts):
    encoded = b"".join(reversed(parts))
    units = [encoded[index:index + 2] for index in range(0, len(encoded), 2)]
    if b"\0\0" in units:
        end = units.index(b"\0\0")
        _need(all(unit == b"\xff\xff" for unit in units[end + 1:]), "invalid long-name padding")
        units = units[:end]
    _need(0 < len(units) <= 255 and b"\xff\xff" not in units, "invalid long-name extent")
    try:
        name = b"".join(units).decode("utf-16-le")
    except UnicodeError as error:
        raise ValueError("S21 management FAT16: invalid UTF-16 long name") from error
    # This format's command/report paths use printable ASCII. Avoid promising
    # a Unicode case-folding law that the resident FAT consumer does not share.
    _need(all(32 <= ord(char) < 127 and char not in '/\\:*?"<>|' for char in name)
          and name not in (".", "..") and not name.endswith((" ", ".")),
          "unsafe or unsupported long-name namespace")
    return name


class _Volume:
    def __init__(self, raw):
        storage._boot_inventory(raw)
        self.raw = raw
        self.spc = raw[13]
        self.cluster_bytes = self.spc * 512
        reserved, roots, fat_sectors = (struct.unpack_from("<H", raw, offset)[0]
                                        for offset in (14, 17, 22))
        _need(1 <= reserved <= 128 and 1 <= roots <= 4096,
              "reserved sectors or root entries exceed bounds")
        self.root_offset = (reserved + 2 * fat_sectors) * 512
        self.root_bytes = roots * 32
        self.data_offset = self.root_offset + (self.root_bytes + 511) // 512 * 512
        self.clusters = (len(raw) - self.data_offset) // self.cluster_bytes
        self.fat = raw[reserved * 512:(reserved + fat_sectors) * 512]
        _need(self.fat[:4] == bytes((raw[21], 255, 255, 255)), "reserved FAT entries differ")
        _need(4085 <= self.clusters < 65525 and len(self.fat) >= (self.clusters + 2) * 2,
              "cluster allocation bounds differ")
        self.owners = {}
        self.files = {}
        self.directories = 0
        self.entries = 0

    def chain(self, first, owner, maximum):
        _need(type(first) is int and 2 <= first <= self.clusters + 1,
              "first cluster is outside the volume")
        body = bytearray()
        cluster = first
        while True:
            _need(2 <= cluster <= self.clusters + 1, "cluster chain leaves the volume")
            _need(cluster not in self.owners, "cyclic or shared file/directory cluster")
            _need(len(body) + self.cluster_bytes <= maximum, "cluster chain exceeds its bound")
            self.owners[cluster] = owner
            start = self.data_offset + (cluster - 2) * self.cluster_bytes
            body.extend(self.raw[start:start + self.cluster_bytes])
            following = struct.unpack_from("<H", self.fat, cluster * 2)[0]
            if following >= 0xfff8:
                return bytes(body)
            _need(2 <= following < 0xfff0, "free, reserved or bad cluster chain terminator")
            cluster = following

    def directory(self, raw, path, first, parent, depth):
        _need(depth <= MAX_DEPTH, "directory nesting exceeds bound")
        self.directories += 1
        _need(self.directories <= MAX_DIRECTORIES, "directory count exceeds bound")
        pending, sequence, checksum = [], 0, None
        namespace = set()
        volume_labels = 0
        dot_count = 0
        for offset in range(0, len(raw), 32):
            row = raw[offset:offset + 32]
            _need(len(row) == 32, "partial directory record")
            if row[0] == 0:
                _need(not pending and not any(raw[offset:]), "hidden entries or unfinished long name after end")
                break
            _need(row[0] != 0xe5, "deleted entry is outside fresh publisher media")
            attr = row[11]
            if attr == 15:
                ordinal = row[0]
                number = ordinal & 31
                _need(1 <= number <= 20 and ordinal & 0xa0 == 0 and row[12] == 0
                      and row[26:28] == b"\0\0", "invalid long-name metadata")
                if not pending:
                    _need(ordinal & 0x40, "long name lacks initial LAST entry")
                    sequence, checksum = number, row[13]
                else:
                    _need(not ordinal & 0x40, "repeated long-name LAST entry")
                _need(number == sequence and row[13] == checksum, "long-name order/checksum differs")
                pending.append(row[1:11] + row[14:26] + row[28:32])
                sequence -= 1
                continue
            _need(struct.unpack_from("<H", row, 20)[0] == 0, "FAT16 high cluster word is nonzero")
            cluster = struct.unpack_from("<H", row, 26)[0]
            size = struct.unpack_from("<I", row, 28)[0]
            if row[:11] in (b".          ", b"..         "):
                _need(path and not pending and offset == dot_count * 32 and dot_count < 2
                      and row[:11] == (b".          " if dot_count == 0 else b"..         ")
                      and attr == 16 and row[12] == 0 and size == 0
                      and cluster == (first if dot_count == 0 else parent), "directory dot/parent link differs")
                dot_count += 1
                continue
            if attr & 8:
                volume_labels += 1
                _need(not path and not pending and attr == 8 and volume_labels == 1
                      and row[:11] == self.raw[43:54] and not size and not cluster,
                      "volume label is misplaced or differs from BPB")
                continue
            _need(attr & ~0x37 == 0, "reserved directory attributes")
            short = _short_name(row)
            name = short
            if pending:
                _need(sequence == 0 and checksum == _checksum(row[:11]), "long name is incomplete or unbound")
                name = _long_name(pending)
            pending, sequence, checksum = [], 0, None
            aliases = {short.lower(), name.lower()}
            _need(not namespace.intersection(aliases), "duplicate long name or short-name alias")
            namespace.update(aliases)
            self.entries += 1
            _need(self.entries <= MAX_ENTRIES, "directory entry count exceeds bound")
            full = path + "/" + name if path else name
            _need(len(full) <= 1024, "full path exceeds bound")
            if attr & 16:
                _need(size == 0, "directory has a nonzero byte size")
                child = self.chain(cluster, full, MAX_DIRECTORY_BYTES)
                self.directory(child, full, cluster, first, depth + 1)
            else:
                _need(size <= MAX_FILE_BYTES, "file exceeds bound")
                if size:
                    allocation = (size + self.cluster_bytes - 1) // self.cluster_bytes * self.cluster_bytes
                    body = self.chain(cluster, full, allocation)
                    _need(len(body) == allocation, "file chain does not match its declared byte size")
                    self.files[full] = body[:size]
                else:
                    _need(cluster == 0, "empty file owns an allocated cluster")
                    self.files[full] = b""
        _need(not pending and (not path or dot_count == 2), "unfinished directory or missing dot links")

    def read(self):
        self.directory(self.raw[self.root_offset:self.root_offset + self.root_bytes], "", 0, 0, 0)
        for cluster in range(2, self.clusters + 2):
            allocated = struct.unpack_from("<H", self.fat, cluster * 2)[0] != 0
            _need(allocated == (cluster in self.owners), "orphan allocated cluster")
        return dict(self.files)


def read_boot_partition(raw: bytes) -> dict[str, bytes]:
    """Read the exact S21 FAT geometry; these bytes alone have no authority."""
    _need(type(raw) is bytes, "immutable bytes required")
    return _Volume(raw).read()


def read_signed_base(raw: bytes, signature: bytes, trusted_key: bytes) -> tuple[dict, dict]:
    """Authenticate a full pristine base before any FAT directory is decoded.

    No embedded key is considered. This does not inspect pristine/retained data,
    runtime signatures or loader semantics. A provisioned card needs its own
    original signed base and a separately validated operator-data join.
    """
    _need(type(raw) is bytes and len(raw) == profile.IMAGE_BYTES, "exact 128 MiB base required")
    _need(type(signature) is bytes and len(signature) == 64
          and type(trusted_key) is bytes and len(trusted_key) == 32,
          "explicit raw Ed25519 signature/key required")
    try:
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature, raw)
    except InvalidSignature as error:
        raise ValueError("S21 management base publisher signature differs") from error
    _need(raw[:512] == profile.mbr() and not any(raw[512:storage.BOOT_OFFSET]),
          "128 MiB MBR/reserved gap differs")
    boot = raw[storage.BOOT_OFFSET:storage.DATA_OFFSET]
    files = read_boot_partition(boot)
    return files, {"schema": "dcentos.modern-S21-management-fat-readback/v1",
                   "image": _pin(raw), "boot_partition": _pin(boot),
                   "files": {name: _pin(body) for name, body in sorted(files.items())},
                   "publisher_whole_image_signature_verified": True,
                   "explicit_external_key_used": True,
                   "nested_file_bytes_and_allocation_read": True,
                   "runtime_profile_verified": False, "data_filesystem_verified": False,
                   "guard_semantics_recompiled": False, "boot_or_hardware_authority": "none",
                   "device_contact": "none", "network_contact": "none"}
