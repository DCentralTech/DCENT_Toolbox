# SPDX-License-Identifier: GPL-3.0-only
"""Stream-check the clean BB recovery initramfs without extracting or executing."""
from __future__ import annotations

import hashlib
import json
import stat
import zlib

PROFILE = "dcentos.bbctrl-recovery-runtime/v1"
INIT_SHA256 = "ef85ab1d4898feea2f7523bc0857218986e85ab951dec184010fa813e3159ec9"
ENTRY_SHA256 = "bbe89736bc7c6402dd13ae4056b4e4d8174a1f95006fdcf06a61673ae07a00ce"
SERVICE_SHA256 = "9033b3be1548d2dd925fb0739f9f43954ecbc63ecf694b2fc4938e5a9f277401"
INITTAB = b"# Recovery PID1 only reaps children; no rcS, shell, reboot, or mining service.\n"
LIMIT = 96*1024*1024
METADATA = "etc/dcentos/recovery-runtime.json"
HELPER = "usr/sbin/am3-bb-nand-window"
MAPPED_HELPER = "usr/sbin/am3-bb-mapped-capture"
MAPPED_OWNER_LEAF = "dcent_toolbox/core/am3_bb_mapped_capture_owner.py"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate recovery runtime metadata key")
        result[key] = value
    return result


class GzipReader:
    def __init__(self, compressed: bytes):
        self.data = compressed
        self.position = 0
        self.pending = b""
        self.decoder = zlib.decompressobj(16+zlib.MAX_WBITS)
        self.total = 0

    def read(self, count: int) -> bytes:
        result = bytearray()
        while len(result) < count and not self.decoder.eof:
            incoming = self.pending
            if not incoming:
                incoming = self.data[self.position:self.position+65536]
                self.position += len(incoming)
            if not incoming:
                raise ValueError("recovery gzip is truncated")
            try:
                chunk = self.decoder.decompress(incoming, count-len(result))
            except zlib.error as exc:
                raise ValueError("recovery gzip integrity differs") from exc
            self.pending = self.decoder.unconsumed_tail
            result.extend(chunk)
            self.total += len(chunk)
            if self.total > LIMIT:
                raise ValueError("recovery initramfs exceeds 96 MiB RAM footprint")
        if self.decoder.eof and (self.decoder.unused_data or self.position != len(self.data)):
            raise ValueError("one exact recovery gzip stream required")
        return bytes(result)

    def exact(self, count: int) -> bytes:
        result = self.read(count)
        if len(result) != count:
            raise ValueError("recovery CPIO is truncated")
        return result


def inspect_runtime(compressed: bytes, *, expected_helper_sha256: str | None = None,
                    expected_mapped_owner_sha256: str | None = None,
                    expected_mapped_helper_sha256: str | None = None) -> dict:
    paired_expectation = expected_mapped_owner_sha256 is not None or expected_mapped_helper_sha256 is not None
    if paired_expectation and (expected_mapped_owner_sha256 is None or expected_mapped_helper_sha256 is None):
        raise ValueError("both mapped owner and helper expectations are required")
    if not 0 < len(compressed) <= 64*1024*1024:
        raise ValueError("bounded recovery gzip input required")
    reader = GzipReader(compressed)
    entries, selected, position = {}, {}, 0
    wanted = {"init", "etc/inittab", "etc/dcentos/board_target", METADATA}
    for _ in range(20000):
        header = reader.exact(110)
        if header[:6] != b"070701":
            raise ValueError("recovery requires one newc archive")
        try:
            fields = [int(header[index:index+8], 16) for index in range(6, 110, 8)]
        except ValueError as exc:
            raise ValueError("invalid recovery newc header") from exc
        _inode, mode, uid, gid, links, _mtime, size, _major, _minor, _rmajor, _rminor, name_size, checksum = fields
        if not 1 <= name_size <= 1024 or size > LIMIT or checksum:
            raise ValueError("recovery CPIO member bounds differ")
        raw_name = reader.exact(name_size)
        if not raw_name.endswith(b"\0"):
            raise ValueError("recovery member name is unterminated")
        name = raw_name[:-1].decode("utf-8")
        if name.startswith("./"):
            name = name[2:]
        if (not name or name.startswith("/") or "\\" in name or "\0" in name or
                any(piece in ("", "..") for piece in name.split("/")) or
                (name != "." and "." in name.split("/")) or name in entries):
            raise ValueError("duplicate or unsafe recovery member path")
        position += 110+name_size
        padding = (-position) % 4
        reader.exact(padding)
        position += padding
        if name == "TRAILER!!!":
            if size:
                raise ValueError("recovery CPIO trailer differs")
            while True:
                tail = reader.read(65536)
                if not tail:
                    break
                if any(tail):
                    raise ValueError("unexpected content after recovery CPIO trailer")
            break
        digest, data, remaining = hashlib.sha256(), bytearray(), size
        if name in wanted and size > 65536:
            raise ValueError("recovery metadata/startup file exceeds its bound")
        while remaining:
            chunk = reader.exact(min(remaining, 65536))
            digest.update(chunk)
            if name in wanted:
                data.extend(chunk)
            remaining -= len(chunk)
        entries[name] = {"sha256": digest.hexdigest(), "mode": mode, "uid": uid, "gid": gid,
                         "links": links, "bytes": size}
        if name in wanted:
            selected[name] = bytes(data)
        position += size
        padding = (-position) % 4
        reader.exact(padding)
        position += padding
    else:
        raise ValueError("recovery CPIO entry limit exceeded")
    if selected.get("etc/inittab") != INITTAB or selected.get("etc/dcentos/board_target") != b"am3-bb-s19jpro\n":
        raise ValueError("recovery startup/board identity differs")
    for name in wanted:
        entry = entries.get(name, {})
        if (not stat.S_ISREG(entry.get("mode", 0)) or entry["mode"] & 0o022 or
                entry["uid"] or entry["gid"] or entry["links"] != 1):
            raise ValueError("recovery startup/metadata file custody differs")
    try:
        manifest = json.loads(selected[METADATA], object_pairs_hook=unique_object)
    except (KeyError, ValueError) as exc:
        raise ValueError("packaged recovery runtime metadata absent") from exc
    if (not isinstance(manifest, dict) or set(manifest) != {"schema", "files", "automatic_installation"} or manifest["schema"] != PROFILE or
            manifest["automatic_installation"] is not False or not isinstance(manifest["files"], dict)):
        raise ValueError("recovery runtime profile differs")
    files = manifest["files"]
    service_names = [name for name in files if name.endswith("/dcent_toolbox/core/am3_bb_recovery_service.py")]
    if (len(service_names) != 1 or files.get("/init") != INIT_SHA256 or
            files.get("/usr/bin/dcent-bb-recovery-service") != ENTRY_SHA256 or
            files[service_names[0]] != SERVICE_SHA256 or "/"+HELPER not in files):
        raise ValueError("recovery init/service is not the reviewed fixed entry")
    for path, digest in files.items():
        if not isinstance(path, str) or not path.startswith("/") or path[1:] not in entries:
            raise ValueError("declared recovery file absent")
        entry = entries[path[1:]]
        if (entry["sha256"] != digest or not stat.S_ISREG(entry["mode"]) or entry["mode"] & 0o022 or
                entry["uid"] or entry["gid"] or entry["links"] != 1):
            raise ValueError("recovery source/helper file custody differs")
        parts = path[1:].split("/")
        for count in range(1, len(parts)):
            parent = entries.get("/".join(parts[:count]))
            if parent and (not stat.S_ISDIR(parent["mode"]) or parent["mode"] & 0o022 or parent["uid"] or parent["gid"]):
                raise ValueError("recovery source path has an aliased parent")
    if expected_helper_sha256 is not None and files["/"+HELPER] != expected_helper_sha256:
        raise ValueError("recovery helper differs from the signed transition helper")
    # Observe the one fixed owner/helper pair; filenames or a self-consistent
    # unpinned manifest do not establish reviewed capture code or a caller.
    owner_names = [name for name in entries if name == MAPPED_OWNER_LEAF or name.endswith("/"+MAPPED_OWNER_LEAF)]
    if len(owner_names) > 1:
        raise ValueError("mapped capture owner leaf is ambiguous")
    expected_owner = service_names[0][1:].rsplit("/", 1)[0]+"/am3_bb_mapped_capture_owner.py"
    owner_name = owner_names[0] if owner_names else None
    owner_key = "/"+owner_name if owner_name is not None else None
    helper_key = "/"+MAPPED_HELPER
    present = bool(owner_names or MAPPED_HELPER in entries or helper_key in files)
    complete = (owner_name == expected_owner and owner_key in files and
                MAPPED_HELPER in entries and helper_key in files and
                bool(entries[owner_name]["mode"] & stat.S_IRUSR) and
                entries[MAPPED_HELPER]["mode"] & (stat.S_IRUSR | stat.S_IXUSR) == (stat.S_IRUSR | stat.S_IXUSR))
    if paired_expectation and not complete:
        raise ValueError("mapped capture owner/helper pair absent, incomplete or not owner-readable/executable")
    pins_verified = False
    if paired_expectation:
        for name in (owner_name, MAPPED_HELPER):
            parts = name.split("/")
            for count in range(1, len(parts)):
                parent = entries.get("/".join(parts[:count]))
                if parent is not None and not parent["mode"] & stat.S_IXUSR:
                    raise ValueError("mapped capture parent lacks owner search permission")
        if (files[owner_key] != expected_mapped_owner_sha256 or
                files[helper_key] != expected_mapped_helper_sha256):
            raise ValueError("mapped capture owner/helper expected pins differ")
        pins_verified = True
    return {"schema": PROFILE, "cpio_bytes": reader.total, "cpio_entries": len(entries),
            "helper_sha256": files["/"+HELPER], "reviewed_startup": True, "automatic_installation": False,
            "mapped_capture": {"present": present, "complete": bool(complete), "pins_verified": pins_verified,
                               "expected_pins_supplied": paired_expectation, "owner_path": owner_key,
                               "owner_sha256": entries[owner_name]["sha256"] if owner_name is not None else None,
                               "helper_sha256": entries[MAPPED_HELPER]["sha256"] if MAPPED_HELPER in entries else None,
                               "service_routed": False, "write_authorized": False, "durable_backup": False}}
