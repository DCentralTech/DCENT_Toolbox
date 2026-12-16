# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Independent Classic AML container inspection and immutable host-file recovery.

This module has no device transport or flash writer. The held seven-MTD Classic
loader is distinct from the six-MTD S19k installer. An inspected candidate is an
unsigned local artifact, with resident entry and physical validation still open.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import tarfile
import zlib

SCHEMA = "dcentos.classic_aml_install_candidate.v1"
TARGET = "am3-s19jpro-aml"
PREFIX = "classic-aml-candidate/"
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_PACKAGE = 0x05000000 - 0x02200000
FIT_OFFSET = 0x100000
LOADER_NORMALIZED_SHA = "bcc85372794a0972ec341c1b8633e454affe789f1bdb9792c4f82f745b0f9e1c"
KERNEL_SHA = "db48af71c271687f4915a12fb0d7135f3700225078c868a916fef359d3e1225e"
DTB_SHA = "540c1770543d9620e106ea4287c2a534f5efd85c912e97d6be6295930506b257"
SOURCE_PACKAGE_SHA = "da95e907334bc620bf8559d939cceb431f4dd23a86b661aee2ed923799e34d9b"
BOUNDARIES = {
    "device_contact": "none", "persistent_install_authorized": False,
    "executable_entry_available": False, "resident_handler_acceptance": False,
    "physical_runtime_validation": False, "authenticated_git_release_provenance": False,
    "release_signature_verified": False, "publication": False,
}
PERSISTENCE = {"mtd_index": 6, "partition": "nvdata", "partition_bytes": 185 * 1024 * 1024,
               "ubi_volume": "nvdada_log", "runtime_application_writes_possible": True,
               "generic_s19k_writer_applicable": False}
RECEIPTS = ("build-terminal.json", "configure.json", "image-inputs.json", "native-build.json",
            "native-source-snapshot.json", "userspace-build.json", "userspace-inspection.json")


class ClassicCandidateError(ValueError):
    """Malformed, changed, or out-of-scope local artifact."""


def require(condition, message):
    if not condition:
        raise ClassicCandidateError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(data):
    return {"bytes": len(data), "sha256": sha(data)}


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def object_json(raw):
    def pairs(rows):
        value = {}
        for key, item in rows:
            require(key not in value, "duplicate JSON key: " + key)
            value[key] = item
        return value
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ClassicCandidateError("nonfinite JSON")))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ClassicCandidateError("invalid JSON") from error
    require(isinstance(value, dict), "JSON object required")
    return value


def _plain_path(path):
    require(not str(path).startswith("\\\\"), "UNC and device namespaces refused")
    path = Path(path).absolute()
    require(not any(p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction())
                    for p in (path, *path.parents)), "symlink/junction path refused")
    return path


def regular_bytes(path, limit=MAX_ARCHIVE):
    path = _plain_path(path)
    try:
        initial = path.lstat()
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, "single-link regular file required")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "single-link regular file required")
            require((before.st_dev, before.st_ino) == (initial.st_dev, initial.st_ino), "input changed before open")
            require(0 < before.st_size <= limit, "file exceeds size bound")
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "input changed while reading")
            require(len(raw) == before.st_size, "short file read")
        current = path.stat()
        require((current.st_dev, current.st_ino) == (before.st_dev, before.st_ino), "input path changed")
        return raw
    except OSError as error:
        raise ClassicCandidateError("cannot read regular file: " + str(path)) from error


def _table(polynomial):
    # Independent integer implementation of the held loader's MSB-first table.
    words = []
    for byte in range(256):
        value = byte << 24
        for _ in range(8):
            value = ((value << 1) ^ (polynomial if value & 0x80000000 else 0)) & 0xffffffff
        words.append(value)
    return struct.pack("<256I", *words)


def decode_container(raw):
    require(FIT_OFFSET < len(raw) <= MAX_PACKAGE, "container exceeds checked memory span")
    memory = bytearray(raw)
    def control(offset):
        state = 0x12e341
        words = []
        for at in range(offset + 16, offset + 96, 4):
            state = (state * 0x19660d + 0x3c6ef35f) & 0xffffffff
            word = struct.unpack_from("<I", memory, at)[0] ^ state
            struct.pack_into("<I", memory, at, word)
            words.append(word)
        return words
    for index, polynomial in enumerate((0x327b23c6, 0x643c9869, 0x66334873, 0x74b0dc51)):
        offset = index * 4096
        length = 16384 if index == 3 else 4096
        expected = [polynomial, 0x02200000 + offset + 4096, length] + [0] * 17
        if index:
            expected[16:19] = [1, 0x02200000 + offset - 4096, 4096]
        require(control(offset) == expected, "loader stage control differs")
        table = _table(polynomial)
        for at in range(length):
            key = table[at % 1024]
            position = offset + 4096 + at
            memory[position] = ((memory[position] ^ key) - key) & 255
    words = control(0x4000)
    length = len(raw) - FIT_OFFSET
    require(words == [0] * 4 + [0x6b8b4567, 0x02300000, length] + [0] * 9 +
            [1, 0x02203000, 4096, 0], "final loader control differs")
    normalized = memory[:FIT_OFFSET]
    normalized[0x4028:0x402c] = b"\0" * 4
    require(sha(normalized) == LOADER_NORMALIZED_SHA, "Classic executable prefix or exact padding differs")
    seed, cursor, index = 0x6b8b4567, FIT_OFFSET, 0
    table = _table(seed)
    while cursor < len(memory):
        first, second = table[index:index + 2]
        memory[cursor] = ((memory[cursor] ^ first) - second) & 255
        cursor += (second & 63) or 1
        index += 2
        if index == 1024:
            seed = ((seed + 0xe1ab71c0) & 0xffffffff) ^ 0x55aa55aa
            table, index = _table(seed), 0
    return bytes(memory)


def parse_fdt(raw):
    require(len(raw) >= 56, "short FDT")
    magic, size, start, strings_at, reserve, version, compatible, cpu, strings_size, tree_size = struct.unpack_from(
        ">10I", raw)
    require(magic == 0xd00dfeed and size == len(raw), "FDT total length/magic differs")
    require((reserve, version, compatible, cpu) == (40, 17, 16, 0), "unsupported FDT header")
    require(56 <= start < start + tree_size <= strings_at < strings_at + strings_size <= size,
            "FDT blocks overlap or exceed bounds")
    require(raw[40:56] == b"\0" * 16, "unexpected FIT memory reservation")
    strings, cursor, end = raw[strings_at:strings_at + strings_size], start, start + tree_size
    nodes, stack, positions = {}, [], {}
    while cursor + 4 <= end:
        token = struct.unpack_from(">I", raw, cursor)[0]
        cursor += 4
        if token == 1:
            stop = raw.find(b"\0", cursor, end)
            require(stop >= cursor, "unterminated FDT node")
            name = raw[cursor:stop].decode("ascii")
            require("/" not in name and (stack or name == ""), "invalid FDT node")
            stack.append(name)
            path = "/".join(stack) or "/"
            require(path not in nodes and len(stack) <= 12 and len(nodes) < 256, "duplicate/deep FDT node")
            nodes[path] = {}
            cursor = (stop + 4) & ~3
        elif token == 2:
            require(bool(stack), "unbalanced FDT")
            stack.pop()
        elif token == 3:
            require(bool(stack) and cursor + 8 <= end, "property outside node")
            length, offset = struct.unpack_from(">II", raw, cursor)
            cursor += 8
            require(cursor + length <= end and offset < len(strings), "FDT property exceeds bounds")
            stop = strings.find(b"\0", offset)
            require(stop >= offset, "unterminated FDT property name")
            name, path = strings[offset:stop].decode("ascii"), "/".join(stack) or "/"
            require(name and name not in nodes[path], "duplicate FDT property")
            nodes[path][name] = raw[cursor:cursor + length]
            positions[(path, name)] = cursor
            cursor = (cursor + length + 3) & ~3
        elif token == 4:
            continue
        else:
            require(token == 9 and not stack and cursor == end, "invalid FDT termination")
            return nodes, positions
    raise ClassicCandidateError("missing FDT terminator")


def gunzip(raw, limit):
    decoder = zlib.decompressobj(31)
    try:
        data = decoder.decompress(raw, limit + 1)
    except zlib.error as error:
        raise ClassicCandidateError("invalid gzip") from error
    require(len(data) <= limit and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
            "gzip exceeds bounds, truncated, or concatenated")
    return data


def cpio_entries(raw):
    entries, at = {}, 0
    while at + 110 <= len(raw):
        require(raw[at:at + 6] == b"070701", "newc header required")
        try:
            fields = [int(raw[at + 6 + i * 8:at + 14 + i * 8], 16) for i in range(13)]
        except ValueError as error:
            raise ClassicCandidateError("invalid newc fields") from error
        size, namesize = fields[6], fields[11]
        require(0 < namesize <= 4096 and at + 110 + namesize <= len(raw), "invalid CPIO name size")
        named = raw[at + 110:at + 110 + namesize]
        require(named[-1:] == b"\0" and b"\0" not in named[:-1], "invalid CPIO name")
        name = named[:-1].decode("utf-8")
        at = (at + 110 + namesize + 3) & ~3
        require(at + size <= len(raw), "truncated CPIO body")
        body = raw[at:at + size]
        at = (at + size + 3) & ~3
        if name == "TRAILER!!!":
            require(size == 0 and not any(raw[at:]), "invalid CPIO trailer")
            return entries
        require(name not in entries and not name.startswith("/") and ".." not in name.split("/")
                and "\\" not in name and len(entries) < 20000, "unsafe/duplicate CPIO path")
        entries[name] = (fields, body)
    raise ClassicCandidateError("missing CPIO trailer")


def archive_members(raw):
    require(0 < len(raw) <= MAX_ARCHIVE, "archive size bound")
    blobs = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                require(member.name.startswith(PREFIX), "unexpected candidate TAR prefix")
                name = member.name[len(PREFIX):]
                require(name not in blobs and member.isfile() and not member.pax_headers and
                        (member.mode, member.uid, member.gid, member.mtime) == (0o644, 0, 0, 0),
                        "duplicate/nonregular/noncanonical TAR member")
                require(0 < member.size <= MAX_PACKAGE and len(blobs) < 16, "TAR member bound")
                body = archive.extractfile(member).read()
                require(len(body) == member.size, "truncated TAR member")
                blobs[name] = body
            require(len(raw) >= archive.offset + 1024 and not any(raw[archive.offset:]),
                    "nonzero/short TAR end padding or concatenated archive")
    except (tarfile.TarError, OSError) as error:
        raise ClassicCandidateError("invalid candidate TAR") from error
    expected = {"CANDIDATE.json", "SOURCE_PRIVATE_BETA.json", "aml_boot_package.enc", "SIGNING_REQUEST.json"}
    expected.update("receipts/" + name for name in RECEIPTS)
    require(set(blobs) == expected, "candidate TAR member set differs")
    return blobs


def inspect_bytes(raw):
    """Fully replay actual container/runtime joins, without trusting verdict fields."""
    try:
        return _inspect_bytes(raw)
    except (KeyError, TypeError, IndexError, struct.error, UnicodeError, OverflowError) as error:
        raise ClassicCandidateError("malformed candidate structure: " + str(error)) from error


def _inspect_bytes(raw):
    blobs = archive_members(raw)
    manifest = object_json(blobs["CANDIDATE.json"])
    require(manifest["schema"] == SCHEMA and manifest["board_target"] == TARGET,
            "candidate target/schema differs")
    require(manifest["boundaries"] == BOUNDARIES and manifest["persistence"] == PERSISTENCE,
            "candidate authority/persistence differs")
    require(set(manifest["members"]) == set(blobs) - {"CANDIDATE.json", "SIGNING_REQUEST.json"},
            "manifest member set differs")
    for name, row in manifest["members"].items():
        require(pin(blobs[name]) == row, "candidate digest differs: " + name)
    signing = object_json(blobs["SIGNING_REQUEST.json"])
    require(signing == {"schema": "dcentos.detached_signing_request.v1", "artifact": "CANDIDATE.json",
                       "artifact_pin": pin(blobs["CANDIDATE.json"]), "algorithm": "Ed25519",
                       "signature": None, "release_key": "externally_pinned_dcentral_release_key_required",
                       "authenticated_git_release_provenance": False, "install_admission": False},
            "detached signing request differs")
    source = object_json(blobs["SOURCE_PRIVATE_BETA.json"])
    require(source["schema"] == "dcentos.classic_aml_private_beta.v1" and source["board_target"] == TARGET
            and source["runtime_lane"] == "ClassicAmlNativeSerial" and source["admitted_application_firmware"] == "0x89"
            and source["asic"] == "BM1362" and source["chips_per_populated_chain"] == 126,
            "source family/runtime differs")
    require(source["signature"] is None and all(source[name] is False for name in (
        "persistent_install_authorized", "authenticated_git_release_provenance", "physical_runtime_validation",
        "hardware_contact", "publication")), "source authority differs")
    require(source["factory_models"] == ["BHB42601", "BHB42621", "BHB42641"], "Classic factory models differ")
    source_archive = manifest["source_archive"]
    require(set(source_archive) == {"bytes", "sha256"} and type(source_archive["bytes"]) is int and
            0 < source_archive["bytes"] <= 384 * 1024 * 1024 and isinstance(source_archive["sha256"], str)
            and len(source_archive["sha256"]) == 64 and all(c in "0123456789abcdef" for c in source_archive["sha256"]),
            "source archive pin malformed")
    for name in RECEIPTS:
        require(pin(blobs["receipts/" + name]) == source["artifacts"]["receipts/" + name], "source receipt differs")
    records = {name: object_json(blobs["receipts/" + name]) for name in RECEIPTS}
    build, native, inspection, terminal, configure = (records[name] for name in (
        "userspace-build.json", "native-build.json", "userspace-inspection.json", "build-terminal.json", "configure.json"))
    require(native["exit_code"] == 0 and build["validation_error"] is None and build["sources_unchanged"] is True
            and configure["exit_code"] == 0 and configure["sources_unchanged"] is True
            and configure["validation_error"] is None, "unsuccessful build/configure")
    require((build["make_exit_code"], terminal["terminal_stage"]) in (
        (0, "completed_standard_make"), (2, "final_unsigned_package_gate_refusal"))
        and terminal["eligible_for_private_preparation"] is True
        and terminal["make_exit_code"] == build["make_exit_code"], "unaccepted terminal stage")
    for digest, name in (
        (terminal["build_receipt_sha256"], "userspace-build.json"),
        (inspection["build_receipt_sha256"], "userspace-build.json"),
        (inspection["configure_receipt_sha256"], "configure.json"),
        (inspection["image_input_receipt_sha256"], "image-inputs.json"),
        (build["input_receipt_sha256"], "image-inputs.json"),
        (configure["input_receipt_sha256"], "image-inputs.json"),
        (build["native"]["receipt_sha256"], "native-build.json"),
        (native["source_snapshot_manifest_sha256"], "native-source-snapshot.json"),
        (source["native_source_manifest_sha256"], "native-source-snapshot.json"),
        (source["native_build_receipt_sha256"], "native-build.json"),
        (source["build_terminal_receipt_sha256"], "build-terminal.json")):
        require(digest == sha(blobs["receipts/" + name]), "source receipt join differs: " + name)
    require(all(row == source["resolved_config_sha256"] for row in (
        inspection["resolved_config_sha256"], configure["resolved_config_sha256"], build["resolved_config_sha256"])),
        "resolved config differs")
    require(inspection["root_locked"] is True and build["resolved_root_locked"] is True
            and build["resolved_aarch64"] is True and inspection["hardware_contact"] is False
            and inspection["publication"] is False, "inspection runtime/scope differs")
    require(terminal["log_sha256"] == source["artifacts"]["receipts/userspace-build.log"]["sha256"] and
            terminal["log_bytes"] == source["artifacts"]["receipts/userspace-build.log"]["bytes"], "omitted log binding differs")
    require(manifest["source_boot_package_sha256"] == SOURCE_PACKAGE_SHA, "held boot identity differs")
    decoded = decode_container(blobs["aml_boot_package.enc"])
    fit = decoded[FIT_OFFSET:]
    nodes, positions = parse_fdt(fit)
    require(set(nodes) == {"/", "/images", "/images/kernel", "/images/kernel/hash", "/images/fdt",
                          "/images/fdt/hash", "/images/ramdisk", "/configurations", "/configurations/normal"},
            "FIT node set differs")
    require(nodes["/configurations"] == {"default": b"normal\0"} and
            {k: v for k, v in nodes["/configurations/normal"].items() if k != "description"} ==
            {"kernel": b"kernel\0", "fdt": b"fdt\0", "ramdisk": b"ramdisk\0"}, "FIT boot selection differs")
    components = {}
    for name, kind, compression in (("kernel", b"kernel\0", b"gzip\0"),
                                     ("fdt", b"flat_dt\0", b"none\0"),
                                     ("ramdisk", b"ramdisk\0", b"gzip\0")):
        node = nodes["/images/" + name]
        expected = {"data", "type", "arch", "compression"}
        if name != "fdt":
            expected.add("os")
            require(node["os"] == b"linux\0", "FIT OS differs")
        if name == "kernel":
            expected.update(("load", "entry"))
            require(node["load"] == node["entry"] == struct.pack(">I", 0x01080000), "kernel load/entry differs")
        require(set(node) == expected and node["type"] == kind and node["arch"] == b"arm64\0"
                and node["compression"] == compression, "FIT image properties differ")
        components[name] = node["data"]
        if name != "ramdisk":
            require(nodes["/images/" + name + "/hash"] == {"algo": b"sha1\0", "value": hashlib.sha1(node["data"]).digest()},
                    "FIT SHA1 differs")
    require(sha(components["kernel"]) == KERNEL_SHA and sha(components["fdt"]) == DTB_SHA, "kernel/DTB identity differs")
    kernel = gunzip(components["kernel"], 16 * 1024 * 1024)
    require(pin(kernel) == source["artifacts"]["boot/kernel"] and
            pin(components["fdt"]) == source["artifacts"]["boot/devicetree.dtb"], "source boot components differ")
    ramdisk = components["ramdisk"]
    require(pin(ramdisk) == source["artifacts"]["payloads/rootfs.cpio.gz"], "source ramdisk differs")
    try:
        header = bytes.fromhex(manifest["source_uimage_header_hex"])
    except ValueError as error:
        raise ClassicCandidateError("invalid uImage header encoding") from error
    require(len(header) == 64, "uImage header size")
    fields = struct.unpack(">7I4B32s", header)
    require(fields[0] == 0x27051956 and zlib.crc32(header[:4] + b"\0" * 4 + header[8:]) == fields[1]
            and fields[3] == len(ramdisk) and fields[6] == zlib.crc32(ramdisk)
            and (fields[4], fields[5], *fields[7:11]) == (0, 0, 5, 22, 3, 1), "uImage header/CRC differs")
    require(pin(header + ramdisk) == source["artifacts"]["payloads/uImage_rootfs.bin"], "source uImage digest differs")
    entries = cpio_entries(gunzip(ramdisk, 192 * 1024 * 1024))
    native_rows = {Path(row["path"]).name: row for row in native["artifacts"]}
    runtime = {}
    for name, destination in (("dcentrald", "usr/local/bin/dcentrald"), ("dcentos-init", "sbin/init")):
        fields, body = entries[destination]
        require(stat.S_ISREG(fields[1]) and fields[1] & 0o777 == 0o755 and fields[2:4] == [0, 0], "runtime metadata differs")
        require(sha(body) == native_rows[name]["sha256"] and len(body) == native_rows[name]["bytes"], "native binary differs")
        require(body[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", body, 18)[0] == 183, "AArch64 ELF required")
        phoff, phsize, phnum = struct.unpack_from("<Q", body, 32)[0], struct.unpack_from("<H", body, 54)[0], struct.unpack_from("<H", body, 56)[0]
        require(phsize == 56 and 0 < phnum <= 128 and phoff + phnum * phsize <= len(body), "invalid ELF program headers")
        require(all(struct.unpack_from("<I", body, phoff + i * phsize)[0] not in (2, 3) for i in range(phnum)),
                "dynamic/interpreter runtime refused")
        runtime[destination] = pin(body)
    require(sha(entries["etc/dcentrald.toml"][1]) == build["native"]["image_config_sha256"], "runtime config differs")
    root_passwords = [line.split(":")[1] for line in entries["etc/shadow"][1].decode().splitlines() if line.startswith("root:")]
    require(len(root_passwords) == 1 and root_passwords[0].startswith(("!", "*")), "root password not locked")
    critical = ("etc/dcentos-early-init.sh", "etc/init.d/S37board_setup", "etc/init.d/S45persistent",
                "etc/init.d/S46post-install", "etc/init.d/S50dropbear", "etc/init.d/S82dcentrald",
                "etc/init.d/S99upgrade", "usr/libexec/dcentos/classic-aml-storage.py", "usr/sbin/dcent-enable-ssh")
    require(all(name in entries for name in critical), "Classic persistent runtime prerequisite missing")
    image_rows = records["image-inputs.json"]["files"]
    require(len({row["path"] for row in image_rows}) == len(image_rows), "duplicate image source path")
    runtime_sources = {}
    for name in critical:
        fields, body = entries[name]
        require(stat.S_ISREG(fields[1]) and fields[1] & 0o777 == 0o755 and fields[2:5] == [0, 0, 1]
                and b"\r\n" not in body, "critical startup file metadata/line endings differ")
        matches = [row["path"] for row in image_rows if row["path"].endswith("/rootfs-overlay/" + name)
                   and ("/board/amlogic/" in row["path"] or "/board/common/" in row["path"])
                   and row["sha256"] == sha(body)]
        require(len(matches) == 1, "critical runtime/source join differs: " + name)
        runtime_sources[name] = {"source": matches[0], **pin(body)}
    require(b"classic-aml-storage.py early" in entries["etc/dcentos-early-init.sh"][1]
            and b"classic-aml-storage.py check" in entries["etc/init.d/S45persistent"][1]
            and b"nvdada_log" in entries["usr/libexec/dcentos/classic-aml-storage.py"][1], "Classic storage composition differs")
    spans = {"kernel": [0x01080000, 0x01080000 + len(kernel)],
             "loader": [0x02200000, 0x02300000], "fit": [0x02300000, 0x02200000 + len(decoded)],
             "secmon": [0x05000000, 0x05400000], "ramoops": [0x07400000, 0x07500000]}
    require(spans["kernel"][1] <= spans["loader"][0] and spans["fit"][1] <= spans["secmon"][0], "known memory spans overlap")
    require(manifest["known_memory_spans"] == spans, "declared memory spans differ")
    return {"schema": SCHEMA, "board_target": TARGET, "status": "local_candidate_verified_entry_pending",
            "archive": pin(raw), "container": pin(blobs["aml_boot_package.enc"]),
            "source_archive": manifest["source_archive"], "manifest": pin(blobs["CANDIDATE.json"]),
            "native_source_manifest_sha256": source["native_source_manifest_sha256"],
            "runtime": runtime, "runtime_sources": runtime_sources, "cpio_entries": len(entries), "known_memory_spans": spans,
            "source_archive_digest_reconstructed": False,
            "initrd_relocation_proven": False, "persistence": PERSISTENCE, **BOUNDARIES}


def inspect_candidate(path):
    return inspect_bytes(regular_bytes(path))


def _write_new(path, raw):
    path = _plain_path(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as error:
        raise ClassicCandidateError("cannot create new regular file: " + str(path)) from error


def _sync_directory(path):
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def prepare_candidate(candidate, output, *, original=None, expected_original_sha256=None, fault=None):
    """Stage immutable candidate/original regular files; publish a commit last.

    Incomplete directories are retained for diagnosis and never accepted by
    recovery. Updating stages two exact artifacts; it does not alter either.
    """
    candidate_raw = regular_bytes(candidate)
    candidate_report = inspect_bytes(candidate_raw)
    original_raw = None
    if original is not None:
        require(isinstance(expected_original_sha256, str), "update requires expected original SHA256")
        original_raw = regular_bytes(original)
        require(sha(original_raw) == expected_original_sha256, "original compare-and-swap identity differs")
        inspect_bytes(original_raw)
    else:
        require(expected_original_sha256 is None, "original digest without original artifact")
    output = _plain_path(output)
    try:
        output.mkdir(mode=0o700)
    except OSError as error:
        raise ClassicCandidateError("new output directory required") from error
    if original_raw is not None:
        _write_new(output / "original.tar", original_raw)
    if fault:
        fault("original_preserved")
    _write_new(output / "candidate.tar", candidate_raw)
    if fault:
        fault("candidate_written")
    require(regular_bytes(output / "candidate.tar") == candidate_raw, "staged candidate changed")
    if original_raw is not None:
        require(regular_bytes(output / "original.tar") == original_raw, "staged original changed")
    transaction = {"schema": "dcentos.classic_aml_host_transaction.v1", "operation": "update" if original_raw else "prepare",
                   "candidate": pin(candidate_raw), "original": pin(original_raw) if original_raw else None,
                   "candidate_manifest": candidate_report["manifest"], "boundaries": BOUNDARIES}
    _write_new(output / "COMMITTED.json", canonical(transaction))
    _sync_directory(output)
    _sync_directory(output.parent)
    return {"directory": str(output), "transaction": transaction, "status": "host_files_prepared", **BOUNDARIES}


def recover_candidate(transaction_directory, output):
    """Restore the exact preserved original to a new host file after replay."""
    directory = _plain_path(transaction_directory)
    output = _plain_path(output)
    require(output.resolve() != directory.resolve() and directory.resolve() not in output.resolve().parents,
            "recovery output must be outside transaction directory")
    require(directory.is_dir(), "transaction directory required")
    require({p.name for p in directory.iterdir()} == {"COMMITTED.json", "original.tar", "candidate.tar"},
            "complete update transaction required")
    record = object_json(regular_bytes(directory / "COMMITTED.json", 65536))
    require(record["schema"] == "dcentos.classic_aml_host_transaction.v1" and record["operation"] == "update"
            and record["boundaries"] == BOUNDARIES, "transaction contract differs")
    original, candidate = regular_bytes(directory / "original.tar"), regular_bytes(directory / "candidate.tar")
    require(pin(original) == record["original"] and pin(candidate) == record["candidate"], "transaction artifacts changed")
    inspect_bytes(original)
    require(inspect_bytes(candidate)["manifest"] == record["candidate_manifest"], "transaction candidate manifest differs")
    _write_new(output, original)
    require(regular_bytes(output) == original, "recovery readback differs")
    return {"status": "original_host_file_restored", "output": str(output), "artifact": pin(original), **BOUNDARIES}
