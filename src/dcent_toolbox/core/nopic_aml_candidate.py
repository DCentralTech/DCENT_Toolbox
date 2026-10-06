# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact A126/Plus120 compact artifacts and immutable host-file transactions.

The accepted inputs are the retained native21/API4 private images. Reconstructing
their entire TAR digest binds all included source receipts and payload bytes.
This host format provides no boot loader, entry, device transport or MTD writer.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import stat
import struct
import tarfile
import zlib

# Share only existing bounded byte/file primitives; Classic format and admission
# contracts remain untouched and are never used to identify a NoPIC package.
from .classic_aml_candidate import (
    ClassicCandidateError, _plain_path, _sync_directory, _write_new,
    canonical, cpio_entries, gunzip, object_json, pin, regular_bytes, sha,
)

SCHEMA = "dcentos.nopic_aml_install_candidate.v1"
PREFIX = "nopic-aml-candidate/"
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_SOURCE = 96 * 1024 * 1024
MAX_UIMAGE = 40 * 1024 * 1024  # Package resource limit; no flash geometry.
MAX_KERNEL = 16 * 1024 * 1024
MAX_CPIO = 192 * 1024 * 1024
PROFILES = {
    "am3-s19jproa": {
        "platform": "am3-aml-s19jproa", "model": "s19jpro-a",
        "source_archive": {"bytes": 77240320, "sha256": "c6c140ec5ad2f2263803ae76613c0b3028666dd79f0387b5948205ffed6c9e38"},
    },
    "am3-s19jproplus": {
        "platform": "am3-aml-s19jproplus", "model": "s19jpro-plus",
        "source_archive": {"bytes": 77240320, "sha256": "9d17d49b5dad44ac256a4e934f10a3059eac036a846f4624cd42eb4b7c2df4be"},
    },
}
BOUNDARIES = {
    "device_contact": "none", "persistent_install_authorized": False,
    "executable_entry_available": False, "physical_runtime_validation": False,
    "authenticated_git_release_provenance": False, "release_signature_verified": False,
    "publication": False, "generic_s19k_writer_applicable": False,
    "classic_entry_applicable": False,
}
FORMAT = {"kernel": "single_bounded_gzip", "rootfs": "original_uimage_gzip_newc",
          "source_archive_reconstruction": "sorted_ustar_10240_record_v1"}
RECEIPTS = ("build.json", "image-inputs.json", "inspection.json", "native-build.json", "ssh-api-tests.json")
MEMBERS = {"CANDIDATE.json", "SOURCE_PRIVATE_BETA.json", "SOURCE_SHA256SUMS",
           "payloads/kernel.gz", "payloads/devicetree.dtb", "payloads/fw-info", "payloads/uImage_rootfs.bin"}
MEMBERS.update("receipts/" + name for name in RECEIPTS)
SOURCE_MEMBERS = {"PRIVATE_BETA.json", "SHA256SUMS", "kernel", "devicetree.dtb", "fw-info",
                  "rootfs.cpio.gz", "uImage_rootfs.bin"}
SOURCE_MEMBERS.update("evidence/" + name for name in RECEIPTS)
TRANSACTION_SCHEMA = "dcentos.nopic_aml_host_transaction.v1"


class NoPicCandidateError(ValueError):
    """Changed, malformed or unsupported exact-target artifact."""


def require(condition, message):
    if not condition:
        raise NoPicCandidateError(message)


def _header(name, size):
    """Encode the held source TAR header without invoking its TAR producer."""
    encoded = name.encode("ascii")
    require(0 < len(encoded) < 100 and 0 < size <= MAX_SOURCE, "source TAR header bound")
    header = bytearray(512)
    for at, width, value in ((0, 100, encoded), (100, 8, b"0000644"),
                             (108, 8, b"0000000"), (116, 8, b"0000000"),
                             (124, 12, ("%011o" % size).encode()), (136, 12, b"00000000000")):
        header[at:at + width] = value.ljust(width, b"\0")
    header[148:156] = b" " * 8
    header[156] = 48
    header[257:265] = b"ustar\x0000"
    header[148:156] = ("%06o\0 " % sum(header)).encode()
    return bytes(header)


def source_archive_pin(target, blobs):
    require(target in PROFILES and set(blobs) == SOURCE_MEMBERS, "source target/member set differs")
    digest, size = hashlib.sha256(), 0
    for name in sorted(blobs):
        body = blobs[name]
        header = _header(target + "-private-beta/" + name, len(body))
        padding = b"\0" * (-len(body) % 512)
        digest.update(header)
        digest.update(body)
        digest.update(padding)
        size += 512 + len(body) + len(padding)
    padding = 10240 - size % 10240
    if padding < 1024:
        padding += 10240
    digest.update(b"\0" * padding)
    return {"bytes": size + padding, "sha256": digest.hexdigest()}


def archive_members(raw):
    require(0 < len(raw) <= MAX_ARCHIVE, "candidate archive size bound")
    blobs, offset = {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                require(member.name.startswith(PREFIX), "NoPIC candidate TAR prefix required")
                name = member.name[len(PREFIX):]
                require(name in MEMBERS and name not in blobs and member.isfile()
                        and not member.pax_headers, "unknown/duplicate/nonregular TAR member")
                limit = MAX_UIMAGE if name.endswith("uImage_rootfs.bin") else MAX_KERNEL if name.endswith("kernel.gz") else 1024 * 1024
                require(0 < member.size <= limit and member.offset == offset, "TAR member size/offset bound")
                require(raw[offset:offset + 512] == _header(member.name, member.size), "noncanonical TAR header")
                body = archive.extractfile(member).read()
                require(len(body) == member.size, "truncated TAR body")
                end = offset + 512 + member.size
                offset = (end + 511) & ~511
                require(not any(raw[end:offset]), "nonzero member padding")
                blobs[name] = body
            require(set(blobs) == MEMBERS, "candidate member set differs")
            require(len(raw) % 10240 == 0 and 1024 <= len(raw) - offset <= 11264
                    and not any(raw[offset:]), "TAR termination differs")
    except (tarfile.TarError, OSError) as error:
        raise NoPicCandidateError("invalid candidate TAR") from error
    return blobs


def _regular_entry(entries, name, mode):
    fields, body = entries[name]
    require(stat.S_ISREG(fields[1]) and fields[1] & 0o7777 == mode
            and fields[2:5] == [0, 0, 1], "runtime metadata differs: " + name)
    for parent in Path(name).parents:
        if str(parent) == ".":
            continue
        pfields, _ = entries[parent.as_posix()]
        require(stat.S_ISDIR(pfields[1]) and pfields[2:4] == [0, 0]
                and not pfields[1] & 0o022, "unprotected runtime parent: " + parent.as_posix())
    return body


def _static_elf(body):
    require(len(body) >= 64 and body[:6] == b"\x7fELF\x02\x01"
            and struct.unpack_from("<H", body, 18)[0] == 183, "AArch64 ELF required")
    at = struct.unpack_from("<Q", body, 32)[0]
    width, count = struct.unpack_from("<HH", body, 54)
    require(width == 56 and 0 < count <= 128 and at + width * count <= len(body), "ELF header bounds")
    loads = 0
    for i in range(count):
        kind, flags, offset, address, physical, size, memory, alignment = struct.unpack_from("<II6Q", body, at + i * width)
        require(kind not in (2, 3), "dynamic/interpreter native ELF refused")
        if kind == 1:
            require(size <= memory and offset + size <= len(body), "ELF load extent differs")
            loads += 1
    require(loads > 0, "ELF load required")


def _inspect_bytes(raw, expected_target):
    blobs = archive_members(raw)
    manifest = object_json(blobs["CANDIDATE.json"])
    require(set(manifest) == {"schema", "board_target", "platform", "source_archive", "members", "boundaries", "format"},
            "candidate manifest fields differ")
    target = manifest["board_target"]
    require(target in PROFILES and (expected_target is None or target == expected_target), "exact NoPIC target differs")
    profile = PROFILES[target]
    require(manifest["schema"] == SCHEMA and manifest["platform"] == profile["platform"], "schema/platform differs")
    require(manifest["boundaries"] == BOUNDARIES and manifest["format"] == FORMAT, "format/authority differs")
    require(manifest["source_archive"] == profile["source_archive"], "unreviewed source archive")
    require(manifest["members"] == {name: pin(body) for name, body in blobs.items() if name != "CANDIDATE.json"},
            "candidate member digest differs")
    kernel = gunzip(blobs["payloads/kernel.gz"], MAX_KERNEL)
    image = blobs["payloads/uImage_rootfs.bin"]
    require(64 < len(image) <= MAX_UIMAGE, "uImage resource bound")
    h = struct.unpack(">7I4B32s", image[:64])
    ramdisk = image[64:]
    require(h[0] == 0x27051956 and h[1] == zlib.crc32(image[:4] + b"\0" * 4 + image[8:64])
            and h[3] == len(ramdisk) and h[6] == zlib.crc32(ramdisk)
            and (h[4], h[5], *h[7:11]) == (0, 0, 5, 22, 3, 1), "uImage header/CRC differs")
    original = {"PRIVATE_BETA.json": blobs["SOURCE_PRIVATE_BETA.json"], "SHA256SUMS": blobs["SOURCE_SHA256SUMS"],
                "kernel": kernel, "devicetree.dtb": blobs["payloads/devicetree.dtb"],
                "fw-info": blobs["payloads/fw-info"], "rootfs.cpio.gz": ramdisk, "uImage_rootfs.bin": image}
    original.update({"evidence/" + name: blobs["receipts/" + name] for name in RECEIPTS})
    reconstructed = source_archive_pin(target, original)
    require(reconstructed == profile["source_archive"], "complete reconstructed source archive differs")
    source = object_json(original["PRIVATE_BETA.json"])
    require(source["schema"] == "dcentos.nopic_aml_private_beta.v1" and source["board_target"] == target
            and source["platform"] == profile["platform"], "private source identity differs")
    require(source["payloads"] == {name: pin(body) for name, body in original.items() if name not in ("PRIVATE_BETA.json", "SHA256SUMS")},
            "private source payload digest differs")
    require(original["SHA256SUMS"] == "".join(sha(original[name]) + "  " + name + "\n"
            for name in sorted(original) if name != "SHA256SUMS").encode(), "source checksum list differs")
    require(all(source[name] is False for name in ("release_signed", "published", "physical_runtime_validated", "hardware_contact"))
            and all(source[name] is None for name in ("installer", "boot_selector", "persistent_writer")), "private source authority differs")
    require(object_json(original["fw-info"])["model"] == profile["model"], "donor model identity differs")
    require(len(kernel) == 14960648 and kernel[56:60] == b"ARM\x64"
            and struct.unpack_from("<QQ", kernel, 8) == (0x01080000, 0x00f2b000), "held Image header differs")
    dtb = original["devicetree.dtb"]
    require(len(dtb) == 20945 and struct.unpack_from(">II", dtb) == (0xd00dfeed, len(dtb)), "held DTB header differs")
    records = {name: object_json(blobs["receipts/" + name]) for name in RECEIPTS}
    build, inputs, inspection, native, api = (records[name] for name in RECEIPTS)
    require(all(record["board_target"] == target and record["platform"] == profile["platform"]
                for record in (build, inputs, inspection)), "source receipt target differs")
    require(build["sources_unchanged"] is True and build["validation_error"] is None
            and build["resolved_aarch64"] is True and build["resolved_root_locked"] is True
            and inspection["root_locked"] is True and native["exit_code"] == api["exit_code"] == 0,
            "source build/runtime validation differs")
    require(source["terminal_stage"] == "final_unsigned_package_gate_refusal" and source["make_exit_code"] == build["make_exit_code"] == 2,
            "retained unsigned build terminal differs")
    for digest, name in ((inspection["build_receipt_sha256"], "build.json"),
                         (inspection["input_receipt_sha256"], "image-inputs.json"),
                         (build["input_receipt_sha256"], "image-inputs.json"),
                         (build["native"]["receipt_sha256"], "native-build.json"),
                         (build["native"]["ssh_api"]["receipt_sha256"], "ssh-api-tests.json"),
                         (inspection["ssh_api_receipt_sha256"], "ssh-api-tests.json")):
        require(digest == sha(blobs["receipts/" + name]), "receipt join differs: " + name)
    require(inspection["native_source_manifest_sha256"] == build["native"]["source_manifest_sha256"]
            == native["source_snapshot_manifest_sha256"], "native source manifest binding differs")
    entries = cpio_entries(gunzip(ramdisk, MAX_CPIO))
    require(len(entries) == inspection["cpio_entry_count"], "CPIO entry count differs")
    native_rows = {Path(row["path"]).name: row for row in native["artifacts"]}
    runtime = {}
    for name, destination in (("dcentrald", "usr/local/bin/dcentrald"), ("dcentos-init", "sbin/init")):
        body = _regular_entry(entries, destination, 0o755)
        require(pin(body) == {key: native_rows[name][key] for key in ("bytes", "sha256")}, "actual native ELF differs")
        _static_elf(body)
        runtime[destination] = pin(body)
    for name, value in (("etc/dcentos-platform", profile["platform"]), ("etc/dcentos/board_target", target)):
        require(_regular_entry(entries, name, 0o644) == (value + "\n").encode(), "actual model marker differs")
    config = _regular_entry(entries, "etc/dcentrald.toml", 0o644)
    require(sha(config) == build["native"]["image_config_sha256"], "native model configuration differs")
    shadow = _regular_entry(entries, "etc/shadow", 0o600).decode()
    roots = [row.split(":")[1] for row in shadow.splitlines() if row.startswith("root:")]
    require(len(roots) == 1 and roots[0].startswith(("!", "*")), "root account not locked")
    runtime_sources = {}
    for name, digest in inspection["source_checks"].items():
        body = _regular_entry(entries, name, 0o755)
        require(sha(body) == digest and b"\r\n" not in body, "actual startup content differs: " + name)
        matches = [row for row in inputs["files"] if row["path"].endswith("/rootfs-overlay/" + name)
                   and row["sha256"] == digest and row["bytes"] == len(body)]
        require(len(matches) >= 1, "staged startup/source join missing: " + name)
        runtime_sources[name] = {"artifact": pin(body), "matching_staged_sources": [row["path"] for row in matches]}
    require("usr/libexec/dcentos/bm1362-nopic-storage.py" in runtime_sources, "NoPIC storage runtime missing")
    for name, digest in inspection["dashboard_checks"].items():
        matches = [key for key in entries if key.endswith("/" + name)
                   and stat.S_ISREG(entries[key][0][1]) and sha(entries[key][1]) == digest]
        require(len(matches) == 1, "actual sealed dashboard member differs: " + name)
    return {"schema": SCHEMA, "board_target": target, "platform": profile["platform"],
            "status": "local_nopic_candidate_verified", "archive": pin(raw), "manifest": pin(blobs["CANDIDATE.json"]),
            "source_archive": reconstructed, "source_archive_digest_reconstructed": True,
            "native_checkpoint": 21, "ssh_api_evidence_version": 4,
            "native_source_manifest_sha256": native["source_snapshot_manifest_sha256"],
            "external_native_source_snapshot_rehashed": False,
            "runtime": runtime, "runtime_sources": runtime_sources, "cpio_entries": len(entries),
            "retained_ext4": source["retained_ext4"], "ext4_in_candidate": False, **BOUNDARIES}


def inspect_bytes(raw, *, expected_target=None):
    try:
        return _inspect_bytes(raw, expected_target)
    except (ClassicCandidateError, KeyError, TypeError, IndexError, struct.error, UnicodeError, OverflowError) as error:
        raise NoPicCandidateError("malformed NoPIC candidate: " + str(error)) from error


def inspect_candidate(path, *, expected_target=None):
    return inspect_bytes(regular_bytes(path, MAX_ARCHIVE), expected_target=expected_target)


def prepare_candidate(candidate, output, *, expected_target, original=None, expected_original_sha256=None, fault=None):
    """Create a new immutable host transaction; update preserves the exact original."""
    require(expected_target in PROFILES, "explicit exact NoPIC target required")
    raw = regular_bytes(candidate, MAX_ARCHIVE)
    report = inspect_bytes(raw, expected_target=expected_target)
    old = None
    if original is not None:
        old = regular_bytes(original, MAX_ARCHIVE)
        require(sha(old) == expected_original_sha256, "original compare-and-swap identity differs")
        inspect_bytes(old, expected_target=expected_target)
    else:
        require(expected_original_sha256 is None, "original digest without original")
    output = _plain_path(output)
    try:
        output.mkdir(mode=0o700)
    except OSError as error:
        raise NoPicCandidateError("new output directory required") from error
    def checkpoint(name):
        if fault:
            fault(name)
    if old is not None:
        _write_new(output / "original.tar", old)
    checkpoint("original_preserved")
    _write_new(output / "candidate.tar", raw)
    checkpoint("candidate_written")
    require(regular_bytes(output / "candidate.tar") == raw, "staged candidate changed")
    if old is not None:
        require(regular_bytes(output / "original.tar") == old, "staged original changed")
    checkpoint("files_verified")
    transaction = {"schema": TRANSACTION_SCHEMA, "board_target": expected_target,
                   "operation": "update" if old is not None else "prepare", "candidate": pin(raw),
                   "original": pin(old) if old is not None else None,
                   "candidate_manifest": report["manifest"], "boundaries": BOUNDARIES}
    _write_new(output / "COMMITTED.json", canonical(transaction))
    checkpoint("commit_written")
    require(object_json(regular_bytes(output / "COMMITTED.json", 65536)) == transaction, "commit readback differs")
    require(regular_bytes(output / "candidate.tar") == raw, "committed candidate changed")
    if old is not None:
        require(regular_bytes(output / "original.tar") == old, "committed original changed")
    _sync_directory(output)
    _sync_directory(output.parent)
    return {"status": "host_files_prepared", "directory": str(output), "transaction": transaction, **BOUNDARIES}


def recover_candidate(transaction_directory, output, *, expected_target):
    """Revalidate both target-matched artifacts and copy the original to a new file."""
    require(expected_target in PROFILES, "explicit exact NoPIC target required")
    directory = _plain_path(transaction_directory)
    require(directory.is_dir() and {p.name for p in directory.iterdir()} == {"COMMITTED.json", "original.tar", "candidate.tar"},
            "complete update transaction required")
    record = object_json(regular_bytes(directory / "COMMITTED.json", 65536))
    require(set(record) == {"schema", "board_target", "operation", "candidate", "original", "candidate_manifest", "boundaries"}
            and record["schema"] == TRANSACTION_SCHEMA and record["board_target"] == expected_target
            and record["operation"] == "update" and record["boundaries"] == BOUNDARIES, "transaction contract differs")
    old, raw = regular_bytes(directory / "original.tar"), regular_bytes(directory / "candidate.tar")
    require(pin(old) == record["original"] and pin(raw) == record["candidate"], "transaction artifacts changed")
    inspect_bytes(old, expected_target=expected_target)
    require(inspect_bytes(raw, expected_target=expected_target)["manifest"] == record["candidate_manifest"], "transaction manifest differs")
    _write_new(output, old)
    require(regular_bytes(output) == old, "recovered file differs")
    _sync_directory(Path(output).absolute().parent)
    return {"status": "original_host_file_restored", "board_target": expected_target,
            "output": str(output), "artifact": pin(old), **BOUNDARIES}
