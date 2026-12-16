# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate immutable current SD firmware with separately retained user data.

The publisher still signs the complete pristine release image. A small, bounded
pristine-data gzip reconstructs that exact image for the unchanged release
reader. Operator data has its own complete filesystem validation; it is never
described as publisher-signed. This module opens ordinary files only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path
import tempfile
import zlib

from . import current_native_release
from . import current_am2_sd_layout
from . import bm1396_sd_media
from . import retained_stock_zynq_sd_data as stock_data
from . import zynq_native_sd_card
from .native_sd_image import _unique
from .sparse_output import write_sparse_chunks
from .retained_native_sd_data import IMAGE_BYTES as DATA_BYTES, RetainedNativeData
from .zynq_native_sd_card import _snapshot

SCHEMA = "dcentos.current-sd-retained-data/v1"
PROFILE = "dcentos.toolbox.current-signed-sd-update/v1"
PRESERVED_SCHEMA = "dcentos.current-sd-retained-data/v2"
PRESERVED_PROFILE = "dcentos.toolbox.current-signed-sd-update/v2"
DATA_POLICY = "preserve-byte-exact"
MAX_IMAGE = 512 * 1024**2
MAX_GZIP = DATA_BYTES + 1024**2
SOURCE_SUFFIX = ".release-manifest.json"
TEMPLATE_SUFFIX = ".pristine-data.ext4.gz"
BACKUP_SUFFIX = ".prior-dcentrald.gz"
SUFFIXES = (("", MAX_IMAGE), (".manifest.json", 1024**2),
            (SOURCE_SUFFIX, 1024**2), (".sig", 64),
            (".runtime-image.json", 4096), (".runtime-image.sig", 64),
            (TEMPLATE_SUFFIX, MAX_GZIP))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(document):
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()


def decode_gzip(raw, expected_bytes):
    """Exactly one complete bounded gzip member, including CRC/ISIZE checks."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_GZIP:
        raise ValueError("bounded pristine/backup gzip required")
    if type(expected_bytes) is not int or not 0 <= expected_bytes <= DATA_BYTES:
        raise ValueError("bounded exact decoded byte count required")
    try:
        decoder = zlib.decompressobj(31)
        body = decoder.decompress(raw, expected_bytes + 1)
    except zlib.error as error:
        raise ValueError("invalid retained-data gzip: " + str(error)) from error
    if (len(body) != expected_bytes or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail):
        raise ValueError("one complete exact-size retained-data gzip required")
    return body


def compress(raw):
    compressor = zlib.compressobj(9, zlib.DEFLATED, 31)
    result = compressor.compress(raw) + compressor.flush()
    if decode_gzip(result, len(raw)) != raw:
        raise ValueError("retained-data gzip roundtrip differs")
    return result


def data_bounds(source, document):
    """Geometry is selected only after the exact source has authenticated."""
    if not isinstance(document, dict):
        raise ValueError("authenticated native partition manifest object required")
    partitions = document.get("partitions")
    if document.get("schema") == bm1396_sd_media.SCHEMA:
        expected = [{"index": i+1, "start_sector": start, "sectors": count, "type": kind}
                    for i,(start,count,kind) in enumerate(bm1396_sd_media.PARTITIONS)]
        if (document.get("board_target") not in bm1396_sd_media.TARGETS
                or len(source) != bm1396_sd_media.IMAGE_BYTES or partitions != expected):
            raise ValueError("exact authenticated BM1396 data geometry required")
        partitions = [list(part) for part in bm1396_sd_media.PARTITIONS]
    if (not isinstance(partitions, list) or not 2 <= len(partitions) <= 4
            or any(not isinstance(part, list) or len(part) != 3
                   or any(type(value) is not int for value in part)
                   for part in partitions)):
        raise ValueError("authenticated native partition geometry required")
    start, sectors, kind = partitions[-1]
    offset = start * 512
    if (start < 2048 or sectors * 512 != DATA_BYTES or kind != 0x83
            or offset + DATA_BYTES > len(source)):
        raise ValueError("authenticated separate 64MiB native data partition required")
    if document.get("artifacts", {}).get("data.ext4") != pin(source[offset:offset + DATA_BYTES]):
        raise ValueError("authenticated pristine data artifact differs from geometry")
    return offset


def data_reader(raw, identity, *, require_bundled=False, target=None):
    if target in bm1396_sd_media.TARGETS:
        from .retained_bm1396_sd_data import RetainedBm1396Data
        filesystem = RetainedBm1396Data(raw, identity)
    elif target in stock_data.TARGETS:
        filesystem = stock_data.reader_for_target(target)(raw, identity)
    else:
        filesystem = RetainedNativeData(raw, identity)
    report = filesystem.inspect()
    names = {bytes.fromhex(name): row for name, row in report["inventory"].items()}
    # An interrupted persistent deploy can restore its old binary at startup.
    # Preserve it and ask the operator to complete that existing recovery first.
    pending = [name for name in names if name == b".dcent-deploy-recovery/.deploy-lease"
               or name.startswith(b".dcent-deploy-recovery/.deploy-lease/")
               or (name.startswith(b".dcent-deploy-recovery/")
                   and name.rsplit(b"/", 1)[-1] == b"persistent-transaction.state")]
    if pending:
        raise ValueError("Complete the existing pending persistent-deploy recovery before preparing this SD update; the original snapshot is unchanged")
    if require_bundled and b"dcentrald" in names:
        raise ValueError("prepared update must select the new bundled daemon; managed /data/dcentrald remains")
    return filesystem, report, names


def retained_daemon_selection(filesystem, names):
    """Recognize inert compatibility data without sourcing operator shell.

    The audited native S82 sources this path before selecting the daemon.
    Only the two literal compatibility assignments can inherit the v2 policy.
    Unknown content keeps the existing v1 route; it is never executed here.
    """
    path = "/data/dcentos-compat"
    row = names.get(b"dcentos-compat")
    if row is None:
        return {"path": path, "state": "absent"}
    if row["kind"] == 0x4000:  # S82's -f predicate does not source a directory.
        return {"path": path, "state": "directory_not_sourced", "entry": row}
    if row["kind"] != 0x8000 or row["bytes"] > 16384:
        return None
    _inode, body = filesystem.content(row["inode"])
    if b"\0" in body or b"\r" in body:
        return None
    try:
        body.decode("utf-8")
    except UnicodeError:
        return None
    assignments = {}
    for line in body.split(b"\n"):
        if not line.strip(b" \t") or line.lstrip(b" \t").startswith(b"#"):
            continue
        match = re.fullmatch(
            rb"[ \t]*(BOSMINER_PIC_BOOTSTRAP|BOSMINER_PIC_BOOTSTRAP_ALLOW_MODEL)="
            rb"(?:([A-Za-z0-9_.-]*)|\"([A-Za-z0-9_.-]*)\"|'([A-Za-z0-9_.-]*)')"
            rb"(?:[ \t]+#[^\r\n]*)?[ \t]*", line)
        if match is None:
            return None
        key = match[1].decode("ascii")
        value = next(value for value in match.groups()[1:] if value is not None).decode("ascii")
        if key in assignments or len(value) > 128:
            return None
        assignments[key] = value
    return {"path": path, "state": "inert_literal_assignments",
            "entry": row, "content": pin(body), "assignments": assignments}


def used_snapshot_data_offset(mbr, source_mbr, source_offset, *, target):
    """Locate the prior DATA in a same-layout or exact BM1397 migration."""
    if mbr == source_mbr:
        return source_offset
    if target in current_am2_sd_layout.BM1397_COMPACT_TARGETS:
        layouts = (zynq_native_sd_card.geometry(target), current_am2_sd_layout.compact_bm1397_geometry(target))
        offsets = {current_native_release.native_mbr(layout): layout["data_offset"] for layout in layouts}
        if offsets.get(source_mbr) == source_offset and mbr in offsets:
            return offsets[mbr]
    raise ValueError("offline snapshot must have matching MBR/data geometry; extra partitions cannot be silently discarded")


def _write_projection(directory, name, raw):
    path = directory / name
    with path.open("xb") as stream:
        path.chmod(0o600)
        write_sparse_chunks(stream, (raw,))


def _original_source(raw, document, bodies):
    description = document.get("data")
    if (not isinstance(description, dict)
            or set(description) != {"offset", "bytes", "uuid", "sha256"}
            or type(description["offset"]) is not int or description["offset"] < 1024**2
            or description["bytes"] != DATA_BYTES
            or description["offset"] + DATA_BYTES > len(raw)):
        raise ValueError("exact retained-data extent required")
    offset = description["offset"]
    pristine = decode_gzip(bodies[TEMPLATE_SUFFIX], DATA_BYTES)
    source = raw[:offset] + pristine + raw[offset + DATA_BYTES:]
    if document.get("source") != {"image": pin(source), "manifest": pin(bodies[SOURCE_SUFFIX]),
                                   "pristine_data_gzip": pin(bodies[TEMPLATE_SUFFIX])}:
        raise ValueError("reconstructed signed source/template records differ")
    return source


def validate_current_sd_update(path, target, *, version, channel, pubkey):
    """Verify source authority, immutable firmware and actual retained user data."""
    image = Path(path).absolute()
    if target not in current_native_release.TARGETS or not version or channel not in ("beta", "stable"):
        raise ValueError("exact current native target/version/channel required")
    if target in stock_data.TARGETS:
        raise ValueError("BM1391 and C43 prepared data requires the native v2 profile")
    bodies = {suffix: _snapshot(Path(str(image) + suffix), maximum)
              for suffix, maximum in SUFFIXES}
    document = json.loads(bodies[".manifest.json"], object_pairs_hook=_unique)
    raw = bodies[""]
    expected = {"schema": SCHEMA, "board_target": target, "image": image.name,
                "image_size_bytes": len(raw), "image_sha256": pin(raw)["sha256"],
                "version": version, "channel": channel,
                "operator_data_publisher_authenticated": False,
                "selected_daemon": "bundled"}
    if (not isinstance(document, dict)
            or set(document) != set(expected) | {"source", "data", "prior_override"}
            or any(type(document.get(key)) is not type(value) or document[key] != value
                   for key, value in expected.items())):
        raise ValueError("exact derived current-media schema/identity required")
    source = _original_source(raw, document, bodies)
    # The fresh reader remains the sole release/boot/root/runtime authority.
    with tempfile.TemporaryDirectory(prefix="dcent-sd-source-") as temporary:
        projection = Path(temporary)
        _write_projection(projection, image.name, source)
        for suffix in (".sig", ".runtime-image.json", ".runtime-image.sig"):
            _write_projection(projection, image.name + suffix, bodies[suffix])
        _write_projection(projection, image.name + ".manifest.json", bodies[SOURCE_SUFFIX])
        source_report = current_native_release.validate_current_native_release(
            projection / image.name, target, version=version, channel=channel, pubkey=pubkey)
    source_document = json.loads(bodies[SOURCE_SUFFIX], object_pairs_hook=_unique)
    offset = data_bounds(source, source_document)
    data = raw[offset:offset + DATA_BYTES]
    if document["data"] != {"offset": offset, **pin(data), "uuid": source_report["data_uuid"]}:
        raise ValueError("derived data extent/identity/content differs from authenticated source contract")
    _filesystem, retained, _names = data_reader(data, source_report["data_uuid"], require_bundled=True)
    backup = document["prior_override"]
    # Other files such as local publication receipts are not source authority.
    if backup is not None:
        if (not isinstance(backup, dict) or set(backup) != {"inode", "inode_bytes_hex", "content", "gzip"}
                or not isinstance(backup["inode"], dict)
                or backup["inode"].get("kind") not in (0x8000, 0xA000)):
            raise ValueError("ordinary managed prior-daemon backup metadata required")
        row = backup["inode"]
        if (set(row) != {"inode", "kind", "mode", "uid", "gid", "nlink", "bytes", "sha256"}
                or any(type(row[name]) is not int for name in ("inode", "kind", "mode", "uid", "gid", "nlink", "bytes"))
                or not 0 < row["inode"] <= 4096 or not 0 < row["nlink"] <= 65535
                or not 0 <= row["mode"] <= 0o7777
                or not 0 <= row["uid"] < 2**32 or not 0 <= row["gid"] < 2**32
                or not isinstance(backup["content"], dict) or not isinstance(backup["gzip"], dict)
                or backup["content"] != {"bytes": row["bytes"], "sha256": row["sha256"]}
                or not isinstance(backup["inode_bytes_hex"], str)
                or len(backup["inode_bytes_hex"]) != 512
                or any(char not in "0123456789abcdef" for char in backup["inode_bytes_hex"])):
            raise ValueError("exact local prior-daemon inode/content backup records required")
        inode = bytes.fromhex(backup["inode_bytes_hex"])
        mode, uid = struct.unpack_from("<HH", inode)
        gid, links = struct.unpack_from("<HH", inode, 24)
        observed_inode = {"kind": mode & 0xF000, "mode": mode & 0o7777,
                          "uid": uid | (struct.unpack_from("<H", inode, 120)[0] << 16),
                          "gid": gid | (struct.unpack_from("<H", inode, 122)[0] << 16),
                          "nlink": links,
                          "bytes": struct.unpack_from("<I", inode, 4)[0] | (struct.unpack_from("<I", inode, 108)[0] << 32)}
        if any(row[key] != value for key, value in observed_inode.items()):
            raise ValueError("local prior-daemon inode metadata disagrees with its original inode bytes")
        body = _snapshot(Path(str(image) + BACKUP_SUFFIX), MAX_GZIP)
        bodies[BACKUP_SUFFIX] = body
        if pin(body) != backup["gzip"]:
            raise ValueError("managed prior-daemon backup gzip differs")
        prior = decode_gzip(body, backup["content"].get("bytes"))
        if pin(prior) != backup["content"]:
            raise ValueError("managed prior-daemon backup bytes differ")
    elif os.path.lexists(image.parent / (image.name + BACKUP_SUFFIX)):
        raise ValueError("unrecorded managed prior-daemon backup")
    limits = dict(SUFFIXES, **{BACKUP_SUFFIX: MAX_GZIP})
    for suffix, body in bodies.items():
        if _snapshot(Path(str(image) + suffix), limits[suffix]) != body:
            raise ValueError("derived update input changed during validation")
    return {"schema": SCHEMA, "state": "signed_current_native_sd_update_verified",
            "qualified_full_candidate": True, "image_path": str(image),
            "image_bytes": len(raw), "image_sha256": pin(raw)["sha256"],
            "board_target": target, "version": version, "channel": channel,
            "hardware_recipe": source_report["hardware_recipe"],
            "data_uuid": source_report["data_uuid"], "retained_data": retained,
            "runtime": source_report["runtime"], "runtime_manifest": source_report["runtime_manifest"],
            "source_image_sha256": source_report["image_sha256"],
            "source_release_schema": source_report["schema"],
            "release_authentication_verified": True,
            "immutable_firmware_reconstructed_and_authenticated": True,
            "operator_data_publisher_authenticated": False,
            "selected_daemon": "bundled", "prior_override_backup": backup,
            "independent_boot_and_root_verified": True, "physical_qualification": "pending",
            "nand_writes": False, "device_contact": "none", "network_contact": "none",
            "requires_sd_present": True}


def validate_preserved_current_sd_update(path, target, *, version, channel, pubkey):
    """Separate v2 intake: authenticate the source and retain every data byte.

    A local manifest cannot assert the daemon selection policy. The unchanged
    fresh-image reader obtains it from the actual authenticated root. The v1
    archive reader above retains its exact shape and backup requirements.
    """
    image = Path(path).absolute()
    if (target not in current_native_release.TARGETS and target not in bm1396_sd_media.TARGETS
            or not version or channel not in ("beta", "stable")):
        raise ValueError("exact current native target/version/channel required")
    bodies = {suffix: _snapshot(Path(str(image) + suffix), maximum)
              for suffix, maximum in SUFFIXES}
    document = json.loads(bodies[".manifest.json"], object_pairs_hook=_unique)
    raw = bodies[""]
    expected = {"schema": PRESERVED_SCHEMA, "board_target": target, "image": image.name,
                "image_size_bytes": len(raw), "image_sha256": pin(raw)["sha256"],
                "version": version, "channel": channel,
                "operator_data_publisher_authenticated": False,
                "selected_daemon": "bundled", "data_policy": DATA_POLICY}
    if (not isinstance(document, dict)
            or set(document) != set(expected) | {"source", "data", "daemon_selection", "data_selection"}
            or any(type(document.get(key)) is not type(value) or document[key] != value
                   for key, value in expected.items())):
        raise ValueError("exact data-preserving current-media schema/identity required")
    source = _original_source(raw, document, bodies)
    with tempfile.TemporaryDirectory(prefix="dcent-sd-source-") as temporary:
        projection = Path(temporary)
        _write_projection(projection, image.name, source)
        for suffix in (".sig", ".runtime-image.json", ".runtime-image.sig"):
            _write_projection(projection, image.name + suffix, bodies[suffix])
        _write_projection(projection, image.name + ".manifest.json", bodies[SOURCE_SUFFIX])
        reader = (bm1396_sd_media.validate_bm1396_image if target in bm1396_sd_media.TARGETS
                  else current_native_release.validate_current_native_release)
        source_report = reader(
            projection / image.name, target, version=version, channel=channel, pubkey=pubkey)
    selection = source_report.get("daemon_selection")
    if selection is None or document["daemon_selection"] != selection:
        raise ValueError("authenticated native image-owned daemon selection required for byte-exact data")
    source_document = json.loads(bodies[SOURCE_SUFFIX], object_pairs_hook=_unique)
    offset = data_bounds(source, source_document)
    data = raw[offset:offset + DATA_BYTES]
    if document["data"] != {"offset": offset, **pin(data), "uuid": source_report["data_uuid"]}:
        raise ValueError("derived data extent/identity/content differs from authenticated source contract")
    filesystem, retained, names = data_reader(data, source_report["data_uuid"], target=target)
    data_selection = retained_daemon_selection(filesystem, names)
    if data_selection is None or document["data_selection"] != data_selection:
        raise ValueError("retained compatibility data cannot redefine the authenticated daemon selection")
    if os.path.lexists(image.parent / (image.name + BACKUP_SUFFIX)):
        raise ValueError("byte-exact data update cannot contain an unrecorded prior-daemon backup")
    for suffix, maximum in SUFFIXES:
        if _snapshot(Path(str(image) + suffix), maximum) != bodies[suffix]:
            raise ValueError("derived update input changed during validation")
    return {"schema": PRESERVED_SCHEMA, "state": "signed_current_native_sd_update_verified",
            "qualified_full_candidate": True, "image_path": str(image),
            "image_bytes": len(raw), "image_sha256": pin(raw)["sha256"],
            "board_target": target, "version": version, "channel": channel,
            "hardware_recipe": source_report["hardware_recipe"],
            "data_uuid": source_report["data_uuid"], "retained_data": retained,
            "runtime": source_report["runtime"], "runtime_manifest": source_report["runtime_manifest"],
            "source_image_sha256": source_report["image_sha256"],
            "source_release_schema": source_report["schema"],
            "release_authentication_verified": True,
            "immutable_firmware_reconstructed_and_authenticated": True,
            "operator_data_publisher_authenticated": False,
            "selected_daemon": "bundled", "daemon_selection": selection, "data_selection": data_selection,
            "data_policy": DATA_POLICY, "prior_override_backup": None,
            "independent_boot_and_root_verified": True, "physical_qualification": "pending",
            "nand_writes": False, "device_contact": "none", "network_contact": "none",
            "requires_sd_present": True}
