#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Pure first-party contracts for a distinct S21 management SD recipe.

This module performs no filesystem, process, mount, device, network, credential
generation or readiness-publication operation. Kernel observations are supplied
to pure validators. A separately reviewed target adapter must obtain them from
actual kernel files and held block descriptors; passing a dict is no boot proof.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import stat
import struct
import uuid

SCHEMA = "dcentos.modern-S21-software-management-sd-profile/v1"
TARGET = "am3-s21"
IMAGE_BYTES = 128 * 1024**2
DATA_BYTES = 64 * 1024**2
PARTITIONS = ((2048, 129024, 0x0e), (131072, 131072, 0x83))
DATA_LABEL = "DCENT_S21_DATA"
BOOT_ARGUMENT = "dcent.management.sd_uuid"
TUPLE = {
    "resident_bl33": {"bytes": 923584, "sha256": "0b11dbd22c8e8df12587cefc3b381c4ab6e840b2a03eba8bac36d9209ed6b8c3"},
    "kernel": {"bytes": 14960648, "sha256": "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"},
    "source_dtb": {"bytes": 20945, "sha256": "540c1770543d9620e106ea4287c2a534f5efd85c912e97d6be6295930506b257"},
}


def need(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "duplicate profile field")
        value[key] = item
    return value


def public_key(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 1024 and raw.endswith(b"\n")
         and raw.count(b"\n") == 1 and b"\r" not in raw, "one bounded public line required")
    fields = raw[:-1].split(b" ", 2)
    need(len(fields) in (2, 3) and fields[0] == b"ssh-ed25519" and all(fields)
         and (len(fields) == 2 or all(32 <= c <= 126 for c in fields[2])),
         "option-free Ed25519 public line required")
    try:
        wire = base64.b64decode(fields[1], validate=True)
    except ValueError as exc:
        raise ValueError("invalid public-key base64") from exc
    need(len(wire) == 51 and wire[:4] == struct.pack(">I", 11) and wire[4:15] == b"ssh-ed25519"
         and wire[15:19] == struct.pack(">I", 32) and base64.b64encode(wire) == fields[1],
         "exact Ed25519 public wire required")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "wire_sha256": hashlib.sha256(wire).hexdigest()}


def canonical_uuid(text):
    need(type(text) is str and len(text) == 36, "canonical UUID required")
    try:
        value = uuid.UUID(text)
    except ValueError as exc:
        raise ValueError("invalid data UUID") from exc
    need(str(value) == text and value.int != 0, "nonzero canonical UUID required")
    return value


def release_identity(value):
    need(type(value) is dict and set(value) == {"source_commit", "daemon", "init", "discovery", "dashboard"},
         "exact source/role/UI identity required")
    need(type(value["source_commit"]) is str and re.fullmatch("[0-9a-f]{40}", value["source_commit"]),
         "source commit required")
    for name in ("daemon", "init", "discovery", "dashboard"):
        row = value[name]
        need(type(row) is dict and set(row) == {"bytes", "sha256"}
             and type(row["bytes"]) is int and 0 < row["bytes"] <= 64 * 1024**2
             and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]),
             "bounded whole artifact identity required: " + name)
    # Roundtrip prevents sharing mutable caller dictionaries with the profile.
    return json.loads(canonical(value))


def build_profile(operator_public, release, *, data_uuid=None):
    key = public_key(operator_public)
    release = release_identity(release)
    if data_uuid is None:
        data_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL,
            "https://d-cent.local/modern-S21-management-sd/v1/" + key["wire_sha256"]
            + "/" + hashlib.sha256(canonical(release)).hexdigest()))
    canonical_uuid(data_uuid)
    return {"schema": SCHEMA, "board_target": TARGET, "mode": "software-management-only",
            "image_bytes": IMAGE_BYTES, "partitions": [list(p) for p in PARTITIONS],
            "boot_inputs": json.loads(canonical(TUPLE)), "operator_public_key": key,
            "release": release, "data": {"bytes": DATA_BYTES, "uuid": data_uuid,
                "label": DATA_LABEL, "mount": "/data", "options": ["rw", "nosuid", "nodev", "noexec"]},
            "hardware_authority": "none", "entry_and_physical_boot_witnessed": False}


def parse_profile(raw, operator_public, expected_release):
    need(type(raw) is bytes and 0 < len(raw) <= 16384, "bounded profile bytes required")
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid profile JSON") from exc
    need(type(value) is dict and type(value.get("data")) is dict, "profile object required")
    expected = build_profile(operator_public, expected_release, data_uuid=value["data"].get("uuid"))
    # Canonical bytes also distinguish bool/int equality and reject unknown fields.
    need(raw == canonical(expected), "profile differs from exact caller key/release/SD recipe")
    return expected


def mbr():
    raw = bytearray(512)
    for index, (start, count, kind) in enumerate(PARTITIONS):
        struct.pack_into("<B3sB3sII", raw, 446 + index * 16, 0x80 if index == 0 else 0,
                         b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
    raw[510:512] = b"\x55\xaa"
    return bytes(raw)


def superblock_identity(raw, profile):
    need(type(raw) is bytes and len(raw) == 1024, "complete ext4 superblock required")
    need(struct.unpack_from("<H", raw, 56)[0] == 0xef53, "ext4 magic required")
    need(struct.unpack_from("<I", raw, 0)[0] == 4096
         and struct.unpack_from("<I", raw, 4)[0] == DATA_BYTES // 4096
         and struct.unpack_from("<I", raw, 20)[0] == 0
         and struct.unpack_from("<I", raw, 24)[0] == 2
         and struct.unpack_from("<H", raw, 88)[0] == 256,
         "exact 64MiB formatter geometry required")
    compat, incompat, ro = struct.unpack_from("<III", raw, 92)
    # Same none+has_journal+extent+filetype+sparse_super+large_file+extra_isize
    # formatter recipe. RECOVER is a genuine mounted/unclean journal state,
    # not a new incompatible filesystem feature or a proof of filesystem health.
    need(compat == 0x4 and incompat in (0x42, 0x46) and ro == 0x43,
         "old-kernel-compatible ext4 features required")
    need(raw[104:120] == canonical_uuid(profile["data"]["uuid"]).bytes
         and raw[120:136] == DATA_LABEL.encode().ljust(16, b"\0"), "data UUID/label differs")
    return {"uuid": str(uuid.UUID(bytes=raw[104:120])), "bytes": DATA_BYTES,
            "label": DATA_LABEL, "journal_recovery_flag": bool(incompat & 4)}


def flag_set(value):
    need(type(value) is list and len(value) <= 256
         and all(type(v) is str and 0 < len(v) <= 128 for v in value)
         and len(set(value)) == len(value), "unique kernel option string array required")
    result = set(value)
    for positive, negative in (("rw", "ro"), ("suid", "nosuid"), ("dev", "nodev"), ("exec", "noexec")):
        need(not {positive, negative} <= result, "contradictory kernel mount options")
    return result


def select_data(profile, *, candidates, boot_id, cmdline, root_mount, target, marker):
    """Select one real-observation candidate, without opening it or mounting."""
    need(type(profile) is dict and profile.get("schema") == SCHEMA
         and profile.get("board_target") == TARGET and profile.get("mode") == "software-management-only"
         and canonical(profile.get("boot_inputs")) == canonical(TUPLE)
         and canonical(profile.get("partitions")) == canonical([list(p) for p in PARTITIONS])
         and type(profile.get("image_bytes")) is int and profile["image_bytes"] == IMAGE_BYTES
         and profile.get("hardware_authority") == "none", "typed storage profile required")
    need(type(profile.get("data")) is dict and set(profile["data"]) == {"bytes", "uuid", "label", "mount", "options"}
         and type(profile["data"]["bytes"]) is int and profile["data"]["bytes"] == DATA_BYTES
         and profile["data"]["label"] == DATA_LABEL and profile["data"]["mount"] == "/data"
         and profile["data"]["options"] == ["rw", "nosuid", "nodev", "noexec"], "exact data profile required")
    data_uuid = str(canonical_uuid(profile["data"]["uuid"]))
    canonical_uuid(boot_id)
    need(target == b"am3-s21\n" and marker == b"", "unchanged S21 identity/marker required")
    need(type(cmdline) is str and len(cmdline) <= 4096, "bounded actual kernel command line")
    args = [p.split("=", 1)[1] for p in cmdline.split() if p.startswith(BOOT_ARGUMENT + "=")]
    need(args == [data_uuid], "one exact SD UUID boot argument required")
    need(type(root_mount) is dict, "actual root mount object required")
    root_flags = flag_set(root_mount.get("flags"))
    need(root_mount.get("path") == "/" and root_mount.get("root") == "/"
         and root_mount.get("type") in ("rootfs", "ramfs", "tmpfs")
         and "rw" in root_flags and "ro" not in root_flags,
         "actual writable initramfs root required")
    need(type(candidates) is list and 0 < len(candidates) <= 64, "bounded actual MMC candidates required")
    matching = []
    for row in candidates:
        need(type(row) is dict, "actual candidate object required")
        sb = row.get("superblock")
        need(type(sb) is bytes and len(sb) == 1024, "complete candidate superblock read required")
        if sb[104:120] == canonical_uuid(data_uuid).bytes:
            matching.append(row)
    need(len(matching) == 1, "exactly one actual matching MMC data UUID required")
    row = matching[0]
    name = row.get("card_name")
    need(type(name) is str and re.fullmatch(r"mmcblk[0-9]{1,6}", name), "actual MMC card name required")
    card_path = row.get("card_sysfs")
    need(type(card_path) is str and card_path.startswith("/sys/devices/")
         and not any(p in ("", ".", "..") for p in card_path.split("/")[1:])
         and card_path.endswith("/block/" + name), "resolved MMC card sysfs path required")
    need(row.get("partition_sysfs") == card_path + "/" + name + "p2"
         and row.get("node") == "/dev/" + name + "p2", "partition/card/node parent relation differs")
    need(row.get("card_type") == b"SD\n" and row.get("partition") == b"2\n"
         and row.get("start") == b"131072\n" and row.get("sectors") == b"131072\n",
         "actual SD class and exact p2 geometry required")
    device = row.get("sysfs_dev")
    need(type(device) is list and len(device) == 2 and all(type(v) is int and v >= 0 for v in device)
         and device != [0, 0] and type(row.get("node_rdev")) is list
         and all(type(v) is int for v in row["node_rdev"]) and row["node_rdev"] == device
         and row.get("node_kind") == stat.S_IFBLK, "block-node/sysfs major/minor differs")
    capacity = row.get("whole_device_sectors")
    need(type(capacity) is int and IMAGE_BYTES // 512 <= capacity <= 0xffffffff,
         "card capacity does not contain the image")
    need(row.get("mbr") == mbr(), "actual card MBR differs from management recipe")
    filesystem = superblock_identity(row["superblock"], profile)
    return {"node": row["node"], "device": device[:], "card_name": name,
            "card_sysfs": card_path, "data_uuid": data_uuid, "boot_id": boot_id,
            "filesystem": filesystem}


def validate_mount(selection, rows):
    need(type(rows) is list and len(rows) <= 4096 and all(type(r) is dict for r in rows),
         "bounded actual mount row objects required")
    matches = [r for r in rows if r.get("path") == "/data"]
    need(len(matches) == 1, "one actual /data mount required")
    row = matches[0]
    flags = flag_set(row.get("flags"))
    super_flags = flag_set(row.get("super"))
    need(type(row.get("id")) is int and row["id"] > 0 and row.get("device") == selection["device"]
         and row.get("root") == "/" and row.get("source") == selection["node"]
         and row.get("type") == "ext4" and {"rw", "nosuid", "nodev", "noexec"} <= flags
         and not {"ro", "suid", "dev", "exec"} & flags
         and "rw" in super_flags and "ro" not in super_flags,
         "actual ext4 mount identity/options differ")
    return {"mount_id": row["id"], "device": selection["device"][:], "data_uuid": selection["data_uuid"],
            "boot_id": selection["boot_id"], "storage": "actual-SD-ext4"}
