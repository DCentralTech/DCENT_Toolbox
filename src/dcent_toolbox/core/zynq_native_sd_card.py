# SPDX-License-Identifier: GPL-3.0-only
"""Independent complete native30 AM1/AM2 card reader; immutable host files.

The exact root pins are the seven fully decoded successor roots, recorded by
native30-successor-packed-v1.json and qualification-v2 (41/41). They select
software artifacts only. Release authenticity and physical boot remain separate.
This module imports no DCENT_OS producer implementation.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import uuid
import zlib

from .arm_elf_dependencies import arm_elf_dependencies
from .flat_fat32 import read_flat_fat32
from .native_sd_image import _open_regular, _regular, _unique, read_regular_snapshot
from .pristine_ext4 import inspect_pristine_ext4
from .retained_native_sd_data import inspect_retained_native_sd_data
from .squashfs_files import SquashfsFiles
from .uboot_legacy_image import parse_uboot_legacy_image

SCHEMA = "dcentos.native_zynq_sd_card.v1"
MIB = 1024 * 1024
ROOTS = {
    "am1-s9i": (29904896, "1861e343d1ad47a4c21dd0a4147bbf60f84215e845e0d25324627cf73b575db3"),
    "am1-s9j": (29904896, "3b2388dfe7cd78e139bfc57882765c9ceba8bae80a155f6d4581409eb46d743b"),
    "am2-s17p": (25931776, "a405d287b41428f1930a3f2a4f97024a85f1d857d51d2ad0d9928709494e87f9"),
    "am2-s17plus": (25931776, "ad8039aad026130d2f1a9aa451b2b5031b27bfcaa1f4e38390ce0cf22b5c1312"),
    "am2-t17": (25931776, "c410b9d85991e013b7674862042b53fff2d8410ad32ffaf5407f4db099c546d1"),
    "am2-t17plus": (25931776, "d539206adc6b18627c810845d532d27601598920d1b284a0a2cfd4eecac076b1"),
    "am2-s19pro": (25931776, "0337b5b11d6d244d0237888bfb817678807d1ca3e36eb4692a260da438b71bb9"),
}
AM1_BOOT = {
    "BOOT.BIN": (2559264, "4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c"),
    "devicetree.dtb": (16384, "c500204acdf9bc53b0062276f9bc25b5ccd6d568d032419979af89426a11fea7"),
    "system.bit": (2083858, "980532de5eb666508dafb111466f30169a70b8b6ea662bdda61e17dbd55a4421"),
    "uImage": (2825968, "cf774dde04986577dbe731c3729b27b93f49719caea928f68f94de8e9d96e3dc"),
    "uEnv.txt": (580, "2c445e07bde6cc9e0094060d37ab5761cfc988d89682549ded4d9fc887fc2d01"),
}
AM2_BOOT = {
    "am2-fabric.itb": (2084351, "21268da09d64ea193d492eef216cc81fb4de746bb13823918356c70f370afe98"),
    "boot.bin": (78039, "60a60746f4c92d5493bfb6af36c02e3ac9574c46d5718bcb70106563b8e6c654"),
    "u-boot.img": (572780, "af8a04e7b108f545eb029f97fb810296e05257425dae93657e5c9d6fa5868f6d"),
    "system.bit.gz": (259234, "7102a9f204a4be3edfbf2096f68e6a9b24b1a2845c8257e29563ce459a597c8b"),
    "system_bm.bit.gz": (365657, "e2454a146c196b15bd59b59a1321a289109afefc80f7e7e587ef0e6c96ff5897"),
    "miner.btm": (2048, "a5443fbfebd548332e31e23576bdd62e5c6607724ed344d9b36d76a0e0a017ce"),
    "miner.btm.sig": (256, "4e81c666b82a0096fff729b32e0bb93a47efc3d21cbc3bf6e3162ecd313d0533"),
    "uImage": (2827808, "1e33ef5177c93e62d50c965dd69552906c81ccc99e8a6e2ef489e59093d28b60"),
    "devicetree.dtb": (16454, "51f4d224271b0e2bd4c1bf4f62f88373f50caaa5f184571817f32fa30841ff3b"),
    "uEnv.txt": (4375, "c88bd40cdb0bab27f68f927aa9a2a2e51c2c749321f1d98b15ed94ebd053f335"),
}
# Keep AM2_BOOT byte-exact for historical native30 inspection. These are
# independently pinned replacements for newly composed cards, not a relaxed
# signature or arbitrary caller-declared uEnv allowlist.
#
# SD-ADV-M3 provenance (measured 2026-11-05 with this module's own reader):
# the PUBLISHED beta bytes ride the legacy uEnv, not these current pins. Both
# published drop-1 images — am2-s17p dcentos-s17pro-sd.img (image sha256
# 90ef9c1e17f2e25a…) and am2-s19pro dcentos-s19pro-sd.img (3e487b7b1aba93a9…)
# — carry uEnv.txt == AM2_BOOT["uEnv.txt"] (4375 B, c88bd40c…) over
# byte-identical first partitions, and that legacy text is the proven-boot
# environment. The current pins below bind only NEW compositions (the
# producer native_zynq_sd/boot_assets composes exactly these); they are not
# what shipped. Admitting the legacy text on a card therefore requires the
# explicit allow_legacy=True policy — read_am2_boot has no silent default.
# RESCUE-PHASE-1 (2026-11-08): bm_set_bootargs gains " panic=5" (the
# OTA2-RESCUE-DESIGN §3.1(a) law — a panicking DCENT kernel reboots in 5 s so
# the next U-Boot pass re-enters the auto-revert ladder). Both current pins
# moved in lockstep with the producer site (native_zynq_sd/boot_assets.py):
# stripping " panic=5" from each new env reproduces the previous pins
# 3585/253c95db… and 3584/a89bcf68… byte-exact. The legacy row below binds
# PUBLISHED historical bytes and does NOT move.
AM2_CURRENT_UENV_PIN = (
    3593, "49af2524bee63171a56a11613ded71ff5780bfecc8f1dc0e2c85f9c8f98805f8"
)
AM2_S17_UENV_PIN = (
    3592, "2fb916257881546bb12142693451e48c3e1a5362171ffd4fdf305eeba3a9c1bf"
)
#: SD-ADV-M3 provenance binding: the published media that ship the legacy
#: uEnv, pinned beside the pin they justify. The uEnv row and AM2_BOOT's
#: "uEnv.txt" must move together; tests enforce the lockstep.
AM2_LEGACY_UENV_EVIDENCE = {
    "uEnv.txt": {"bytes": 4375,
                 "sha256": "c88bd40cdb0bab27f68f927aa9a2a2e51c2c749321f1d98b15ed94ebd053f335"},
    "published_images": (
        {"target": "am2-s17p", "image": "dcentos-s17pro-sd.img",
         "image_sha256_16": "90ef9c1e17f2e25a"},
        {"target": "am2-s19pro", "image": "dcentos-s19pro-sd.img",
         "image_sha256_16": "3e487b7b1aba93a9"},
    ),
    "first_partition_identical": "9b9887312817c309",
    "note": "verified with this reader against the held drop1-20261002 "
            "publish directories; SD-BUILDS-ADVERSARIAL §2.6",
}
AM2_S17_RECOVERY_TARGETS = frozenset({"am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"})
AM2_BOOT_TARGETS = AM2_S17_RECOVERY_TARGETS | frozenset({
    "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus",
})
NATIVE30 = {
    "dcentrald": (27502320, "0058940e307f85a1c4449b20b234936fcf50b8049e55100fb27e37d911e418fa"),
    "dcentos-discovery": (1011180, "5d04647acec276da03f0b94484d7a1c133d47e971a23c9a0bd4a76997d6b3028"),
    "dcentos-init": (469652, "f855560ea150d6de26e7d588d15c9ca5815982f1d5cb8aa35dc32122e82b4e92"),
}


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _expected(pair):
    return dict(zip(("bytes", "sha256"), pair))


def current_am2_boot_pins(target: str) -> dict:
    """Return the exact current boot tuple for this independently known route."""
    if target not in AM2_BOOT_TARGETS:
        raise ValueError("exact independently known AM2 boot target required")
    environment = AM2_S17_UENV_PIN if target in AM2_S17_RECOVERY_TARGETS else AM2_CURRENT_UENV_PIN
    return {**AM2_BOOT, "uEnv.txt": environment}


def read_am2_boot(
    partition: bytes, target: str, *, allow_legacy: bool, partition_bytes: int = 96 * MIB
) -> dict[str, bytes]:
    """Read current target-bound bytes, or an exact frozen historical tuple.

    Legacy admission is a named explicit policy, never a silent default
    (SD-ADV-M3): omitting ``allow_legacy`` is a TypeError, and passing True
    asserts this card belongs to the byte-frozen media classes that ship the
    historical 4375-B uEnv — the native30 cards and the published drop-1
    beta images (see AM2_LEGACY_UENV_EVIDENCE). Inspection only. This module
    never normalizes files or imports the producer; image/signature/manifest
    bindings remain owned by the enclosing reader.
    """
    if type(allow_legacy) is not bool:
        raise ValueError("explicit Boolean legacy boot policy required")
    pins = current_am2_boot_pins(target)
    limits = {name: pair[0] for name, pair in pins.items()}
    if allow_legacy:
        limits["uEnv.txt"] = max(limits["uEnv.txt"], AM2_BOOT["uEnv.txt"][0])
    boot = read_flat_fat32(partition, label="DCENTOS", limits=limits, partition_bytes=partition_bytes)
    for name, expected in pins.items():
        candidates = (expected, AM2_BOOT[name]) if name == "uEnv.txt" and allow_legacy else (expected,)
        if _pin(boot[name]) not in tuple(_expected(candidate) for candidate in candidates):
            raise ValueError("native SD held boot identity differs: " + name)
    return boot


def geometry(target):
    if target not in ROOTS:
        raise ValueError("exact S9i/S9j, S17-family or S19 Pro native SD target required")
    am1 = target.startswith("am1-")
    parts = [(2048, 196608, 0x0C)]
    if not am1:
        parts.append((198656, 98304, 0x83))
    data_start = 97 if am1 else 145
    parts.append((data_start * 2048, 131072, 0x83))
    identity = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target))
    return {"am1": am1, "partitions": parts, "data_uuid": identity,
            "image_bytes": (data_start + 64) * MIB, "data_offset": data_start * MIB}


def _manifest(data, target, layout):
    fields = {"schema": SCHEMA, "board_target": target, "native_checkpoint": 30,
              "boot_artifacts_complete": True, "allow_incomplete": False,
              "physical_qualification": "pending", "release_authentication_verified": False,
              "persistent_install_authorized": False, "nand_mutation_authorized": False,
              "requires_sd_present": True, "data_uuid": layout["data_uuid"],
              "image_size_bytes": layout["image_bytes"]}
    if not isinstance(data, dict) or any(type(data.get(k)) is not type(v) or data[k] != v for k,v in fields.items()):
        raise ValueError("complete exact-target native30 SD manifest required")
    native = data.get("native_evidence")
    if (not isinstance(native, dict)
        or native.get("schema") != "dcentos.native_zynq_sd_successor_native.v1"
        or type(native.get("native_checkpoint")) is not int
        or native["native_checkpoint"] != 30
        or native.get("executables") != {name: _expected(pair) for name, pair in NATIVE30.items()}
        or native.get("release_authentication_verified") is not False):
        raise ValueError("native30 manifest executable evidence differs")
    digest = data.get("image_sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("canonical native SD image digest required")


def inspect_zynq_card(raw: bytes, manifest: dict, target: str, *, current_snapshot=False) -> dict:
    """Verify a complete card; retained data is an explicit separate mode."""
    if type(current_snapshot) is not bool:
        raise ValueError("explicit Boolean current snapshot mode required")
    layout = geometry(target)
    _manifest(manifest, target, layout)
    if type(raw) is not bytes or len(raw) != layout["image_bytes"]:
        raise ValueError("exact complete native SD image size required")
    if raw[:446] != bytes(446) or raw[510:512] != b"\x55\xaa" or any(raw[512:MIB]):
        raise ValueError("native SD MBR prefix/signature or alignment gap differs")
    parts = []
    for index in range(4):
        entry = raw[446 + index * 16:462 + index * 16]
        if index >= len(layout["partitions"]):
            if any(entry):
                raise ValueError("unexpected native SD partition")
            continue
        flags, start_chs, kind, end_chs, start, count = struct.unpack("<B3sB3sII", entry)
        if (start, count, kind) != layout["partitions"][index] or flags != (0x80 if index == 0 else 0) or start_chs != b"\xfe\xff\xff" or end_chs != b"\xfe\xff\xff":
            raise ValueError("native SD partition identity differs")
        parts.append(raw[start * 512:(start + count) * 512])
    if not current_snapshot and _pin(raw)["sha256"] != manifest.get("image_sha256"):
        raise ValueError("native SD image digest differs")
    declared = manifest.get("artifacts")
    pins = AM1_BOOT if layout["am1"] else AM2_BOOT
    limits = {name: pair[0] for name, pair in pins.items()}
    if layout["am1"]:
        limits["uramdisk.image.gz"] = 48 * MIB
    if not isinstance(declared, dict) or set(declared) != set(limits) | {"rootfs.squashfs", "data.ext4", "boot.vfat"}:
        raise ValueError("complete native SD artifact manifest required")
    for row in declared.values():
        if (not isinstance(row, dict) or set(row) != {"bytes", "sha256"}
            or type(row["bytes"]) is not int or not 0 < row["bytes"] <= 96*MIB
            or not isinstance(row["sha256"], str) or len(row["sha256"]) != 64
            or any(c not in "0123456789abcdef" for c in row["sha256"])):
            raise ValueError("canonical native SD artifact digest required")
    if declared["data.ext4"]["bytes"] != 64*MIB:
        raise ValueError("complete declared 64MiB data partition required")
    if layout["am1"]:
        boot = read_flat_fat32(parts[0], label="DCENTOS", limits=limits)
        for name, expected in pins.items():
            if _pin(boot[name]) != _expected(expected):
                raise ValueError("native SD held boot identity differs: " + name)
    else:
        # The native30 card class ships the legacy uEnv (the proven-boot
        # text; provenance at AM2_LEGACY_UENV_EVIDENCE) — the current pins
        # bind only newly composed cards, so admitting it here is the
        # explicit named policy, not a default.
        boot = read_am2_boot(parts[0], target, allow_legacy=True)
    if layout["am1"]:
        wrapped = parse_uboot_legacy_image(boot["uramdisk.image.gz"])
        if (wrapped.os_id, wrapped.architecture_id, wrapped.image_type_id, wrapped.compression_id,
            wrapped.timestamp, wrapped.load_address, wrapped.entry_address) != (5, 2, 3, 1, 1700000000, 0, 0):
            raise ValueError("AM1 native root wrapper differs")
        decoder = zlib.decompressobj(31)
        root = decoder.decompress(wrapped.payload, 48 * MIB + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(root) > 48 * MIB:
            raise ValueError("AM1 native root gzip framing differs")
    else:
        root_size = ROOTS[target][0]
        root = parts[1][:root_size]
        if any(parts[1][root_size:]):
            raise ValueError("AM2 native root partition tail differs")
    if _pin(root) != _expected(ROOTS[target]):
        raise ValueError("exact reviewed native30 target root required")
    fs = SquashfsFiles(root)
    inventory = fs.inventory()
    if fs.compressor != (1 if layout["am1"] else 4):
        raise ValueError("native SD root compressor differs")
    if len(inventory) != (1358 if layout["am1"] else 1361) or any(row["kind"] not in (1, 2, 3) for row in inventory.values()):
        raise ValueError("complete native30 root inventory differs")
    if fs.read("etc/dcentos/board_target") != (target + "\n").encode():
        raise ValueError("native SD root target marker differs")
    storage = json.loads(fs.read("etc/dcentos/native-zynq-sd.json"), object_pairs_hook=_unique)
    if storage["board_target"] != target or storage["data_uuid"] != layout["data_uuid"] or storage["data_start_sector"] != layout["partitions"][-1][0]:
        raise ValueError("native SD root data identity differs")
    runtime = {}
    for name, path in (("dcentrald", "usr/local/bin/dcentrald"), ("dcentos-discovery", "usr/bin/dcentos-discovery"), ("dcentos-init", "sbin/init")):
        executable = fs.read(path)
        if _pin(executable) != _expected(NATIVE30[name]):
            raise ValueError("native SD runtime differs: " + name)
        elf = arm_elf_dependencies(executable)
        if elf["elf_class"] != 32 or elf["machine"] != 40 or elf["dynamic"] or elf["interpreter"] is not None or elf["needed"]:
            raise ValueError("native SD static ARMv7 runtime required")
        if fs.read("etc/dcentos/" + name + ".sha256") != (NATIVE30[name][1] + "\n").encode():
            raise ValueError("native SD runtime marker differs")
        runtime[name] = _pin(executable)
    if inventory["usr/bin/dcentrald"] != inventory["usr/local/bin/dcentrald"] or inventory["usr/bin/dcentrald"]["nlink"] != 2:
        raise ValueError("native SD daemon hardlinks differ")
    data_reader = inspect_retained_native_sd_data if current_snapshot else inspect_pristine_ext4
    data = data_reader(parts[-1], expected_uuid=layout["data_uuid"])
    artifacts = {**{name:_pin(value) for name,value in boot.items()},
                 "rootfs.squashfs": _pin(root), "data.ext4": _pin(parts[-1]), "boot.vfat": _pin(parts[0])}
    actual_parts = [_pin(part) for part in parts]
    declared_parts = manifest.get("partitions")
    if not isinstance(declared_parts, list) or len(declared_parts) != len(actual_parts):
        raise ValueError("complete native SD partition digest set required")
    if declared_parts[-1] != declared["data.ext4"]:
        raise ValueError("declared native SD data artifact/partition differ")
    compared = set(artifacts) - ({"data.ext4"} if current_snapshot else set())
    if any(artifacts[name] != declared[name] for name in compared) or (
        actual_parts[:-1] != declared_parts[:-1] if current_snapshot else actual_parts != declared_parts
    ):
        raise ValueError("native SD complete artifact/partition digests differ")
    return {"board_target": target, "native_checkpoint": 30, "image_sha256": _pin(raw)["sha256"],
            "image_bytes": len(raw), "data_uuid": layout["data_uuid"], "data_offset": layout["data_offset"],
            "partition_sha256": [_pin(part)["sha256"] for part in parts], "runtime": runtime,
            "root_entries": len(inventory), "data": data, "qualified_full_candidate": True,
            "independent_boot_and_root_verified": True, "physical_qualification": "pending",
            "release_authentication_verified": False, "current_snapshot": current_snapshot,
            "proof_scope": "reviewed_boot_root_and_observed_retained_data" if current_snapshot else "complete_private_native30_card"}


def _snapshot(path: Path, maximum: int) -> bytes:
    return read_regular_snapshot(path, maximum)


def validate_zynq_native_card(path: Path, target: str, *, current_snapshot=False) -> dict:
    layout = geometry(target)
    path = Path(path)
    if path.is_dir():
        if path.is_symlink():
            raise ValueError("direct image directory required")
        path = path / "dcentos-sd.img"
    sidecar = Path(str(path) + ".manifest.json")
    metadata = _snapshot(sidecar, MIB)
    manifest = json.loads(metadata, object_pairs_hook=_unique)
    if not isinstance(manifest, dict) or manifest.get("image") != path.name:
        raise ValueError("native SD manifest image filename differs")
    result = inspect_zynq_card(_snapshot(path, layout["image_bytes"]), manifest, target,
                              current_snapshot=current_snapshot)
    if _snapshot(sidecar, MIB) != metadata:
        raise ValueError("native SD manifest changed during image inspection")
    return {**result, "image_path": str(path), "manifest_path": str(sidecar),
            "manifest_sha256": _pin(metadata)["sha256"]}
