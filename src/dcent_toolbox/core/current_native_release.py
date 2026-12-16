# SPDX-License-Identifier: GPL-3.0-only
"""Independently inspect signed current native SD releases, without device I/O.

This distinct schema admits current signed software rather than historical
checkpoint bytes. Existing checkpoint readers and their pins are unchanged.
Boot components, filesystem geometry and pristine data retain those readers'
independent requirements. No DCENT_OS producer module is imported.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
from pathlib import Path
import stat
import struct
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from . import signed_runtime_image as signed_runtime
from . import bm1391_sd_media as bm1391
from . import c43_native_image as c43
from . import zynq_native_sd_card as seven
from . import current_am2_sd_layout as current_am2
from . import current_am1_sd_boot as current_am1
from . import current_s19j_sd_layout as s19j
from .arm_elf_dependencies import arm_elf_dependencies
from .flat_fat32 import read_flat_fat32
from .native_sd_ext2_reviews import reviewed_supervisor
from .native_sd_image import _unique
from .pristine_ext4 import inspect_pristine_ext4
from .squashfs_files import SquashfsFiles
from .uboot_legacy_image import parse_uboot_legacy_image

SCHEMA = "dcentos.native-release-media/v1"
RUNTIME_PROFILE = "dcentos-runtime-image/v1"
DAEMON = "usr/local/bin/dcentrald"
RUNTIME_MANIFEST = "etc/dcentos/runtime-image.json"
RUNTIME_SIGNATURE = "etc/dcentos/runtime-image.sig"
MAX_ELF = 48 * 1024**2
TARGETS = frozenset(seven.ROOTS) | frozenset(bm1391.TARGETS) | frozenset(c43.TARGETS) | current_am2.TARGETS | s19j.TARGETS | current_am1.GENERIC_TARGETS
# Complete audited cb482 I/J and current C24 generic S9 roots include every
# sourced immutable helper, default compatibility file and execution dependency.
# Unknown roots remain valid
# fresh releases; they do not inherit this optional retained-data policy.
BUNDLED_SELECTION_ROOTS = {
    "am1-s9": {"bytes": 25731072, "sha256":
               "0cbb22e3cd5dc395d852ace4e3bba63f3a9e9703dcd884c2ff75fba4c3a6da55"},
    "am1-s9i": {"bytes": 25722880, "sha256":
                "f532b52842de05a22372fef49b18399d2d3b5a836a77a17f06a463dcdf66973d"},
    "am1-s9j": {"bytes": 25722880, "sha256":
                "217dbefa1c9ee781db5fa6b967c8e6f5b01bcbdc07276e788b878d3a5a3147a7"},
}
# Authenticated first-party 0.9.0 ext2 media: exact whole-root/S82 observations.
# These optional data policies do not extend image or hardware admission.
BUNDLED_EXT2_SELECTION_ROOTS = {
    "am1-s15": ("00d43556cc500dd1665643304422d36f71c2aeb640e65d6fc6a4335348c486fd",
                "d206d8e20ad6557d19a09ac0a2e1b25676af0b3253b42efe6f4909c8f340a8e3"),
    "am1-t15": ("80292b00eab36162b3700fb005a9b39ab2284d38523363cb1332b95b58e6bd45",
                "d206d8e20ad6557d19a09ac0a2e1b25676af0b3253b42efe6f4909c8f340a8e3"),
    "am1-s9se": ("a6bdcba05b9a971ddc1342d41dc016e2e96560d4cf6ab3c8edb3f504db24abc5",
                 "da5436cac139006955fb532eb1c877d806acc6683fc8f3c6dd739958f610273b"),
    "am1-s9k": ("34a3c057ab3e994c5a2e33f4e482a3f958f07eba3cbf947e34de8cd0eec592df",
                "da5436cac139006955fb532eb1c877d806acc6683fc8f3c6dd739958f610273b"),
}
# Exact 0.10.0 development roots with the independently reviewed rollforward
# supervisors. Normal source authentication still checks the release key.
BUNDLED_EXT2_ROLLFORWARD_ROOTS = {
    "am1-s15": ("7829a51f35fdc42e3bde371e67f7a4a99ba25257d48dd47025c32f0b74c5752a",
                "ac520d2cde400a39a5cbdffb70d20babc2f8dac80a016e24cc8a7383e8d2b4e9"),
    "am1-t15": ("4b7b11e7a07ffcda70b7fb3ea50334ba01ecb2d02bfdeb8422fdb76d8dd8b1da",
                "ac520d2cde400a39a5cbdffb70d20babc2f8dac80a016e24cc8a7383e8d2b4e9"),
    "am1-s9se": ("625300e7de7c81c0955a63e6febf6f64417c04f19a844a2fccd242286af63a46",
                 "9d88a851a825d4f0629285243c17ce2f183068a6f1fc4a2531809a1b0eccb76c"),
    "am1-s9k": ("5e4dfd869f616539d0d7602153353e01f6d4e9f26783cab404caa1d299efe563",
                "9d88a851a825d4f0629285243c17ce2f183068a6f1fc4a2531809a1b0eccb76c"),
}
# Public-carrier development builds retain the audited rollforward supervisors.
# Later reviewed roots are packaged in native_sd_ext2_reviews.json.
BUNDLED_EXT2_DEVELOPMENT_ROOTS = {
    "am1-s15": (("aced72dfe15849574009937fa49a48c6de647a64b89bf69b5e073e41066474a0",
                 "ac520d2cde400a39a5cbdffb70d20babc2f8dac80a016e24cc8a7383e8d2b4e9"),),
    "am1-t15": (("83354631b708e70ad0da785dd5dfb081c5920cbb359113a8b432c499e51fa871",
                 "ac520d2cde400a39a5cbdffb70d20babc2f8dac80a016e24cc8a7383e8d2b4e9"),),
    "am1-s9se": (("8101a534d89911ff29f4b0c03780994c098cf7230c5fbb0fd2a170ad3d566146",
                  "9d88a851a825d4f0629285243c17ce2f183068a6f1fc4a2531809a1b0eccb76c"),),
    "am1-s9k": (("f37bfeedca86e52951d2c733d46f7ef358651b1f188a66f8c44014e2a4162cc3",
                 "9d88a851a825d4f0629285243c17ce2f183068a6f1fc4a2531809a1b0eccb76c"),),
}
# S82 sources the process/fan/recovery helpers, then invokes the session
# wrapper. The wrapper needs deploy-lock's parent-death supervision; recovery
# needs deploy-path even when no interrupted transaction exists in a new image.
SUPERVISOR_SCRIPTS = tuple("usr/libexec/dcentos/" + name for name in (
    "dcentrald-session-latch.sh", "dcentrald-process-identity.sh",
    "dcentrald-fan-custody.sh", "dcentrald-deploy-recovery.sh"))
SUPERVISOR_PROGRAMS = tuple("usr/libexec/dcentos/" + name for name in (
    "dcentos-deploy-lock", "dcentos-deploy-path"))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def bundled_daemon_selection(root, target, *, root_artifact=None):
    """Recognize one audited native startup body, not arbitrary shell policy.

    The caller must first authenticate and inspect the complete native image.
    Unknown supervisors still qualify through the existing release reader;
    they simply do not acquire this optional retained-data policy.
    """
    if target in BUNDLED_EXT2_SELECTION_ROOTS:
        candidates = (BUNDLED_EXT2_SELECTION_ROOTS[target], BUNDLED_EXT2_ROLLFORWARD_ROOTS[target],
                      *BUNDLED_EXT2_DEVELOPMENT_ROOTS.get(target, ()))
        supervisor_sha = next((expected for root_sha, expected in candidates
                               if root_artifact == {"bytes": 128 * 1024**2, "sha256": root_sha}), None)
        if supervisor_sha is None:
            supervisor_sha = reviewed_supervisor(target, root_artifact)
        if supervisor_sha is None:
            return None
        name = "etc/init.d/S82dcentrald"
        body = root.read(name)
        if hashlib.sha256(body).hexdigest() != supervisor_sha:
            return None
        return {"schema":"dcentos.native-daemon-selection/v1","board_target":target,
                "immutable_root":{"artifact":"rootfs.ext2",**root_artifact},
                "supervisor":{"path":name,**pin(body)},
                "selected_daemon_path":"/usr/local/bin/dcentrald",
                "stored_data_daemon_selected":False,"retained_compat_eligibility_required":True,
                "operator_config_path":"/data/dcentrald.toml",
                "fallback_config_path":"/etc/dcentrald.toml"}
    if target not in BUNDLED_SELECTION_ROOTS or root_artifact != BUNDLED_SELECTION_ROOTS[target]:
        return None
    name = "etc/init.d/S82dcentrald"
    name_profile = "etc/dcentos/native-zynq-sd.json"
    try:
        body = root.read(name)
        if pin(body) != {"bytes": 33864, "sha256":
                "cb1e67afca4317c959e1158503be8e39f38eba23ded019108ab642b41140d9cf"}:
            return None
        if not root.exists(name_profile):
            return None
        profile_body = root.read(name_profile, 16384)
        profile = json.loads(profile_body, object_pairs_hook=_unique)
    except (ValueError, UnicodeError):
        return None
    layout = (current_am1.geometry(target) if target in current_am1.GENERIC_TARGETS
              else seven.geometry(target))
    expected = {"schema": "dcentos.native_zynq_sd_storage.v1",
                "board_target": target, "board_family": "am1", "platform": "zynq-am1",
                "root_source": "/dev/ram0", "root_fstype": "squashfs",
                "data_device": "/dev/mmcblk0p2", "data_label": "DCENT_SD_DATA",
                "data_bytes": 64 * 1024**2, "data_uuid": layout["data_uuid"],
                "data_start_sector": layout["partitions"][-1][0]}
    if (not isinstance(profile, dict) or set(profile) != set(expected)
            or any(type(profile[key]) is not type(value) or profile[key] != value
                   for key, value in expected.items())):
        return None
    return {"schema": "dcentos.native-daemon-selection/v1", "board_target": target,
            "immutable_root": {"artifact": "rootfs.squashfs", **root_artifact},
            "native_contract": {"path": name_profile, **pin(profile_body)},
            "supervisor": {"path": name, **pin(body)},
            "selected_daemon_path": "/usr/local/bin/dcentrald",
            "stored_data_daemon_selected": False,
            "retained_compat_eligibility_required": True,
            "operator_config_path": "/data/dcentrald.toml",
            "fallback_config_path": "/etc/dcentrald.toml"}


def checked_identity(daemon: bytes, version: str, key: bytes) -> None:
    """Retain this native ARM profile in addition to the canonical identity."""
    bm1391.arm_executable(daemon)
    identity = signed_runtime.build_identity(daemon)
    if identity["machine"] != 40 or identity["version"] != version or identity["public_key"] != key:
        raise ValueError("compiled runtime key/version/profile or release flags differ")


def runtime_identity(daemon, manifest, signature, target, version, channel, key, recipe, *, root=None):
    # The independent media reader still owns geometry, protected metadata,
    # boot pins and outer signature. Shared code owns only signed runtime bytes.
    bm1391.arm_executable(daemon)
    document = signed_runtime.manifest_document(manifest)
    if target in s19j.TARGETS and "native_sd_profile_sha256" not in document:
        raise ValueError("S19j native media requires signed native SD profile binding")
    default = None
    first_boot = None
    if "first_boot_config_sha256" in document:
        if root is None:
            raise ValueError("signed first boot config requires the actual decoded root")
        first_boot = root.read(signed_runtime.FIRST_BOOT_CONFIG, signed_runtime.MAX_SETTINGS)
    native_profile = None
    if "settings_default_sha256" in document:
        if root is None:
            raise ValueError("signed settings default requires the actual decoded root")
        default = root.read(signed_runtime.SETTINGS_DEFAULT, signed_runtime.MAX_SETTINGS)
    if "native_sd_profile_sha256" in document:
        if root is None:
            raise ValueError("signed native SD profile requires the actual decoded root")
        native_profile = root.read(signed_runtime.NATIVE_SD_PROFILE, signed_runtime.MAX_NATIVE_SD_PROFILE)
    raw_key = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return signed_runtime.verify(daemon, manifest, signature, raw_key, target, channel,
                                 version, recipe, settings_default=default, first_boot_config=first_boot,
                                 native_sd_profile=native_profile)


class Root:
    def __init__(self, filesystem, *, squash=False, allow_sparse=False):
        self.fs, self.squash = filesystem, squash
        self.allow_sparse = allow_sparse

    def read(self, name, maximum=128 * 1024, *, links=1):
        if self.allow_sparse:
            return self.fs.read(name, maximum, expected_links=links, allow_sparse=True)
        if not self.squash:
            return self.fs.read(name, maximum, expected_links=links)
        inode = self.fs.find(name)
        if inode is None or inode.kind != 2 or inode.nlink != links or inode.uid or inode.gid or inode.mode & 0o022:
            raise ValueError("protected regular root file required: " + name)
        return self.fs.read_inode(inode, maximum)

    def exists(self, name):
        return self.fs.find(name) is not None

    def _entry(self, name):
        inode = self.fs.find(name)
        if inode is None:
            return None
        if self.squash:
            return inode.kind, inode.mode, inode.uid, inode.gid, inode.nlink, inode.target
        raw = self.fs.inode(inode)
        mode, uid = struct.unpack_from("<HH", raw)
        gid, links = struct.unpack_from("<HH", raw, 24)
        if any(raw[120:124]):
            raise ValueError("protected native path has a high owner ID: " + name)
        kind = {0x4000: 1, 0x8000: 2, 0xa000: 3}.get(mode & 0xf000, 0)
        target = b""
        if kind == 3:
            size = struct.unpack_from("<I", raw, 4)[0]
            if not 0 < size <= 60 or struct.unpack_from("<I", raw, 28)[0]:
                raise ValueError("bounded inline native loader symlink required: " + name)
            target = raw[40:40 + size]
        return kind, mode, uid, gid, links, target

    def resolve(self, name):
        """Resolve protected loader aliases solely inside this decoded root."""
        parts = name.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError("canonical native dependency path required")
        for _ in range(40):
            for index in range(len(parts)):
                prefix = "/".join(parts[:index + 1])
                entry = self._entry(prefix)
                if entry is None:
                    raise ValueError("native executable dependency missing: " + prefix)
                kind, mode, uid, gid, links, target = entry
                if uid or gid or (kind != 3 and mode & 0o022):
                    raise ValueError("unprotected native dependency path: " + prefix)
                if kind == 3:
                    if links != 1 or not 0 < len(target) <= 4096:
                        raise ValueError("bounded unique native loader symlink required")
                    value = target.decode("utf-8")
                    if any(ord(char) < 32 for char in value) or "\\" in value:
                        raise ValueError("invalid native loader symlink")
                    normalized = [] if value.startswith("/") else parts[:index]
                    for component in value.split("/"):
                        if component in ("", "."):
                            continue
                        if component == "..":
                            if not normalized:
                                raise ValueError("native loader symlink escapes root")
                            normalized.pop()
                        else:
                            normalized.append(component)
                    parts = normalized + parts[index + 1:]
                    if not parts:
                        raise ValueError("native loader symlink names root directory")
                    break
                if index < len(parts) - 1 and kind != 1:
                    raise ValueError("native dependency traverses a non-directory")
            else:
                return "/".join(parts)
        raise ValueError("native loader symlink cycle or depth exceeded")

    def executable(self, name, *, exact_mode=None):
        entry = self._entry(name)
        if entry is None:
            raise ValueError("required executable missing: " + name)
        mode = entry[1]
        if not mode & 0o100:
            raise ValueError("native executable lacks owner execute permission: " + name)
        if exact_mode is not None and mode & 0o7777 != exact_mode:
            raise ValueError("native executable mode differs: " + name)


class DirectoryRoot(Root):
    """Protected private staging adapter; it grants no image qualification."""
    def __init__(self, path):
        path = Path(path)
        if path.is_symlink() or not path.is_dir():
            raise ValueError("real private native staging root required")
        self.directory = path.resolve(strict=True)

    def _entry(self, name):
        path = self.directory / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        kind = 1 if stat.S_ISDIR(info.st_mode) else 2 if stat.S_ISREG(info.st_mode) else 3 if stat.S_ISLNK(info.st_mode) else 0
        target = os.readlink(path).encode("utf-8") if kind == 3 else b""
        return kind, info.st_mode, info.st_uid, info.st_gid, info.st_nlink, target

    def exists(self, name):
        return self._entry(name) is not None

    def read(self, name, maximum=128 * 1024, *, links=1):
        if self.resolve(name) != name:
            raise ValueError("direct protected native file required: " + name)
        entry = self._entry(name)
        if entry is None or entry[0] != 2 or entry[4] != links:
            raise ValueError("unique regular native dependency required: " + name)
        return seven._snapshot(self.directory / name, maximum)


def supervisor_dependencies(root, *, require_scripts=True):
    """Verify supervisor helpers and their complete in-root ELF loader closure."""
    if require_scripts:
        for name in SUPERVISOR_SCRIPTS:
            if not root.read(name).startswith(b"#!/bin/sh\n"):
                raise ValueError("native supervisor shell helper differs: " + name)
            root.executable(name)
    pending = list(SUPERVISOR_PROGRAMS)
    executable_paths = set(pending)
    observed = {}
    while pending:
        name = pending.pop()
        if name in executable_paths:
            root.executable(name, exact_mode=0o755 if name in SUPERVISOR_PROGRAMS else None)
        if name in observed:
            continue
        if len(observed) >= 64:
            raise ValueError("native supervisor dependency closure exceeds bound")
        raw = root.read(name, MAX_ELF)
        try:
            elf = arm_elf_dependencies(raw)
            if elf["kind"] not in (2, 3) or elf["search_paths"]:
                raise ValueError("shared library/executable without search overrides required")
            if name in SUPERVISOR_PROGRAMS:
                bm1391.arm_executable(raw)
        except ValueError as error:
            raise ValueError("native ARM supervisor dependency differs: " + name) from error
        observed[name] = pin(raw)
        if elf["interpreter"]:
            interpreter = root.resolve(elf["interpreter"].removeprefix("/"))
            executable_paths.add(interpreter)
            pending.append(interpreter)
        for library in elf["needed"]:
            if "/" in library or "\\" in library or library in (".", ".."):
                raise ValueError("canonical native library basename required")
            candidates = [directory + "/" + library for directory in ("lib", "usr/lib")
                          if root.exists(directory + "/" + library)]
            if not candidates:
                raise ValueError("native supervisor shared library missing: " + library)
            resolved = {root.resolve(candidate) for candidate in candidates}
            if len(resolved) != 1:
                raise ValueError("ambiguous native supervisor shared library: " + library)
            pending.extend(resolved)
    return observed


def native_mbr(layout):
    """Return the canonical native partition table for a known layout."""
    mbr = bytearray(512)
    for index, (start, count, kind) in enumerate(layout["partitions"]):
        struct.pack_into("<B3sB3sII", mbr, 446 + index * 16, 128 if index == 0 else 0,
                         b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
    mbr[510:] = b"\x55\xaa"
    return bytes(mbr)


def exact_parts(raw, layout):
    if len(raw) != layout["image_bytes"]:
        raise ValueError("exact complete native media size required")
    if raw[:512] != native_mbr(layout) or any(raw[512:1024**2]):
        raise ValueError("exact native MBR/partition geometry or gap differs")
    return [raw[start * 512:(start + count) * 512] for start, count, _ in layout["partitions"]]


def native_contents(raw, target, *, historical_recovery: bool = False):
    if target in bm1391.TARGETS or target in c43.TARGETS:
        owner = bm1391 if target in bm1391.TARGETS else c43
        parts = exact_parts(raw, {"image_bytes": owner.IMAGE_BYTES, "partitions": owner.PARTITIONS})
        boot = owner.fat32_files(parts[0])
        owner.boot_identity(boot, target)
        fs, data = owner.ExtFiles(parts[1]), owner.ExtFiles(parts[2], data=True)
        names = data.entries(2)
        if (fs.uuid == data.uuid or data.uuid != owner.DATA_UUIDS[target]
                or set(names) != {".", "..", "lost+found"} or names["."] != 2 or names[".."] != 2
                or set(data.entries(names["lost+found"])) != {".", ".."}):
            raise ValueError("exact pristine separate native data filesystem required")
        family = "bm1391" if owner is bm1391 else "c43"
        identity = {family + "-root-uuid": fs.uuid, family + "-data-uuid": data.uuid,
                    family + "-bitstream.sha256": owner.BITSTREAM_SHA256,
                    "board_family": "am1", "platform": "zynq-bm1391-stock" if owner is bm1391 else "zynq-c43"}
        artifacts = {**boot, "rootfs.ext2": parts[1], "data.ext4": parts[2], "boot.vfat": parts[0]}
        return (Root(fs, allow_sparse=owner is bm1391), identity, artifacts, owner.PARTITIONS,
                {"data_uuid": data.uuid, "root_uuid": fs.uuid})
    compact = target in current_am2.BM1397_COMPACT_TARGETS and len(raw) == current_am2.BM1397_COMPACT_IMAGE_BYTES
    if compact:
        layout = current_am2.compact_bm1397_geometry(target)
    else:
        layout = (s19j.geometry(target) if target in s19j.TARGETS else
                  current_am1.geometry(target) if target in current_am1.GENERIC_TARGETS else
                  current_am2.geometry(target) if target in current_am2.TARGETS else seven.geometry(target))
    parts = exact_parts(raw, layout)
    pins = current_am1.BOOT_PINS if layout["am1"] else seven.AM2_BOOT
    limits = {name: value[0] for name, value in pins.items()}
    if layout["am1"]:
        limits["uramdisk.image.gz"] = 48 * 1024**2
    if layout["am1"]:
        boot = read_flat_fat32(parts[0], label="DCENTOS", limits=limits)
        current_am1.check_boot_assets(target, boot, historical_recovery=historical_recovery)
    elif target in s19j.TARGETS:
        boot = s19j.read_boot(parts[0])
    else:
        # SD-ADV-M3: the published drop-1 beta bytes (s17p 90ef9c1e…,
        # s19pro 3e487b7b…) ship the legacy 4375-B uEnv; the current uEnv
        # pins bind only newly composed cards. Legacy admission is the
        # explicit named policy (see seven.AM2_LEGACY_UENV_EVIDENCE).
        boot = seven.read_am2_boot(parts[0], target, allow_legacy=not compact,
                                   partition_bytes=layout["partitions"][0][1] * 512)
    if layout["am1"]:
        wrapped = parse_uboot_legacy_image(boot["uramdisk.image.gz"])
        if (wrapped.os_id, wrapped.architecture_id, wrapped.image_type_id, wrapped.compression_id,
                wrapped.timestamp, wrapped.load_address, wrapped.entry_address) != (5, 2, 3, 1, 1700000000, 0, 0):
            raise ValueError("exact AM1 runtime ramdisk header required")
        decoder = zlib.decompressobj(31)
        raw_root = decoder.decompress(wrapped.payload, 48 * 1024**2 + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(raw_root) > 48 * 1024**2:
            raise ValueError("one bounded AM1 runtime gzip required")
    else:
        raw_root = parts[1]
    fs = SquashfsFiles(raw_root)
    if fs.compressor != (1 if layout["am1"] else 4):
        raise ValueError("native root filesystem compression differs")
    # The complete decoder validates inode reachability and hardlink counts.
    fs.inventory()
    root = Root(fs, squash=True)
    storage = json.loads(root.read("etc/dcentos/native-zynq-sd.json"), object_pairs_hook=_unique)
    wanted = {"schema": "dcentos.native_zynq_sd_storage.v1", "board_target": target,
              "board_family": "am1" if layout["am1"] else "am2",
              "platform": "zynq-am1" if layout["am1"] else "zynq-bm3-am2",
              "root_source": "/dev/ram0" if layout["am1"] else "/dev/mmcblk0p2", "root_fstype": "squashfs",
              "data_device": "/dev/mmcblk0p2" if layout["am1"] else "/dev/mmcblk0p3",
              "data_uuid": layout["data_uuid"], "data_bytes": 64 * 1024**2, "data_label": "DCENT_SD_DATA",
              "data_start_sector": layout["partitions"][-1][0]}
    if storage != wanted:
        raise ValueError("exact native SD root/data storage identity differs")
    inspect_pristine_ext4(parts[-1], expected_uuid=layout["data_uuid"])
    # New mksquashfs emits zero alignment padding; preserve and bind that exact
    # root artifact separately from the larger AM2 root partition padding.
    root_end = (fs.used + 4095) & ~4095
    if target in current_am2.TARGETS or target == "am2-s19pro":
        if root_end > current_am2.BM1398_ROOTFS_MAX_BYTES:
            raise ValueError("BM1398 rootfs exceeds the 179-LEB AM2 payload ceiling")
    artifacts = {**boot, "rootfs.squashfs": raw_root[:root_end], "data.ext4": parts[-1], "boot.vfat": parts[0]}
    return root, {key: wanted[key] for key in ("board_family", "platform")}, artifacts, layout["partitions"], {"data_uuid": layout["data_uuid"]}


def _is_a7_version(version: str | None) -> bool:
    if not isinstance(version, str) or not version:
        return False
    core = version.split("+", 1)[0].split("-", 1)[0]
    parts = core.split(".")
    if len(parts) < 2 or not all(part.isdigit() for part in parts[:2]):
        return False
    return (int(parts[0]), int(parts[1])) >= (0, 11)


def root_policy(root, target, version, identity, *, a7=None):
    if a7 is None:
        a7 = _is_a7_version(version)
    if target in c43.TARGETS or target in bm1391.TARGETS:
        family = "c43" if target in c43.TARGETS else "bm1391"
        required = ["etc/init.d/S12fpga_identity", "usr/libexec/dcentos/" + family + "-sd-ready.sh"]
    elif target in seven.ROOTS or target in current_am2.TARGETS or target in s19j.TARGETS or target in current_am1.GENERIC_TARGETS:
        required = ["etc/init.d/S45persistent", "usr/libexec/dcentos/native-zynq-sd-storage.py"]
        if target.startswith("am2-"):
            required += ["etc/init.d/S12fpga_identity", "usr/libexec/dcentos/am2-fabric-identity.sh"]
    else:
        raise ValueError("exact native startup dependency profile required")
    return _root_policy(root, target, version, identity, required_startup=required, a7=a7)


def _root_policy(root, target, version, identity, *, required_startup, a7=None):
    """Shared protected-root checks; the exact family reader owns dependencies.

    This helper grants no candidate or target admission. The public media
    reader must first prove its own image signature, boot, layout and storage.
    """
    if a7 is None:
        a7 = _is_a7_version(version)
    for name, value in {"board_target": target, **identity}.items():
        if root.read("etc/dcentos/" + name, 256) != (value + "\n").encode():
            raise ValueError("native root identity differs: " + name)
    if root.read("etc/dcentos-version", 128) != (version + "\n").encode():
        raise ValueError("native root version differs")
    if root.read("etc/dcentos/release-image", 64) not in (b"1\n", b"release_image=1\n"):
        raise ValueError("native root must be a release image")
    if root.read("etc/dcentos/mutation_policy", 1024) != b"boot-safeoff\ndaemon-hardware\n":
        raise ValueError("native SD composition cannot enable an on-target OTA writer")
    content = root.read("etc/dcentrald.toml", 65536)
    if a7:
        signed_runtime.a7_config_digest(content, require_disconnect_off=False)
    config = tomllib.loads(content.decode())
    mining, thermal = config.get("mining"), config.get("thermal")
    if not a7 and (not isinstance(mining, dict) or mining.get("enabled") is not False):
        raise ValueError("current native release must start with mining disabled")
    fan = thermal.get("fan_max_pwm") if isinstance(thermal, dict) else None
    if type(fan) not in (int, float) or not 0 <= fan <= 30:
        raise ValueError("native home fan PWM cap differs")
    if target in s19j.TARGETS:
        s19j.validate_config(config, **({"mining_enabled": True} if a7 else {}))
        if root.exists("etc/dcentos/xil25_unit_identity"):
            raise ValueError("native SD cannot inherit a lab unit unit identity stamp")
    if target in current_am2.BM1398_DEFAULTS:
        current_am2.validate_bm1398_config(target, config, **({"mining_enabled": True} if a7 else {}))
    if target in current_am1.GENERIC_TARGETS:
        current_am1.validate_s9_config(config, **({"mining_enabled": True} if a7 else {}))
    shadow = root.read("etc/shadow", 16384).decode().splitlines()
    rows = [row.split(":") for row in shadow if row.startswith("root:")]
    if len(rows) != 1 or len(rows[0]) != 9 or not rows[0][1].startswith(("!", "*")):
        raise ValueError("native release requires locked root credentials")
    forbidden = ("data/dcentrald", "data/dcentrald.toml", "data/dcentrald-experimental.toml",
                 "data/dcent/auth.json", "data/dcent/authorized_keys", "root/.ssh/authorized_keys",
                 "etc/dcentos/first-boot-authorized_keys", "etc/dcentos/external-media-ephemeral-root",
                 "etc/dcentos/xil25-seed", "etc/default/dcentrald-am2-xil-env",
                 "etc/dcentos/psu_config", "etc/dcentos/rail_gpio", "etc/dcentos/partial_yield_floor",
                 "etc/dcentos/fan_max_pwm", "etc/init.d/S81dcentos-xil25-seed",
                 "usr/local/bin/dcentrald_standalone_boot.sh",
                 "usr/sbin/sysupgrade", "usr/sbin/fw_setenv", "usr/sbin/nandwrite",
                 "etc/init.d/S99upgrade", "etc/init.d/S99verify")
    if a7:
        forbidden = (*forbidden, "etc/dcentrald/xil_override.toml")
    for name in forbidden:
        if root.exists(name):
            raise ValueError("native image contains persistent/foreign/NAND override: " + name)
    required = ["etc/dcentos-early-init.sh", "etc/init.d/S82dcentrald", *SUPERVISOR_SCRIPTS]
    required += list(required_startup)
    for name in required:
        if not root.read(name).startswith(b"#!/"):
            raise ValueError("native startup dependency missing: " + name)
        root.executable(name)
    supervisor_dependencies(root)
    canonical, alias = root.fs.find(DAEMON), root.fs.find("usr/bin/dcentrald")
    if canonical is None or canonical != alias:
        raise ValueError("native daemon consumers must share one inode")
    observed = {}
    for name, path in (("dcentrald", DAEMON), ("dcentos-init", "sbin/init"), ("dcentos-discovery", "usr/bin/dcentos-discovery")):
        root.executable(path)
        raw = root.read(path, MAX_ELF, links=2 if name == "dcentrald" else 1)
        elf = arm_elf_dependencies(raw)
        bm1391.arm_executable(raw)
        if elf["dynamic"] or elf["interpreter"] is not None or elf["needed"]:
            raise ValueError("native executable must be static ARMv7: " + name)
        observed[name] = pin(raw)
        if name != "dcentos-discovery" or root.exists("etc/dcentos/" + name + ".sha256"):
            if root.read("etc/dcentos/" + name + ".sha256", 65) != (observed[name]["sha256"] + "\n").encode():
                raise ValueError("native executable hash marker differs: " + name)
    return observed


def validate_current_native_release(path: Path, target: str, *, version: str, channel: str,
                                    pubkey: Path, hardware_recipe: str = "board-default") -> dict:
    """Check complete current media and both signatures using an explicit key."""
    try:
        return _validate(path, target, version, channel, pubkey, hardware_recipe)
    except (InvalidSignature, struct.error, zlib.error, lzma.LZMAError, EOFError) as error:
        raise ValueError("invalid current native media/signature: " + str(error)) from error


def _validate(path, target, version, channel, pubkey, recipe):
    if target not in TARGETS or channel not in ("beta", "stable", "lab-preview", "experimental") or recipe != "board-default":
        raise ValueError("exact current native target/channel/default hardware recipe required")
    path = Path(path).absolute()
    key = serialization.load_pem_public_key(seven._snapshot(Path(pubkey), 16384))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("explicit trusted Ed25519 release key required")
    metadata = seven._snapshot(Path(str(path) + ".manifest.json"), 1024**2)
    document = json.loads(metadata, object_pairs_hook=_unique)
    raw = seven._snapshot(path, 512 * 1024**2)
    image_sha256 = pin(raw)["sha256"]
    wanted = {"schema": SCHEMA, "target": target, "board_target": target,
              "image": path.name, "image_size_bytes": len(raw), "image_sha256": image_sha256,
              "install_scope": "external_media_boot", "requires_sd_present": True,
              "nand_writes": False, "physical_qualification": "pending", "boot_artifacts_complete": True,
              "version": version, "channel": channel, "hardware_recipe": recipe}
    if not isinstance(document, dict) or any(type(document.get(name)) is not type(value) or document[name] != value for name, value in wanted.items()):
        raise ValueError("exact current native media schema/identity required")
    if document.get("allow_incomplete", False) is not False:
        raise ValueError("incomplete native media refused")
    signature = seven._snapshot(Path(str(path) + ".sig"), 64)
    if len(signature) != 64:
        raise ValueError("raw outer Ed25519 signature required")
    key.verify(signature, raw)
    root, identity, artifacts, partitions, filesystem_ids = native_contents(raw, target)
    declared = {name: pin(value) for name, value in artifacts.items()}
    if document.get("artifacts") != declared or document.get("partitions") != [list(part) for part in partitions]:
        raise ValueError("actual native boot/root/data artifact or partition records differ")
    if any(document.get(name) != value for name, value in filesystem_ids.items()):
        raise ValueError("actual native filesystem UUID differs from manifest")
    manifest = root.read(RUNTIME_MANIFEST, 4096)
    runtime_signature = root.read(RUNTIME_SIGNATURE, 64)
    if (manifest != seven._snapshot(Path(str(path) + ".runtime-image.json"), 4096)
            or runtime_signature != seven._snapshot(Path(str(path) + ".runtime-image.sig"), 64)):
        raise ValueError("native in-image runtime pair differs from exports")
    runtime = runtime_identity(root.read(DAEMON, MAX_ELF, links=2), manifest, runtime_signature,
                               target, version, channel, key, recipe, root=root)
    observed = root_policy(root, target, version, identity,
                           a7=runtime["manifest_profile"] == signed_runtime.PROFILE_A7)
    if seven._snapshot(Path(str(path) + ".manifest.json"), 1024**2) != metadata:
        raise ValueError("native media manifest changed during validation")
    return {"schema": SCHEMA, "state": "signed_current_native_sd_candidate_verified", "qualified_full_candidate": True,
            "image_path": str(path), "image_sha256": image_sha256, "image_bytes": len(raw),
            "board_target": target, "version": version, "channel": channel, "hardware_recipe": recipe,
            "runtime": observed, "runtime_manifest": runtime, **filesystem_ids,
            # This pin is calculated from native_contents after outer-signature
            # verification and compared with all actual artifact records above.
            "daemon_selection": bundled_daemon_selection(
                root, target, root_artifact=declared.get(
                    "rootfs.ext2" if target in BUNDLED_EXT2_SELECTION_ROOTS else "rootfs.squashfs")),
            "independent_boot_and_root_verified": True, "release_authentication_verified": True,
            "physical_qualification": "pending", "nand_writes": False,
            "device_contact": "none", "network_contact": "none", "requires_sd_present": True}
