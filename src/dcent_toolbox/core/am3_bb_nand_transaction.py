# SPDX-License-Identifier: GPL-3.0-only
"""BB RAM-recovery transaction over a signed, structured legacy-image recipe.

This is a callable transaction implementation, not a released installer route.
The concrete adapter runs the fixed Linux MTD helper locally in a BB RAM recovery
system. Packaging Python/the helper into that system and remote Toolbox dispatch
remain separate integration work. No capsule shell member is ever executed.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
from typing import Mapping, Protocol
import uuid
import zlib

from dcent_toolbox.core.am2_xil_first_install import _read_capsule_members
from dcent_toolbox.core.am3_bb_bootenv import parse_environment, patch_boot_selection
from dcent_toolbox.core.am3_bb_nand_first_install import (
    BB_NAND_TARGET, SOURCE_LAYOUTS, inspect_am3_bb_nand_capsule,
)
from dcent_toolbox.core.flattened_device_tree import parse_fdt
from dcent_toolbox.core import am3_bb_modern_boot as modern_boot
from dcent_toolbox.core.am3_bb_recovery_ramdisk import inspect_runtime

BOOT_PLAN_SCHEMA = "dcentos.am3-bb-legacy-nvdata-boot/v1"
TRANSACTION_SCHEMA = "dcentos.am3-bb-nand-transaction/v1"
PRODUCTION_EXECUTION_READY = False
JOURNAL_SLOT_SIZE = 65536
MAX_EVENTS = 128
ATTEMPT_EVENT_BUDGET = 24
ERASE = 0x20000
SIZES = (ERASE, ERASE, ERASE, ERASE, 0x1C0000, ERASE, ERASE,
         0x500000, 0x1400000, 0x200000, 0x200000, 0x6000000)
PRESERVED = tuple(part for part in range(12) if part not in (5, 11))
PAYLOADS = {"kernel": "payload/uImage", "fdt": "payload/devicetree.dtb",
            "ramdisk": "payload/uramdisk.image.gz"}
RECOVERY_FILES = ("dcent-recovery/uImage", "dcent-recovery/devicetree.dtb",
                  "dcent-recovery/uramdisk.image.gz")
# Independent retained stock command-table/default-environment evidence:
# evidence/i02/bootloader-source-v2.json. Whole mtd4 remains separately unit-bound.
KNOWN_BOOTLOADER_IMAGES = frozenset({
    "541437c053007c401cba41ff185d97559789871020b9daa62968df3ca993bfa3",
    "e43a05c97ad0c0cb2ed73a91a5a7b249a8bb2db780ca882abb48be66e89929eb",
})
_HASH = re.compile(r"[0-9a-f]{64}\Z")


class BbTransactionError(ValueError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _mounts():
    for line in Path("/proc/mounts").read_text().splitlines():
        fields = line.split()
        if len(fields) != 6:
            raise BbTransactionError("mount inventory is invalid")
        source, mount, fs, options = fields[:4]
        decode = lambda value: re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m.group(1), 8)), value)
        yield decode(source), decode(mount), fs, options


def _read(path: Path, maximum: int = 160 * 1024 * 1024) -> bytes:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise BbTransactionError("bounded regular file required: " + str(path))
    with path.open("rb") as handle:
        data = handle.read(maximum + 1)
    if not 0 < len(data) <= maximum:
        raise BbTransactionError("file changed size: " + str(path))
    return data


def _file_sha(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise BbTransactionError("regular file required: " + str(path))
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for data in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _create(path: Path, data: bytes) -> None:
    # A power cut may strand the temporary file, but can never expose a partial
    # journal record. Hard-link publication is atomic and never replaces an
    # existing claim, artifact or event. Recovery ignores private temp names.
    temporary = path.parent / (".pending-" + str(uuid.uuid4()))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        _sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
        _sync_directory(path.parent)


def _legacy_image(data: bytes, kind: int) -> None:
    if len(data) < 64:
        raise BbTransactionError("legacy image is truncated")
    magic, hcrc, _time, size, load, entry, dcrc, os_id, arch, image_type, comp, _name = struct.unpack(
        ">7I4B32s", data[:64])
    header = data[:4] + bytes(4) + data[8:64]
    if (magic != 0x27051956 or hcrc != zlib.crc32(header) or size != len(data) - 64
            or dcrc != zlib.crc32(data[64:]) or (os_id, arch, image_type) != (5, 2, kind)):
        raise BbTransactionError("legacy image header/data/type differs")
    if kind == 2 and ((load, entry) != (0x80008000, 0x80008000) or comp not in (0, 1)):
        raise BbTransactionError("kernel load/entry/compression differs from the fixed recipe")
    # Held BBCtrl update.image.gz uses comp=none around a gzip newc payload;
    # the Linux initramfs path handles that gzip. Native builders also emit
    # comp=gzip wrappers. Do not conflate the wrapper flag with payload bytes.
    if kind == 3 and ((load, entry) != (0, 0) or comp not in (0, 1) or not data[64:].startswith(b"\x1f\x8b")):
        raise BbTransactionError("ramdisk must be a legacy gzip initramfs image")


def _check_bootloader(image: bytes, expected: str) -> None:
    if len(image) != SIZES[4]:
        raise BbTransactionError("whole original U-Boot partition required")
    fields = struct.unpack(">7I4B32s", image[:64])
    magic, hcrc, _time, size, load, entry, dcrc, os_id, arch, kind, comp, _name = fields
    header = image[:4] + bytes(4) + image[8:64]
    if (magic != 0x27051956 or size <= 0 or size > len(image)-64 or
            (load, entry, os_id, arch, kind, comp) != (0x80800000, 0, 17, 2, 5, 0) or
            zlib.crc32(header) != hcrc or zlib.crc32(image[64:64+size]) != dcrc or
            _sha(image[:64+size]) != expected or expected not in KNOWN_BOOTLOADER_IMAGES):
        raise BbTransactionError("original U-Boot does not match an independently decoded boot profile")


def load_boot_capsule(path: Path) -> dict:
    """Authenticate first, then validate the additional transaction contract.

    The older generic capsule schema is unchanged. A generic capsule without
    this signed contract cannot enter this transaction.
    """
    report = inspect_am3_bb_nand_capsule(path)
    if report.verdict != "capsule_ready":
        raise BbTransactionError("trusted transition capsule required: " + report.verdict)
    files, digest, _size = _read_capsule_members(path)
    if not files or digest != report.capsule_sha256:
        raise BbTransactionError("capsule changed during authentication")
    manifest = json.loads(files["manifest.json"])
    plan = manifest.get("bb_boot_plan")
    fields = {"schema", "source_layout", "bootloader_sha256", "bootloader_image_sha256", "source_bootcmd_sha256",
              "source_bootargs_sha256", "model", "compatible", "console", "sd_recovery_files"}
    if isinstance(plan, dict) and plan.get("schema") == modern_boot.SCHEMA:
        fields |= {"load_profile", "recovery_profile"}
    if (not isinstance(plan, dict) or set(plan) != fields or
            plan["schema"] not in (BOOT_PLAN_SCHEMA, modern_boot.SCHEMA)):
        raise BbTransactionError("exact signed BB boot plan required")
    if plan["source_layout"] not in SOURCE_LAYOUTS or report.accepted_source_layouts != (plan["source_layout"],):
        raise BbTransactionError("transaction binds exactly one original-source dialect")
    for field in ("bootloader_sha256", "source_bootcmd_sha256", "source_bootargs_sha256"):
        if not isinstance(plan[field], str) or not _HASH.fullmatch(plan[field]):
            raise BbTransactionError("invalid boot-source hash")
    if plan["bootloader_image_sha256"] not in KNOWN_BOOTLOADER_IMAGES:
        raise BbTransactionError("bootloader command profile has not been decoded")
    if plan["console"] not in ("ttyO0", "ttyS0"):
        raise BbTransactionError("unknown kernel console dialect")
    if (not isinstance(plan["sd_recovery_files"], dict) or set(plan["sd_recovery_files"]) != set(RECOVERY_FILES)
            or not all(isinstance(value, str) and _HASH.fullmatch(value) for value in plan["sd_recovery_files"].values())):
        raise BbTransactionError("signed fixed SD recovery file pins required")
    modern_boot.validate_recovery_pins(plan)
    if (not isinstance(plan["model"], str) or not plan["model"] or
            not isinstance(plan["compatible"], list) or not plan["compatible"] or
            not all(isinstance(item, str) and item for item in plan["compatible"])):
        raise BbTransactionError("exact model and compatibility required")
    try:
        kernel, fdt, ramdisk = (files[PAYLOADS[key]] for key in ("kernel", "fdt", "ramdisk"))
    except KeyError as exc:
        raise BbTransactionError("fixed payload member absent") from exc
    _legacy_image(kernel, 2)
    _legacy_image(ramdisk, 3)
    if plan["schema"] == modern_boot.SCHEMA:
        modern_boot.kernel_envelope(kernel)
        if plan["console"] != "ttyS0":
            raise BbTransactionError("modern recovery requires the source-bound ttyS0 console")
    dt = parse_fdt(fdt)
    if dt.ascii_string("/", "model") != plan["model"] or list(dt.string_list("/", "compatible")) != plan["compatible"]:
        raise BbTransactionError("payload DTB identity differs from the signed recipe")
    # Exact held legacy boot shape: kernel and ramdisk are distinct uImages,
    # DTB passed explicitly to bootm. No second-stage 'go' or shell payload.
    ramdisk_length = (len(ramdisk) + ERASE - 1) // ERASE * ERASE
    if len(kernel) > 0x800000 or len(fdt) > ERASE or ramdisk_length > 0x4000000:
        raise BbTransactionError("payload exceeds fixed NAND/RAM boot span")
    image = kernel.ljust(0x800000, b"\xff") + fdt.ljust(ERASE, b"\xff") + ramdisk
    # Preserve the exact two-command stock carrier prelude. Do not infer its
    # electrical purpose or replace it with any other family's GPIO/I2C action.
    addresses = modern_boot.ADDRESSES if plan["schema"] == modern_boot.SCHEMA else (0x80200000, 0x80f80000, 0x81000000)
    kernel_address, fdt_address, ramdisk_address = (f"0x{address:x}" for address in addresses)
    bootcmd = ("gpio set 53; i2c mw 0x24 1 0x3e; "
               "if mmc dev 0 && mmc rescan && "
               f"fatload mmc 0:1 {kernel_address} dcent-recovery/uImage && "
               f"fatload mmc 0:1 {fdt_address} dcent-recovery/devicetree.dtb && "
               f"fatload mmc 0:1 {ramdisk_address} dcent-recovery/uramdisk.image.gz; "
               f"then bootm {kernel_address} {ramdisk_address} {fdt_address}; fi; "
               f"nand read {kernel_address} 0x2000000 0x800000 && "
               f"nand read {fdt_address} 0x2800000 0x20000 && "
               f"nand read {ramdisk_address} 0x2820000 0x{ramdisk_length:x} && "
               f"bootm {kernel_address} {ramdisk_address} {fdt_address}")
    bootargs = f"console={plan['console']},115200n8 root=/dev/ram0 rw rdinit=/init panic=0"
    return {"capsule_sha256": digest, "plan": plan, "nvdata": image,
            "bootcmd": bootcmd, "bootargs": bootargs}


class NandAdapter(Protocol):
    def identity(self) -> dict: ...
    def lock(self): ...
    def require_external_storage(self, path: Path) -> None: ...
    def verify_recovery(self, plan: dict) -> None: ...
    def capture(self, part: int, destination: Path) -> None: ...
    def capture_reserved(self, part: int, destination: Path) -> None: ...
    def replace(self, part: int, before: Path, after: Path) -> None: ...


class LocalNandWindowAdapter:
    """Concrete target-local Linux transport; fixed argv, never shell execution.

    The caller pins the independently packaged helper. The deployment/image
    verifier must establish this pin before constructing the adapter.
    """
    def __init__(self, helper: Path, expected_helper_sha256: str):
        if os.name != "posix" or os.geteuid() != 0:
            raise BbTransactionError("target-local Linux root required")
        self.helper = helper
        self.helper_sha256 = expected_helper_sha256
        self._validate_helper()

    def _validate_helper(self) -> None:
        if not _HASH.fullmatch(self.helper_sha256) or _file_sha(self.helper) != self.helper_sha256:
            raise BbTransactionError("packaged NAND helper pin differs")
        if self.helper.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise BbTransactionError("packaged NAND helper is not protected")
        if os.name == "posix" and self.helper.stat().st_uid != 0:
            raise BbTransactionError("packaged NAND helper must be root-owned")

    def identity(self) -> dict:
        self._validate_helper()
        identity = {"board_target": Path("/etc/dcentos/board_target").read_text().strip(),
                    "mac": Path("/sys/class/net/eth0/address").read_text().strip(),
                    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    "model": Path("/proc/device-tree/model").read_bytes().rstrip(b"\0").decode("ascii"),
                    "compatible": Path("/proc/device-tree/compatible").read_bytes().rstrip(b"\0").decode("ascii").split("\0"),
                    "helper_sha256": self.helper_sha256}
        _identity(identity)
        return identity

    @contextlib.contextmanager
    def lock(self):
        import fcntl
        path = Path("/run/dcentos/bb-nand-transaction.lock")
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode) or status.st_uid or status.st_nlink != 1:
                raise BbTransactionError("transaction lock identity differs")
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(descriptor)

    def require_external_storage(self, path: Path) -> None:
        if path.resolve() != path.absolute():
            raise BbTransactionError("backup directory must not contain symlinks")
        candidates = []
        for source, mount, fs, options in _mounts():
            mount_path = Path(mount)
            if mount_path == path or mount_path in path.parents:
                candidates.append((len(mount), source, fs, options.split(",")))
        if not candidates:
            raise BbTransactionError("external backup mount absent")
        _length, source, fs, options = max(candidates)
        if source != "/dev/mmcblk0p2" or fs != "ext4" or "rw" not in options:
            raise BbTransactionError("durable ext4 SD partition 2 recovery storage required")

    def verify_recovery(self, plan: dict) -> None:
        if Path("/sys/class/block/mmcblk0/device/type").read_text().strip() != "SD":
            raise BbTransactionError("fixed recovery MMC device is not an SD card")
        matches = []
        for source, mount, fs, _options in _mounts():
            if source == "/dev/mmcblk0p1" and fs == "vfat":
                matches.append(Path(mount))
        if len(matches) != 1:
            raise BbTransactionError("fixed SD recovery FAT partition must be mounted exactly once")
        card = matches[0]
        images = {}
        for name, digest in plan["sd_recovery_files"].items():
            path = card / name
            if path.resolve() != path.absolute() or _file_sha(path) != digest:
                raise BbTransactionError("SD recovery file differs from signed boot plan")
            images[name] = _read(path, 64 * 1024 * 1024)
        _legacy_image(images[RECOVERY_FILES[0]], 2)
        _legacy_image(images[RECOVERY_FILES[2]], 3)
        dt = parse_fdt(images[RECOVERY_FILES[1]])
        recovery_model, recovery_compatible = modern_boot.recovery_identity(plan)
        modern_boot.validate_recovery_pins(plan)
        if (len(images[RECOVERY_FILES[0]]) > 0x800000 or len(images[RECOVERY_FILES[1]]) > ERASE or
                dt.ascii_string("/", "model") != recovery_model or
                list(dt.string_list("/", "compatible")) != recovery_compatible):
            raise BbTransactionError("SD recovery boot spans/DT identity differ")
        if plan["schema"] == modern_boot.SCHEMA:
            inspect_runtime(images[RECOVERY_FILES[2]][64:], expected_helper_sha256=self.helper_sha256)

    def _run(self, *args: object) -> None:
        self._validate_helper()
        result = subprocess.run([str(self.helper), *map(str, args)], capture_output=True,
                                text=True, timeout=600, check=False)
        if result.returncode:
            raise BbTransactionError("NAND helper failed: " + result.stderr.strip())

    def capture(self, part: int, destination: Path) -> None:
        self._run("read", f"mtd{part}", destination)

    def capture_reserved(self, part: int, destination: Path) -> None:
        self._run("read-reserved", f"mtd{part}", destination)

    def replace(self, part: int, before: Path, after: Path) -> None:
        self._run("replace", f"mtd{part}", before, after)


def _identity(value: dict) -> None:
    if (set(value) != {"board_target", "mac", "boot_id", "model", "compatible", "helper_sha256"} or
            value.get("board_target") != BB_NAND_TARGET or
            not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value.get("mac", "")) or
            str(uuid.UUID(value.get("boot_id", ""))) != value["boot_id"] or
            not _HASH.fullmatch(value.get("helper_sha256", ""))):
        raise BbTransactionError("exact current-boot BB identity required")


def _same_unit(recorded: dict, observed: dict, *, same_boot: bool) -> None:
    _identity(observed)
    keys = set(recorded) - (set() if same_boot else {"boot_id"})
    if any(recorded[key] != observed.get(key) for key in keys):
        raise BbTransactionError("transaction unit/helper/recovery identity differs")


def _capture(adapter: NandAdapter, part: int, destination: Path) -> str:
    adapter.capture(part, destination)
    if destination.is_symlink() or destination.stat().st_size != SIZES[part]:
        raise BbTransactionError("captured partition geometry differs")
    return _file_sha(destination)


def prepare_transaction(capsule: Path, directory: Path, adapter: NandAdapter) -> dict:
    """Read-only full-partition capture and durable preparation; no NAND writes."""
    bundle = load_boot_capsule(capsule)
    adapter.require_external_storage(directory.parent)
    with adapter.lock():
        identity = adapter.identity()
        _identity(identity)
        recovery_model, recovery_compatible = modern_boot.recovery_identity(bundle["plan"])
        if identity["model"] != recovery_model or identity["compatible"] != recovery_compatible:
            raise BbTransactionError("recovery DT identity differs from signed boot plan")
        adapter.verify_recovery(bundle["plan"])
        directory.mkdir(mode=0o700)
        _sync_directory(directory.parent)
        _create(directory / "capsule.tar.gz", _read(capsule))
        if _file_sha(directory / "capsule.tar.gz") != bundle["capsule_sha256"]:
            raise BbTransactionError("capsule changed before retention")
        hashes = {f"mtd{part}.before": _capture(adapter, part, directory / f"mtd{part}.before")
                  for part in range(12)}
        if hashes["mtd4.before"] != bundle["plan"]["bootloader_sha256"]:
            raise BbTransactionError("original bootloader differs from signed boot recipe")
        _check_bootloader(_read(directory / "mtd4.before", SIZES[4]), bundle["plan"]["bootloader_image_sha256"])
        before = _read(directory / "mtd5.before", ERASE)
        values = parse_environment(before).values()
        for key in ("bootcmd", "bootargs"):
            if key not in values or _sha(values[key].encode("ascii")) != bundle["plan"][f"source_{key}_sha256"]:
                raise BbTransactionError("original source boot selector differs")
        environment = patch_boot_selection(before, expected_sha256=hashes["mtd5.before"],
            expected={key: values[key] for key in ("bootcmd", "bootargs")},
            replacements={key: bundle[key] for key in ("bootcmd", "bootargs")})
        for name, data in (("nvdata.after", bundle["nvdata"]), ("bootenv.after", environment)):
            _create(directory / name, data)
            hashes[name] = _sha(data)
        _same_unit(identity, adapter.identity(), same_boot=True)
        prepared = {"schema": TRANSACTION_SCHEMA, "identity": identity,
                    "capsule_sha256": bundle["capsule_sha256"], "files": hashes}
        _create(directory / "prepared.json", _json(prepared))
        _event(directory, "prepared")
        return {**prepared, "prepared_sha256": _sha(_json(prepared)), "state": "prepared"}


def _load_prepared(directory: Path) -> tuple[dict, str]:
    raw = _read(directory / "prepared.json", 65536)
    prepared = json.loads(raw)
    if not isinstance(prepared, dict) or set(prepared) != {"schema", "identity", "capsule_sha256", "files"}:
        raise BbTransactionError("prepared transaction schema differs")
    if prepared["schema"] != TRANSACTION_SCHEMA:
        raise BbTransactionError("prepared transaction version differs")
    _identity(prepared["identity"])
    expected = {f"mtd{part}.before" for part in range(12)} | {"nvdata.after", "bootenv.after"}
    if set(prepared["files"]) != expected:
        raise BbTransactionError("complete before/after artifact inventory required")
    for name, digest in prepared["files"].items():
        if _file_sha(directory / name) != digest:
            raise BbTransactionError("retained artifact changed: " + name)
    bundle = load_boot_capsule(directory / "capsule.tar.gz")
    if bundle["capsule_sha256"] != prepared["capsule_sha256"]:
        raise BbTransactionError("retained capsule differs")
    if prepared["files"]["mtd4.before"] != bundle["plan"]["bootloader_sha256"]:
        raise BbTransactionError("retained source bootloader differs from signed recipe")
    _check_bootloader(_read(directory / "mtd4.before", SIZES[4]), bundle["plan"]["bootloader_image_sha256"])
    recovery_model, recovery_compatible = modern_boot.recovery_identity(bundle["plan"])
    if (prepared["identity"]["model"] != recovery_model or
            prepared["identity"]["compatible"] != recovery_compatible):
        raise BbTransactionError("retained recovery identity differs from signed recipe")
    if _sha(bundle["nvdata"]) != prepared["files"]["nvdata.after"]:
        raise BbTransactionError("prepared payload differs from signed recipe")
    original = parse_environment(_read(directory / "mtd5.before", ERASE)).values()
    for key in ("bootcmd", "bootargs"):
        if key not in original or _sha(original[key].encode("ascii")) != bundle["plan"][f"source_{key}_sha256"]:
            raise BbTransactionError("retained original boot selector differs from signed recipe")
    actual = parse_environment(_read(directory / "bootenv.after", ERASE)).values()
    if actual != dict(original, **{key: bundle[key] for key in ("bootcmd", "bootargs")}):
        raise BbTransactionError("prepared environment differs from signed recipe")
    return prepared, _sha(raw)


def _history(directory: Path) -> list[dict]:
    events = []
    previous = "0" * 64
    for number, path in enumerate(sorted(directory.glob("event-*.json"))):
        if path.name != f"event-{number:06d}.json":
            raise BbTransactionError("transaction journal sequence differs")
        raw = _read(path, 65536)
        item = json.loads(raw)
        if set(item) != {"state", "previous_sha256", "detail"} or item["previous_sha256"] != previous:
            raise BbTransactionError("transaction journal chain differs")
        previous = _sha(raw)
        events.append(item)
    return events


def _event(directory: Path, state: str, detail: str = "") -> None:
    history = _history(directory)
    if len(history) >= MAX_EVENTS:
        raise BbTransactionError("bounded transaction journal exhausted")
    previous = _file_sha(directory / f"event-{len(history)-1:06d}.json") if history else "0" * 64
    destination = directory / f"event-{len(history):06d}.json"
    data = _json({"state": state, "previous_sha256": previous, "detail": detail[:4096]})
    reserved = directory / f".journal-slot-{len(history):06d}"
    if not reserved.exists():
        # Preparation precedes write-workspace reservation.
        _create(destination, data)
        return
    _allocated_file(reserved, JOURNAL_SLOT_SIZE)
    descriptor = os.open(reserved, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "r+b") as handle:
        handle.write(data.ljust(JOURNAL_SLOT_SIZE, b" "))
        handle.flush()
        os.fsync(handle.fileno())
    # Publish an already allocated inode. ENOSPC/EROFS at directory publication
    # remains possible; recovery must not depend on a successful journal write.
    os.link(reserved, destination)
    _sync_directory(directory)
    reserved.unlink()
    _sync_directory(directory)


def _allocated_file(path: Path, size: int) -> None:
    status = path.lstat()
    if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1 or status.st_size != size or
            (os.name == "posix" and (status.st_uid != 0 or status.st_mode & 0o077 or
                                     status.st_blocks * 512 < size))):
        raise BbTransactionError("exact allocated private workspace file required: " + path.name)


def _reserve_file(path: Path, size: int) -> None:
    if path.exists() or path.is_symlink():
        _allocated_file(path, size)
        return
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) |
                         getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "r+b") as handle:
            if hasattr(os, "posix_fallocate"):
                os.posix_fallocate(handle.fileno(), 0, size)
            else:
                remaining = size
                while remaining:
                    chunk = min(remaining, 1024 * 1024)
                    handle.write(bytes(chunk))
                    remaining -= chunk
            handle.flush()
            os.fsync(handle.fileno())
        _sync_directory(path.parent)
        _allocated_file(path, size)
    except Exception:
        # Only this new incomplete reservation is disposable; before-images and
        # existing valid workspace slots are never removed during recovery.
        path.unlink(missing_ok=True)
        raise


def _reserve_workspace(directory: Path, *, recovery: bool = False,
                       journal_errors: list[str] | None = None) -> None:
    count = len(_history(directory))
    if not recovery and count + ATTEMPT_EVENT_BUDGET > MAX_EVENTS:
        raise BbTransactionError("insufficient bounded journal capacity; recovery workspace review required")
    # One exact-size allocated slot per partition suffices: after replace has
    # consumed its before-image, the same slot is reused for independent readback.
    # Failed attempts retain no additional 96MiB captures. These files survive
    # process loss and are reused; allocation is never a sparse truncate.
    for part, size in enumerate(SIZES):
        _reserve_file(directory / f".scratch-mtd{part}", size)
    for number in range(count, min(count + ATTEMPT_EVENT_BUDGET, MAX_EVENTS)):
        try:
            _reserve_file(directory / f".journal-slot-{number:06d}", JOURNAL_SLOT_SIZE)
        except Exception as exc:
            if not recovery:
                raise
            if journal_errors is not None:
                journal_errors.append(f"journal reservation: {exc}")
            break


def _scratch_capture(directory: Path, part: int, adapter: NandAdapter) -> tuple[Path, str]:
    output = directory / f".scratch-mtd{part}"
    _allocated_file(output, SIZES[part])
    adapter.capture_reserved(part, output)
    _allocated_file(output, SIZES[part])
    return output, _file_sha(output)


def _recovery_event(directory: Path, state: str, errors: list[str], detail: str = "") -> None:
    try:
        _event(directory, state, detail)
    except Exception as exc:
        errors.append(f"{state}: {exc}")


def confirmation_token(prepared_sha256: str, identity: Mapping, action: str, nonce: str) -> str:
    if not _HASH.fullmatch(prepared_sha256) or action not in ("install", "restore") or str(uuid.UUID(nonce)) != nonce:
        raise BbTransactionError("invalid transaction authorization scope")
    return f"BB-NAND:{action}:{prepared_sha256}:{identity['mac']}:{identity['boot_id']}:{nonce}"


def _authorize(directory: Path, digest: str, identity: dict, action: str, nonce: str, token: str) -> None:
    expected = confirmation_token(digest, identity, action, nonce)
    if token != expected:
        raise BbTransactionError("exact one-shot operator confirmation required")
    _create(directory / ("authority-" + _sha(token.encode()) + ".json"),
            _json({"action": action, "prepared_sha256": digest, "identity": identity, "nonce": nonce}))


def _verify_preserved(directory: Path, prepared: dict, adapter: NandAdapter, observed: dict) -> None:
    for part in PRESERVED:
        _same_unit(observed, adapter.identity(), same_boot=True)
        _output, digest = _scratch_capture(directory, part, adapter)
        if digest != prepared["files"][f"mtd{part}.before"]:
            raise BbTransactionError("preserved partition changed: mtd" + str(part))


def _verify_destination(directory: Path, part: int, desired: Path, adapter: NandAdapter, observed: dict) -> None:
    _same_unit(observed, adapter.identity(), same_boot=True)
    output, _digest = _scratch_capture(directory, part, adapter)
    with output.open("rb") as current, desired.open("rb") as expected:
        while True:
            wanted = expected.read(1024 * 1024)
            if not wanted:
                break
            if current.read(len(wanted)) != wanted:
                raise BbTransactionError("independent destination readback differs")
        for tail in iter(lambda: current.read(1024 * 1024), b""):
            if tail != b"\xff" * len(tail):
                raise BbTransactionError("independent erased-tail readback differs")


def _restore(directory: Path, prepared: dict, adapter: NandAdapter, observed: dict,
             journal_errors: list[str]) -> None:
    _recovery_event(directory, "restore_started", journal_errors)
    # Restoring env alone would boot an original LuxOS root that mtd11 no longer
    # contains. Restore the entire original nvdata first, then original env.
    for part in (11, 5):
        _same_unit(observed, adapter.identity(), same_boot=True)
        current, digest = _scratch_capture(directory, part, adapter)
        desired = directory / f"mtd{part}.before"
        if digest != prepared["files"][desired.name]:
            _recovery_event(directory, f"restore_mtd{part}_started", journal_errors)
            _same_unit(observed, adapter.identity(), same_boot=True)
            adapter.replace(part, current, desired)
        _verify_destination(directory, part, desired, adapter, observed)
        _recovery_event(directory, f"restore_mtd{part}_verified", journal_errors)
    _verify_preserved(directory, prepared, adapter, observed)
    _recovery_event(directory, "original_source_restored_boot_pending", journal_errors)


def execute_transaction(directory: Path, adapter: NandAdapter, *, token: str, nonce: str, restore: bool = False) -> dict:
    """Install or recover; always preserve backups, never reboot automatically.

    The exact confirmation includes the observed boot ID. A resumed recovery
    needs a fresh confirmation on its current recovery boot. Interrupted writes
    can only enter restoration, never optimistically continue toward commit.
    """
    adapter.require_external_storage(directory)
    with adapter.lock():
        prepared, digest = _load_prepared(directory)
        adapter.verify_recovery(load_boot_capsule(directory / "capsule.tar.gz")["plan"])
        observed = adapter.identity()
        _same_unit(prepared["identity"], observed, same_boot=not restore)
        history = _history(directory)
        if not history or (not restore and history[-1]["state"] != "prepared"):
            raise BbTransactionError("transaction is not at its fresh prepared state; recovery required")
        if restore and history[-1]["state"] == "original_source_restored_boot_pending":
            raise BbTransactionError("original-source restoration already completed")
        journal_errors: list[str] = []
        def outcome(state: str, **errors) -> dict:
            result = {"state": state, **errors, "reboot_performed": False}
            if journal_errors:
                result["journal_errors"] = journal_errors
                result["journal_durable"] = False
            return result
        try:
            _authorize(directory, digest, observed, "restore" if restore else "install", nonce, token)
            _reserve_workspace(directory, recovery=restore, journal_errors=journal_errors)
            _verify_preserved(directory, prepared, adapter, observed)
        except Exception as exc:
            if not restore:
                raise
            _recovery_event(directory, "recovery_required", journal_errors, str(exc))
            return outcome("recovery_required", error=str(exc))
        if restore:
            try:
                _restore(directory, prepared, adapter, observed, journal_errors)
            except Exception as exc:
                _recovery_event(directory, "recovery_required", journal_errors, str(exc))
                return outcome("recovery_required", error=str(exc))
            return outcome("original_source_restored_boot_pending")
        started = False
        try:
            # Recheck every mutable before-image BEFORE either first erase.
            for part in (5, 11):
                _same_unit(observed, adapter.identity(), same_boot=True)
                _current, current_digest = _scratch_capture(directory, part, adapter)
                if current_digest != prepared["files"][f"mtd{part}.before"]:
                    raise BbTransactionError("destination changed since preparation")
            for part, name in ((11, "nvdata.after"), (5, "bootenv.after")):
                _same_unit(observed, adapter.identity(), same_boot=True)
                _event(directory, f"mtd{part}_write_started")
                started = True
                _same_unit(observed, adapter.identity(), same_boot=True)
                adapter.replace(part, directory / f"mtd{part}.before", directory / name)
                _verify_destination(directory, part, directory / name, adapter, observed)
                _event(directory, f"mtd{part}_verified")
            _verify_preserved(directory, prepared, adapter, observed)
            _event(directory, "write_verified_boot_pending")
            return {"state": "write_verified_boot_pending", "reboot_performed": False}
        except Exception as exc:
            _recovery_event(directory, "install_failed", journal_errors, str(exc))
            if not started:
                return outcome("refused_before_write", error=str(exc))
            try:
                _restore(directory, prepared, adapter, observed, journal_errors)
            except Exception as recovery:
                _recovery_event(directory, "recovery_required", journal_errors, str(recovery))
                return outcome("recovery_required", error=str(exc), recovery_error=str(recovery))
            return outcome("original_source_restored_boot_pending", error=str(exc))
