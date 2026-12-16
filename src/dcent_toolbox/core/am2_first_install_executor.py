# SPDX-License-Identifier: GPL-3.0-only
"""Executable AM2 dual-UBI first-install transaction and pinned SSH adapter.

The old capsule schema remains valid for inspection. Execution additionally
requires the canonical stage1 and embedded kernel/rootfs, exact-unit full NAND
backup, an externally pinned recovery image, and the operator's mining config.
No prior successful DCENT installation is required to try an experimental image.
The original slot and factory partitions are retained; commit never reboots.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import time
from typing import Any, Protocol
import uuid
import zlib

from dcent_toolbox.core import am2_xil_first_install as capsule_contract

STAGE1_PATH = Path(__file__).resolve().parents[1] / "_am2_first_install" / "stage1.sh"
KERNEL_MEMBER = "payload/kernel"
ROOTFS_MEMBER = "payload/rootfs"
FPGA_MEMBER = "payload/am2-fabric.itb"
WRITER_MEMBER = "tools/am2-nand-window-armv7"
VENDOR_BOOT_PLACEHOLDER = "__DCENT_VENDOR_NANDBOOT__"
FPGA_SHA256 = "4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22"
BOOT_ENV_KEYS = frozenset({"nandboot", "dcent_native_slot", "dcent_vendor_nandboot",
                           "dcent_fpga_hash_pin", "dcent_fpga_load",
                           "dcent_nand_fallback", "dcent_nandboot"})
TRANSACTION_SCHEMA = "dcent-toolbox.am2-first-install-session.v1"
RECEIPT_SCHEMA = "dcentos.am2-dual-ubi-receipt.v1"
EXECUTABLE_SOURCES = frozenset({
    "braiins-dual-ubi-mtd7-mtd8", "luxos-dual-ubi-mtd7-mtd8",
})
EXPECTED_PARTITIONS = (
    ("boot", 8 * 1024**2), ("boot-failover", 12 * 1024**2),
    ("fpga1", 2 * 1024**2), ("fpga2", 2 * 1024**2),
    ("uboot_env", 512 * 1024), ("miner_cfg", 512 * 1024),
    ("recovery", 87 * 1024**2), ("firmware1", 57 * 1024**2),
    ("firmware2", 57 * 1024**2), ("factory", 30 * 1024**2),
)
FW_ENV_CONFIG = b"/dev/mtd4 0x00000 0x20000 0x20000 1\n/dev/mtd4 0x20000 0x20000 0x20000 1\n"


class Am2FirstInstallError(ValueError):
    """Input refusal or incomplete target transaction; never inferred success."""


def _starter_binding(files):
    return {"signed_digest": files["first-boot.sha256"]} if "first-boot.sha256" in files else {}


def validate_first_install_config(path: Path, *, signed_digest: bytes | None = None) -> bytes:
    """Capture exact config bytes under the admitted capsule policy."""
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= 1024**2):
            raise Am2FirstInstallError("explicit regular first-install configuration required")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Am2FirstInstallError("first-install configuration changed while opening")
            data = handle.read(1024**2 + 1)
            after = os.fstat(handle.fileno())
            if (after.st_size, after.st_mtime_ns, after.st_nlink) != (info.st_size, info.st_mtime_ns, 1):
                raise Am2FirstInstallError("first-install configuration changed while reading")
        if len(data) != info.st_size:
            raise Am2FirstInstallError("first-install configuration read was incomplete")
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        document = tomllib.loads(data.decode("utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise Am2FirstInstallError("first-install configuration is not a bounded regular UTF-8 TOML file") from error
    mining = document.get("mining")
    if signed_digest is not None:
        if (hashlib.sha256(data).hexdigest().encode("ascii") != signed_digest
                or not isinstance(mining, dict) or mining.get("enabled") is not True):
            raise Am2FirstInstallError("normal first install requires the exact signed enabled starter")
        return data
    if not isinstance(mining, dict):
        raise Am2FirstInstallError("first install requires mining.enabled=false; select Start after verification")
    enabled = mining.get("enabled")
    if enabled is False:
        return data
    if enabled is True and _is_a7_empty_pool_idle_config(document):
        return data
    raise Am2FirstInstallError(
        "first install requires mining.enabled=false (or A7 mining.enabled=true "
        "with explicit empty pool url); select Start after verification"
    )


def _is_a7_empty_pool_idle_config(document: dict[str, Any]) -> bool:
    """True when an A7 config enables mining ONLY in idle-until-pool state.

    Requires an explicit empty pool URL (either ``[pool] url = ""`` or a
    non-empty ``[[pools]]`` list where every entry has ``url = ""``) and zero
    non-empty pool URLs anywhere in ``pool``/``pools``.
    """
    pool = document.get("pool")
    pools = document.get("pools")
    saw_explicit_empty = False
    if pool is not None:
        if not isinstance(pool, dict):
            return False
        if "url" in pool:
            if not isinstance(pool["url"], str) or pool["url"].strip() != "":
                return False
            saw_explicit_empty = True
    if pools is not None:
        if not isinstance(pools, list):
            return False
        for entry in pools:
            if not isinstance(entry, dict) or "url" not in entry:
                return False
            if not isinstance(entry["url"], str) or entry["url"].strip() != "":
                return False
            saw_explicit_empty = True
    return saw_explicit_empty


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unique_json(pairs: list[tuple[str, Any]]) -> dict:
    data = {}
    for key, value in pairs:
        if key in data:
            raise Am2FirstInstallError(f"duplicate JSON key: {key}")
        data[key] = value
    return data


def _load_json(path: Path) -> dict:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 1024**2:
        raise Am2FirstInstallError(f"missing or invalid JSON input: {path.name}")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json)
    if not isinstance(data, dict):
        raise Am2FirstInstallError("JSON input must be an object")
    return data


def _atomic_json(path: Path, value: dict, *, new: bool = False) -> None:
    encoded = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    if new:
        with path.open("xb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
    else:
        temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
        with temporary.open("xb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)


def _parse_kv(text: str) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in result:
            raise Am2FirstInstallError("ambiguous key/value receipt")
        result[key] = value
    return result


def refuse_braiins_2610(text: str) -> None:
    from .braiins_2610_layout import is_braiins_2610_map, refusal_text
    if is_braiins_2610_map(text):
        raise Am2FirstInstallError(refusal_text())


def validate_partition_map(text: str) -> None:
    refuse_braiins_2610(text)
    rows = []
    for line in text.splitlines():
        if line.startswith("dev:"):
            continue
        match = re.fullmatch(r'mtd(\d+): ([0-9a-f]{8}) ([0-9a-f]{8}) "([^"\r\n]+)"', line)
        if not match:
            raise Am2FirstInstallError("invalid exact AM2 partition record")
        rows.append((int(match[1]), match[4], int(match[2], 16), int(match[3], 16)))
    expected = [(i, name, size, 131072) for i, (name, size) in enumerate(EXPECTED_PARTITIONS)]
    if rows != expected:
        raise Am2FirstInstallError("partition map is not the AM2 dual-UBI layout")


def validate_fw_env_config(raw: bytes) -> None:
    """Accept libubootenv comments/spacing with one exact redundant geometry."""
    rows = []
    for line in raw.decode("ascii").splitlines():
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) not in {4, 5} or fields[0] != "/dev/mtd4":
            raise Am2FirstInstallError("fw_env.config differs from redundant-copy geometry")
        numbers = []
        for index, value in enumerate(fields[1:]):
            if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", value):
                raise Am2FirstInstallError("fw_env.config has a nonnumeric field")
            # Held fw_env uses C base-zero offsets, but hexadecimal sizes.
            # Its real ARM probe admits offset131072/size20000 and refuses
            # offset20000 as misaligned. Explicit 0x is canonical for both.
            if index == 0:
                base = 16 if value.lower().startswith("0x") else (8 if value.startswith("0") else 10)
                try:
                    numbers.append(int(value, base))
                except ValueError as error:
                    raise Am2FirstInstallError("fw_env.config offset is invalid") from error
            else:
                numbers.append(int(value, 16))
        if len(numbers) == 3:
            numbers.append(1)
        rows.append(tuple(numbers))
    if rows != [(0, 131072, 131072, 1), (131072, 131072, 131072, 1)]:
        raise Am2FirstInstallError("fw_env.config differs from redundant-copy geometry")


def validate_kernel_image(kernel: bytes, target: str = "am2-s19jpro-zynq") -> None:
    """Validate AM2's padded OpenWrt FIT or legacy ARM/Linux uImage.

    The signed capsule supplies authenticity; old FIT CRC32/SHA1 nodes only
    detect image corruption. FIT padding is the held UBI image's erased 0xff.
    """
    target = capsule_contract.canonical_first_install_target(target)
    expected_model = {
        "am2-s19jpro-zynq": "Antminer X19 Miner Control Board",
        "am2-s19pro": "Antminer X19 Miner Control Board",
        "am2-s17p": "Antminer S17 Miner Control Board",
        "am2-s17plus": "Antminer S17 Miner Control Board",
        "am2-t17": "Antminer S17 Miner Control Board",
        "am2-t17plus": "Antminer S17 Miner Control Board",
    }[target]
    if kernel[:4] == b"\xd0\x0d\xfe\xed":
        from dcent_toolbox.core.flattened_device_tree import FdtLimits, parse_fdt
        if len(kernel) < 40:
            raise Am2FirstInstallError("truncated FIT header")
        size = struct.unpack_from(">I", kernel, 4)[0]
        if size > len(kernel) or any(byte != 255 for byte in kernel[size:]):
            raise Am2FirstInstallError("FIT size or erased-byte padding differs")
        document = parse_fdt(kernel[:size], limits=FdtLimits(
            max_total_bytes=2920448, max_property_bytes=2920448,
            max_nodes=128, max_properties=512, max_depth=16,
        ))
        image_types = {}
        for node in document.nodes:
            if not node.path.startswith("/images/") or node.path.count("/") != 2:
                continue
            name = node.path.rsplit("/", 1)[1]
            kind = document.ascii_string(node.path, "type")
            if kind not in {"kernel", "flat_dt"} or document.ascii_string(node.path, "arch") != "arm":
                raise Am2FirstInstallError("FIT image is not an AM2 ARM kernel/device tree")
            payload = document.require_property(node.path, "data")
            if not payload:
                raise Am2FirstInstallError("FIT image payload is empty")
            if kind == "kernel" and document.ascii_string(node.path, "os") != "linux":
                raise Am2FirstInstallError("FIT kernel does not declare Linux")
            compression = document.ascii_string(node.path, "compression")
            if compression not in ({"none", "gzip"} if kind == "kernel" else {"none"}):
                raise Am2FirstInstallError("FIT image compression is unsupported")
            if kind == "kernel" and any(document.u32_cells(node.path, key) != (0x8000,)
                                         for key in ("load", "entry")):
                raise Am2FirstInstallError("FIT kernel load/entry differs from AM2 boot contract")
            hashes = [child for child in document.nodes
                      if child.path.rsplit("/", 1)[0] == node.path]
            if not hashes:
                raise Am2FirstInstallError("FIT image has no integrity hash")
            for hash_node in hashes:
                algorithm = document.ascii_string(hash_node.path, "algo")
                if algorithm == "crc32":
                    computed = struct.pack(">I", zlib.crc32(payload))
                elif algorithm in {"sha1", "sha256"}:
                    computed = hashlib.new(algorithm, payload).digest()
                else:
                    raise Am2FirstInstallError("FIT integrity algorithm is unsupported")
                if document.require_property(hash_node.path, "value") != computed:
                    raise Am2FirstInstallError("FIT embedded-image hash mismatch")
            if kind == "flat_dt":
                dtb = parse_fdt(payload)
                if (dtb.string_list("/", "compatible") != ("xlnx,zynq-7000",)
                        or dtb.ascii_string("/", "model") != expected_model):
                    raise Am2FirstInstallError("FIT device tree does not bind the AM2 control board")
            image_types[name] = kind
        default = document.ascii_string("/configurations", "default")
        configs = [node for node in document.nodes
                   if node.path.startswith("/configurations/") and node.path.count("/") == 2]
        if (len(configs) != 1 or len(image_types) != 2
                or configs[0].path != "/configurations/" + default):
            raise Am2FirstInstallError("FIT must select one exact kernel/device-tree configuration")
        for node in configs:
            if {prop.name for prop in node.properties} - {"description", "kernel", "fdt"}:
                raise Am2FirstInstallError("FIT configuration contains unsupported boot actions")
            for key, kind in (("kernel", "kernel"), ("fdt", "flat_dt")):
                if image_types.get(document.ascii_string(node.path, key)) != kind:
                    raise Am2FirstInstallError("FIT configuration references the wrong image")
        return
    if expected_model != "Antminer X19 Miner Control Board":
        raise Am2FirstInstallError("17-family NAND kernel requires its model-bound FIT")
    if len(kernel) < 64 or kernel[:4] != b"\x27\x05\x19\x56":
        raise Am2FirstInstallError("kernel is not an AM2 FIT or legacy uImage")
    header = bytearray(kernel[:64])
    header_crc = struct.unpack_from(">I", header, 4)[0]
    header[4:8] = b"\0" * 4
    size = struct.unpack_from(">I", header, 12)[0]
    data_crc = struct.unpack_from(">I", header, 24)[0]
    if (zlib.crc32(header) != header_crc or size != len(kernel) - 64
            or zlib.crc32(kernel[64:]) != data_crc or kernel[28:31] != b"\x05\x02\x02"):
        raise Am2FirstInstallError("uImage header/data CRC, ARM/Linux type or size differs")


def validate_rootfs_image(rootfs: bytes) -> None:
    """Check the SquashFS superblock and payload extent, never a UBI container."""
    if len(rootfs) < 96 or rootfs[:4] != b"hsqs":
        raise Am2FirstInstallError("rootfs is not little-endian SquashFS")
    block_size = struct.unpack_from("<I", rootfs, 12)[0]
    compression, block_log = struct.unpack_from("<HH", rootfs, 20)
    version = struct.unpack_from("<HH", rootfs, 28)
    used = struct.unpack_from("<Q", rootfs, 40)[0]
    # The admitted AM2 4.4.92 BSP uses XZ. In particular, a structurally valid
    # zstd SquashFS would require a newer kernel and must not reach the writer.
    if compression != 4:
        raise Am2FirstInstallError("AM2 boot contract requires XZ SquashFS")
    if (version != (4, 0)
            or not 12 <= block_log <= 20 or block_size != 1 << block_log
            or not 96 <= used <= len(rootfs)):
        raise Am2FirstInstallError("SquashFS superblock or data extent is invalid")


def runtime_board_target(target: str) -> str:
    target = capsule_contract.canonical_first_install_target(target)
    # The established install dialect uses this one legacy exact spelling;
    # firmware runtime admission uses its canonical board descriptor spelling.
    return "am2-s19j" if target == "am2-s19jpro-zynq" else target


def validate_runtime_rootfs(rootfs: bytes, target: str, version: str, *, recipe="board-default") -> dict:
    """Bind actual packaged daemon bytes to the same trusted capsule key."""
    from . import signed_runtime_image
    from .install_package import _load_release_pubkey_bytes
    board = runtime_board_target(target)
    key = _load_release_pubkey_bytes()
    if key is None:
        raise Am2FirstInstallError("AM2 runtime has no independently trusted release key")
    try:
        files = signed_runtime_image.squashfs_files(rootfs)
        from .am2_first_install_policy import verified_starter
        document = signed_runtime_image.verify_files(files, key, board, "beta", version, recipe)
        verified_starter(document, files, recipe)
        return document
    except ValueError as error:
        raise Am2FirstInstallError("AM2 signed runtime refused: " + str(error)) from error


def validate_fpga_image(raw: bytes) -> None:
    """Bind the one uncompressed fabric image consumed by verified imxtract."""
    from dcent_toolbox.core.flattened_device_tree import FdtLimits, parse_fdt
    if not 40 <= len(raw) <= 2097152:
        raise Am2FirstInstallError("FPGA FIT exceeds its exact 2 MiB partition")
    size = struct.unpack_from(">I", raw, 4)[0]
    if size > len(raw) or any(byte != 255 for byte in raw[size:]):
        raise Am2FirstInstallError("FPGA FIT padding/extent differs")
    doc = parse_fdt(raw[:size], limits=FdtLimits(
        max_total_bytes=2097152, max_property_bytes=2097152,
        max_nodes=16, max_properties=32, max_depth=5))
    path = "/images/system-bit"
    if {node.path for node in doc.nodes} != {"/", "/images", path, path + "/hash-1"}:
        raise Am2FirstInstallError("FPGA FIT must contain only the exact fabric image")
    if any(doc.ascii_string(path, name) != value for name, value in
           (("type", "firmware"), ("arch", "arm"), ("compression", "none"))):
        raise Am2FirstInstallError("FPGA FIT image contract differs")
    data = doc.require_property(path, "data")
    if len(data) != 2083859 or _sha(data) != FPGA_SHA256:
        raise Am2FirstInstallError("FPGA FIT does not contain the admitted exact donor")
    if (doc.ascii_string(path + "/hash-1", "algo") != "sha256"
            or doc.require_property(path + "/hash-1", "value") != bytes.fromhex(FPGA_SHA256)):
        raise Am2FirstInstallError("FPGA FIT verified-extraction hash differs")


def validate_static_arm_writer(raw: bytes) -> None:
    """Require a self-contained ARM ELF; release signature binds its code."""
    if (len(raw) < 52 or len(raw) > 4 * 1024**2 or raw[:7] != b"\x7fELF\x01\x01\x01"
            or struct.unpack_from("<HH", raw, 16) != (2, 40)):
        raise Am2FirstInstallError("NAND writer is not a static ARM executable")
    offset = struct.unpack_from("<I", raw, 28)[0]
    stride, count = struct.unpack_from("<HH", raw, 42)
    if stride != 32 or not 1 <= count <= 32 or offset + stride * count > len(raw):
        raise Am2FirstInstallError("NAND writer ELF program headers differ")
    kinds = [struct.unpack_from("<I", raw, offset + stride * i)[0] for i in range(count)]
    if 1 not in kinds or 2 in kinds or 3 in kinds:
        raise Am2FirstInstallError("NAND writer requires a dynamic loader")


def validate_boot_template(raw: bytes, firmware: int) -> dict[str, str]:
    data = json.loads(raw, object_pairs_hook=_unique_json)
    if (not isinstance(data, dict) or set(data) != BOOT_ENV_KEYS
            or any(not isinstance(value, str) or not value or len(value) > 8192
                   or any(c in value for c in "\r\n\0") for value in data.values())
            or data["dcent_native_slot"] != str(firmware)
            or data["dcent_vendor_nandboot"] != VENDOR_BOOT_PLACEHOLDER):
        raise Am2FirstInstallError("signed NAND boot template differs")
    return data


def executable_capsule_members(path: Path, target: str, source: str) -> tuple[dict[str, bytes], str]:
    report = capsule_contract.inspect_am2_first_install_capsule(path)
    if report.verdict != "capsule_ready":
        raise Am2FirstInstallError(f"capsule refused: {report.verdict}: {report.failures}")
    if report.board_target != target or source not in report.accepted_source_layouts:
        raise Am2FirstInstallError("capsule does not bind this exact target/source")
    if source not in EXECUTABLE_SOURCES or report.transition_mechanism != "inactive_slot_write":
        raise Am2FirstInstallError("this executor implements dual-UBI; use the stock boot-chain transition lane")
    files, digest, _ = capsule_contract._read_capsule_members(path)
    if digest != report.capsule_sha256:
        raise Am2FirstInstallError("capsule changed during admission")
    expected_stage1 = STAGE1_PATH.read_bytes()
    if files.get(capsule_contract.STAGE1_MEMBER) != expected_stage1:
        raise Am2FirstInstallError("capsule must carry this executor's exact canonical stage1")
    for member, limit in ((KERNEL_MEMBER, 2920448), (ROOTFS_MEMBER, 22728704)):
        if not 0 < len(files.get(member, b"")) <= limit:
            raise Am2FirstInstallError(f"{member} missing or exceeds the exact AM2 window")
    validate_kernel_image(files[KERNEL_MEMBER], target)
    validate_rootfs_image(files[ROOTFS_MEMBER])
    starter = {}
    if getattr(report, "hardware_recipe", "board-default") == "board-default":
        validate_runtime_rootfs(files[ROOTFS_MEMBER], target, report.version)
    else:
        verified = validate_runtime_rootfs(files[ROOTFS_MEMBER], target, report.version, recipe=report.hardware_recipe)
        starter["first-boot.sha256"] = verified["first_boot_config_sha256"].encode("ascii")
    validate_fpga_image(files.get(FPGA_MEMBER, b""))
    validate_static_arm_writer(files.get(WRITER_MEMBER, b""))
    for firmware in (1, 2):
        validate_boot_template(files.get(f"payload/bootenv{firmware}.json", b"{}"), firmware)
    return {
        **starter, "stage1.sh": expected_stage1,
        "kernel": files[KERNEL_MEMBER], "rootfs": files[ROOTFS_MEMBER],
        "am2-fabric.itb": files[FPGA_MEMBER], "am2-nand-window": files[WRITER_MEMBER],
        **{f"bootenv{fw}.json": files[f"payload/bootenv{fw}.json"] for fw in (1, 2)},
    }, digest


def validate_recovery_inputs(artifact_dir: Path, target: str, mac: str) -> str:
    """Reuse the existing full-NAND verifier, without postinstall proof loops."""
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.unlocks.firmware_backup import (
        AM2_FULL_NAND_MANIFEST, _inspect_am2_full_nand_backup,
    )
    miner = Miner(ip="127.0.0.1")
    miner.mac = mac
    miner.platform.board_target = target
    manifest = artifact_dir / AM2_FULL_NAND_MANIFEST
    initial_sha = _file_sha(manifest)
    data = _load_json(manifest)
    identity = data.get("miner", data)
    if not isinstance(identity, dict):
        raise Am2FirstInstallError("backup identity is not an object")
    rows = data.get("partitions")
    if not isinstance(rows, list) or len(rows) != 10 or not all(isinstance(row, dict) for row in rows):
        raise Am2FirstInstallError("backup must contain exactly ten partition objects")
    # The older inspector tolerates a missing/family target; first install does not.
    if capsule_contract.canonical_first_install_target(str(identity.get("board_target", ""))) != target:
        raise Am2FirstInstallError("backup target does not bind the selected model")
    okay, reason = _inspect_am2_full_nand_backup(miner, artifact_dir)
    if not okay:
        raise Am2FirstInstallError(reason)
    for index, (name, size) in enumerate(EXPECTED_PARTITIONS):
        matches = [row for row in data["partitions"] if row["dev"] == f"/dev/mtd{index}"]
        row = matches[0]
        if (row.get("name") != name or row.get("declared_size") != size
                or row.get("size_bytes") != size or row.get("erasesize") != 131072):
            raise Am2FirstInstallError("full backup does not bind the exact partition geometry")
    if _file_sha(manifest) != initial_sha:
        raise Am2FirstInstallError("full backup manifest changed during verification")
    return initial_sha


@dataclass(frozen=True)
class Am2FirstInstallInputs:
    capsule: Path
    board_target: str
    source_layout: str
    mac: str
    hwid: str
    artifact_dir: Path
    recovery_image: Path
    recovery_sha256: str
    config: Path


class Am2TargetTransport(Protocol):
    target_host: str
    def open(self) -> None: ...
    def read_file(self, path: str, limit: int = 1024**2) -> bytes: ...
    def run(self, command: str, timeout: int = 600) -> tuple[int, str]: ...
    def stage(self, directory: str, files: dict[str, bytes]) -> None: ...
    def close(self) -> None: ...


@dataclass
class ParamikoAm2TargetTransport:
    """Real SSH transport; never trusts a new server key or cycles credentials."""
    target_host: str
    known_hosts: Path
    username: str = "root"
    password: str | None = field(default=None, repr=False)
    key_filename: str | None = None
    _client: Any = field(default=None, init=False, repr=False)

    def open(self) -> None:
        import paramiko
        ipaddress.ip_address(self.target_host)
        client = paramiko.SSHClient()
        client.load_host_keys(str(self.known_hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(self.target_host, username=self.username, password=self.password,
                           key_filename=self.key_filename, timeout=15, auth_timeout=15,
                           banner_timeout=15, look_for_keys=False, allow_agent=False)
            self._client = client
            code, output = self.run("id -u", 15)
            if code or output.strip() != "0":
                raise Am2FirstInstallError("first install requires authenticated root SSH")
        except BaseException:
            client.close()
            self._client = None
            raise

    def read_file(self, path: str, limit: int = 1024**2) -> bytes:
        code, output = self.run("base64 " + shlex.quote(path), 30)
        if code or len(output) > (limit * 2 + 4096):
            raise Am2FirstInstallError(f"target read failed: {path}")
        data = base64.b64decode("".join(output.split()), validate=True)
        if len(data) > limit:
            raise Am2FirstInstallError("target file exceeds byte ceiling")
        return data

    def run(self, command: str, timeout: int = 600) -> tuple[int, str]:
        if self._client is None:
            raise Am2FirstInstallError("SSH session is not open")
        _stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
        channel = stdout.channel
        chunks = []
        deadline = time.monotonic() + timeout
        while True:
            while channel.recv_ready(): chunks.append(channel.recv(65536))
            while channel.recv_stderr_ready(): chunks.append(channel.recv_stderr(65536))
            if sum(map(len, chunks)) > 2 * 1024**2:
                channel.close()
                raise Am2FirstInstallError("remote output exceeds ceiling")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() >= deadline:
                channel.close()
                raise Am2FirstInstallError("remote timeout; use status before retrying")
            time.sleep(0.02)
        return channel.recv_exit_status(), b"".join(chunks).decode("utf-8", errors="replace")

    def stage(self, directory: str, files: dict[str, bytes]) -> None:
        code, _ = self.run("umask 077; mkdir " + shlex.quote(directory), 15)
        if code:
            raise Am2FirstInstallError("fresh target staging directory could not be created")
        # BusyBox Dropbear often has no SFTP subsystem. Exec+stdin works there.
        for name, data in files.items():
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                raise Am2FirstInstallError("unsafe staged filename")
            command = "umask 077; set -C; cat > " + shlex.quote(directory + "/" + name)
            stdin, stdout, stderr = self._client.exec_command(command, timeout=300)
            stdin.write(data)
            stdin.flush()
            stdin.channel.shutdown_write()
            deadline = time.monotonic() + 300
            while not stdout.channel.exit_status_ready():
                if stdout.channel.recv_ready(): stdout.channel.recv(65536)
                if stdout.channel.recv_stderr_ready(): stdout.channel.recv_stderr(65536)
                if time.monotonic() >= deadline:
                    stdout.channel.close()
                    raise Am2FirstInstallError("target payload transfer timed out")
                time.sleep(0.02)
            if stdout.channel.recv_exit_status() != 0:
                raise Am2FirstInstallError("target payload transfer failed")
            code, observed = self.run("sha256sum " + shlex.quote(directory + "/" + name), 120)
            if code or not observed.split() or observed.split()[0] != _sha(data):
                raise Am2FirstInstallError("target payload transfer readback mismatch")

    def download_file(self, path: str, destination: Path, size: int) -> None:
        """Stream a bounded read-only NAND snapshot directly to an exclusive file."""
        if (self._client is None or not re.fullmatch(r"/dev/mtd[0-9]+", path)
                or type(size) is not int or not 0 < size <= 256 * 1024**2 or size % 131072):
            raise Am2FirstInstallError("invalid bounded NAND capture")
        command = f"dd if={shlex.quote(path)} bs=131072 count={size // 131072}"
        _stdin, stdout, _stderr = self._client.exec_command(command, timeout=600)
        channel = stdout.channel
        deadline = time.monotonic() + 600
        received = 0
        errors = bytearray()
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                while True:
                    while channel.recv_ready():
                        chunk = channel.recv(65536)
                        received += len(chunk)
                        if received > size:
                            raise Am2FirstInstallError("NAND snapshot exceeds its exact partition")
                        handle.write(chunk)
                    while channel.recv_stderr_ready():
                        errors.extend(channel.recv_stderr(4096))
                        if len(errors) > 16384:
                            raise Am2FirstInstallError("NAND snapshot diagnostics exceed bound")
                    if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                        break
                    if time.monotonic() >= deadline:
                        raise Am2FirstInstallError("NAND snapshot timed out")
                    time.sleep(0.02)
                handle.flush()
                os.fsync(handle.fileno())
            if channel.recv_exit_status() != 0 or received != size:
                raise Am2FirstInstallError("NAND snapshot failed or was short; partial file retained")
        finally:
            channel.close()

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None


def _receipt(output: str, request_sha: str) -> dict[str, str]:
    start = output.rfind("schema=" + RECEIPT_SCHEMA + "\n")
    if start < 0:
        raise Am2FirstInstallError("target receipt absent; status required before retry")
    result = _parse_kv(output[start:])
    if set(result) != {"schema", "request_sha256", "state", "active_mtd", "inactive_mtd", "reboot_performed"}:
        raise Am2FirstInstallError("target receipt shape differs")
    if result["request_sha256"] != request_sha or result["reboot_performed"] != "false":
        raise Am2FirstInstallError("target receipt outside admitted request")
    return result


def _recovery_client_key(session_path: Path) -> tuple[Path, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private = Ed25519PrivateKey.generate()
    path = session_path.with_name(session_path.name + ".ed25519").resolve()
    encoded = private.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.OpenSSH,
                                    serialization.NoEncryption())
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        if os.name == "nt":
            # chmod on Windows does not remove inherited read access. Reuse
            # the existing checked owner-only DACL primitive before any key
            # bytes enter the new file; retain exclusive file creation here.
            from dcent_toolbox.cli.commands._secret_output import (
                _harden_windows_secret_acl, SecretFilePermissionError,
            )
            try:
                _harden_windows_secret_acl(path)
            except SecretFilePermissionError as error:
                raise Am2FirstInstallError("could not protect the recovery client credential") from error
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(0o600)
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH) + b"\n"
    return path, public


def capture_ssh_custody(transport: Am2TargetTransport, session_path: Path,
                        files: dict[str, bytes], session: dict) -> None:
    """Preserve the authenticated server identity and create one recovery key."""
    for kind in ("rsa", "ed25519"):
        try:
            key = transport.read_file(f"/etc/dropbear/dropbear_{kind}_host_key", 16384)
        except (Am2FirstInstallError, FileNotFoundError):
            key = b""
        files["ssh-host-" + kind] = key
    if not files["ssh-host-rsa"] and not files["ssh-host-ed25519"]:
        raise Am2FirstInstallError("existing Dropbear server key required for pinned postboot SSH")
    if isinstance(transport, ParamikoAm2TargetTransport):
        server_key = transport._client.get_transport().get_remote_server_key()
        kind = {"ssh-rsa": "rsa", "ssh-ed25519": "ed25519"}.get(server_key.get_name())
        if kind is None or not files["ssh-host-" + kind]:
            raise Am2FirstInstallError("authenticated server key has no preserved Dropbear identity")
        source_path = f"/etc/dropbear/dropbear_{kind}_host_key"
        code, public_output = transport.run("dropbearkey -y -f " + shlex.quote(source_path), 30)
        public_lines = [line.split()[:2] for line in public_output.splitlines()
                        if line.startswith(server_key.get_name() + " ")]
        if code or public_lines != [[server_key.get_name(), server_key.get_base64()]]:
            raise Am2FirstInstallError("preserved server identity differs from the authenticated SSH key")
        if transport.read_file(source_path, 16384) != files["ssh-host-" + kind]:
            raise Am2FirstInstallError("server identity changed during capture")
    private_path, files["ssh-authorized_keys"] = _recovery_client_key(session_path)
    session.update(recovery_client_key_path=str(private_path),
                   recovery_client_public_sha256=_sha(files["ssh-authorized_keys"]))


def execute_am2_first_install(inputs: Am2FirstInstallInputs, transport: Am2TargetTransport,
                              session_path: Path, *, confirm: bool = False) -> dict:
    """Execute one first install; return commit-readback proof without reboot."""
    if not confirm:
        raise Am2FirstInstallError("first install requires --yes after plan review")
    target = capsule_contract.canonical_first_install_target(inputs.board_target)
    source = capsule_contract.canonical_first_install_source(inputs.source_layout)
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", inputs.mac) or inputs.mac == "00:00:00:00:00:00":
        raise Am2FirstInstallError("exact nonzero lowercase MAC required")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", inputs.hwid):
        raise Am2FirstInstallError("exact hardware ID required")
    files, capsule_sha = executable_capsule_members(inputs.capsule, target, source)
    backup_sha = validate_recovery_inputs(inputs.artifact_dir, target, inputs.mac)
    if not re.fullmatch(r"[0-9a-f]{64}", inputs.recovery_sha256):
        raise Am2FirstInstallError("externally pinned recovery SHA256 required")
    if inputs.recovery_image.is_symlink() or not inputs.recovery_image.is_file() or inputs.recovery_image.stat().st_size == 0:
        raise Am2FirstInstallError("physical recovery image missing")
    if _file_sha(inputs.recovery_image) != inputs.recovery_sha256:
        raise Am2FirstInstallError("recovery image hash mismatch")
    files["dcentrald.toml"] = validate_first_install_config(inputs.config, **_starter_binding(files))
    if "first-boot.sha256" in files:
        raise Am2FirstInstallError("XIL first install requires independent live PSU topology before deployment")
    scope = uuid.uuid4().hex
    work = "/tmp/dcent-am2-first-install-" + scope
    session = {"schema": TRANSACTION_SCHEMA, "scope": scope, "target_host": transport.target_host,
               "remote_directory": work, "capsule_sha256": capsule_sha, "backup_sha256": backup_sha,
               "stage1_sha256": _sha(files["stage1.sh"]),
               "board_target": target, "source_layout": source, "mac": inputs.mac,
               "hwid": inputs.hwid, "state": "not_contacted"}
    session_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_json(session_path, session, new=True)
    try:
        transport.open()
        observed_mac = transport.read_file("/sys/class/net/eth0/address").decode().strip()
        if observed_mac != inputs.mac:
            raise Am2FirstInstallError("live unit differs from recovery identity")
        proc_mtd = transport.read_file("/proc/mtd")
        validate_partition_map(proc_mtd.decode("ascii"))
        env_config = transport.read_file("/etc/fw_env.config")
        validate_fw_env_config(env_config)
        cmdline = transport.read_file("/proc/cmdline").decode("ascii")
        slots = re.findall(r"(?:^|\s)ubi\.mtd=([^\s]+)", cmdline)
        if len(slots) != 1 or slots[0] not in {"7", "8"}:
            raise Am2FirstInstallError("active slot is not uniquely observed from kernel")
        code, observed_env = transport.run("fw_printenv -c /etc/fw_env.config", 30)
        if code:
            raise Am2FirstInstallError("original vendor boot environment could not be read")
        live_env = _parse_kv(observed_env)
        vendor_boot = live_env.get("nandboot", "")
        if (not vendor_boot or "nandboot_init" in vendor_boot or "dcent_" in vendor_boot
                or len(vendor_boot) > 8192 or any(c in vendor_boot for c in "\r\n\0")):
            raise Am2FirstInstallError("initialized original vendor nandboot is required")
        firmware = 9 - int(slots[0])
        boot_env = validate_boot_template(files[f"bootenv{firmware}.json"], firmware)
        boot_env["dcent_vendor_nandboot"] = vendor_boot
        files["env.boot"] = "".join(f"{key} {value}\n" for key, value in sorted(boot_env.items())).encode()
        capture_ssh_custody(transport, session_path, files, session)
        _atomic_json(session_path, session)
        request = {
            "schema": "dcentos.am2-dual-ubi-request.v1", "board_target": target,
            "source": source, "mac": inputs.mac, "hwid": inputs.hwid, "active_mtd": slots[0],
            "kernel_sha256": _sha(files["kernel"]), "rootfs_sha256": _sha(files["rootfs"]),
            "config_sha256": _sha(files["dcentrald.toml"]), "proc_mtd_sha256": _sha(proc_mtd),
            "fw_env_sha256": _sha(env_config), "capsule_sha256": capsule_sha,
            "fpga_sha256": _sha(files["am2-fabric.itb"]),
            "writer_sha256": _sha(files["am2-nand-window"]),
            "bootenv_sha256": _sha(files["env.boot"]),
            "env_before_sha256": _sha(observed_env.encode()),
            "ssh_host_rsa_sha256": _sha(files["ssh-host-rsa"]),
            "ssh_host_ed25519_sha256": _sha(files["ssh-host-ed25519"]),
            "ssh_authorized_keys_sha256": _sha(files["ssh-authorized_keys"]),
        }
        files["request"] = "".join(f"{key}={value}\n" for key, value in sorted(request.items())).encode()
        request_sha = _sha(files["request"])
        session.update(request_sha256=request_sha, state="staging")
        _atomic_json(session_path, session)
        transport.stage(work, files)
        for mode in ("preflight", "install"):
            session["state"] = mode + "_invoked"
            _atomic_json(session_path, session)
            command = "sh " + shlex.quote(work + "/stage1.sh") + " " + mode + " " + shlex.quote(work) + " " + request_sha
            code, output = transport.run(command)
            session["output_tail"] = output[-65536:]
            session["exit_code"] = code
            _atomic_json(session_path, session)
            session["receipt"] = _receipt(output, request_sha)
            session["state"] = session["receipt"]["state"]
            _atomic_json(session_path, session)
            expected = "preflight_ready" if mode == "preflight" else "committed"
            if code or session["state"] != expected:
                raise Am2FirstInstallError(f"target {mode} did not complete: {session['state']}")
        return session
    finally:
        transport.close()


def use_recovery_client_key(session_path: Path, session: dict,
                            transport: Am2TargetTransport) -> None:
    """Select only the original install session's protected client credential."""
    from cryptography.hazmat.primitives import serialization
    key_path = Path(session.get("recovery_client_key_path", ""))
    expected_key = session_path.with_name(session_path.name + ".ed25519").resolve()
    if (key_path != expected_key or key_path.is_symlink() or not key_path.is_file()
            or key_path.stat().st_size > 16384):
        raise Am2FirstInstallError("postboot recovery client key is missing or outside the session")
    private = serialization.load_ssh_private_key(key_path.read_bytes(), password=None)
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH) + b"\n"
    if _sha(public) != session.get("recovery_client_public_sha256"):
        raise Am2FirstInstallError("postboot recovery client key changed")
    if isinstance(transport, ParamikoAm2TargetTransport):
        transport.key_filename = str(key_path)
        transport.password = None


def resume_am2_first_install(session_path: Path, transport: Am2TargetTransport, *,
                             action: str = "status", confirm: bool = False,
                             postboot: bool = False) -> dict:
    """Query, resume pre-commit writes, or restore the saved original boot tuple."""
    if action not in {"status", "install", "rollback"}:
        raise Am2FirstInstallError("unknown resume action")
    if action != "status" and not confirm:
        raise Am2FirstInstallError("resume/rollback mutation requires --yes")
    if postboot and action == "install":
        raise Am2FirstInstallError("postboot permits status or rollback, not another first install")
    session = _load_json(session_path)
    if session.get("schema") != TRANSACTION_SCHEMA or session.get("target_host") != transport.target_host:
        raise Am2FirstInstallError("session target mismatch")
    directory = session.get("remote_directory", "")
    if not re.fullmatch(r"/tmp/dcent-am2-first-install-[0-9a-f]{32}", directory):
        raise Am2FirstInstallError("invalid remote session directory")
    if postboot:
        # The target migration saves these exact request/stage1/original-env
        # bytes in the new slot. A fresh known_hosts pin is still mandatory.
        directory = "/data/vendor-first-install"
        use_recovery_client_key(session_path, session, transport)
    request_sha = session.get("request_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", request_sha):
        raise Am2FirstInstallError("session has no staged request")
    stage1_sha = session.get("stage1_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", stage1_sha):
        raise Am2FirstInstallError("session has no admitted stage1 identity")
    try:
        transport.open()
        refuse_braiins_2610(transport.read_file("/proc/mtd", 16384).decode("ascii"))
        # Bind the admitted installed version, so a later Toolbox update cannot
        # strand an older image's still-valid rollback implementation.
        if _sha(transport.read_file(directory + "/stage1.sh", 128 * 1024)) != stage1_sha:
            raise Am2FirstInstallError("staged executor changed")
        if _sha(transport.read_file(directory + "/request")) != request_sha:
            raise Am2FirstInstallError("persisted request differs from the original install session")
        command = "sh " + shlex.quote(directory + "/stage1.sh") + " " + action + " " + shlex.quote(directory) + " " + request_sha
        code, output = transport.run(command)
        session["output_tail"] = output[-65536:]
        session["exit_code"] = code
        _atomic_json(session_path, session)
        session.update(receipt=_receipt(output, request_sha), exit_code=code)
        session["state"] = session["receipt"]["state"]
        _atomic_json(session_path, session)
        if code:
            raise Am2FirstInstallError("target operation incomplete; retained session records its state")
        return session
    finally:
        transport.close()
