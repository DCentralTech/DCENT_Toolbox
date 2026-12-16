# SPDX-License-Identifier: GPL-3.0-only
"""Pinned-transport AM2 detection and independently read back full NAND capture.

These operations perform reads only. The vendor's running hardware owner is
retained; configured SKU identity is not represented as an ASIC census. The
complete second hash pass and final context observation must match before the
backup is admitted to the existing first-install executor.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat

from .am2_first_install_executor import (
    Am2FirstInstallError, EXPECTED_PARTITIONS, _atomic_json, _file_sha, _parse_kv,
    validate_partition_map, validate_fw_env_config,
)
from .am2_xil_first_install import canonical_first_install_target
from .am2_stock_recovery import PROC_MTD as STOCK_PROC_MTD
from .am2_stock_recovery import SOURCE_STOCK_8PART
from .am2_install_entry import backup_hardware_id
from .firstlight import tomllib

CONTROL_MODELS = {"am2-s19jpro-zynq": "Antminer X19 Miner Control Board",
                  "am2-s19pro": "Antminer X19 Miner Control Board",
                  **{target: "Antminer S17 Miner Control Board" for target in
                     ("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus")}}
MODEL_TARGETS = {"s19jpro": "am2-s19jpro-zynq", "s19pro": "am2-s19pro",
                 "s17": "am2-s17p", "s17pro": "am2-s17p", "s17+": "am2-s17plus",
                 "s17plus": "am2-s17plus", "t17": "am2-t17", "t17+": "am2-t17plus",
                 "t17plus": "am2-t17plus"}


def _optional(transport, path, maximum=65536):
    status, output = transport.run("if [ -e " + path + " ] || [ -L " + path + " ]; then printf present; fi", 15)
    if status or output not in ("", "present"):
        raise Am2FirstInstallError("source path presence observation failed")
    return transport.read_file(path, maximum) if output else None


def _text(raw):
    if not raw or len(raw) > 65536:
        raise Am2FirstInstallError("bounded nonempty source identity required")
    return raw.decode("utf-8").rstrip("\n\x00")


def _model_target(value):
    if not isinstance(value, str):
        raise Am2FirstInstallError("configured vendor model is not a string")
    normalized = value.strip().lower().removeprefix("antminer ").replace(" ", "")
    target = MODEL_TARGETS.get(normalized)
    if target is None:
        raise Am2FirstInstallError("configured vendor model has no exact AM2 capsule route")
    return target


def _observe_install_source_details(transport, target: str, *, confirm_non_fan_install=False) -> dict:
    """Require consistent actual controller and configured SKU observations."""
    target = canonical_first_install_target(target)
    model = _text(transport.read_file("/proc/device-tree/model", 4096))
    compatible = _text(transport.read_file("/proc/device-tree/compatible", 4096)).split("\x00")
    mac = _text(transport.read_file("/sys/class/net/eth0/address", 128)).lower()
    boot = _text(transport.read_file("/proc/sys/kernel/random/boot_id", 128))
    fingerprint = _text(transport.read_file("/etc/os-release", 65536))
    if (model != CONTROL_MODELS[target] or compatible != ["xlnx,zynq-7000"]
            or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
            or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1
            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot)):
        raise Am2FirstInstallError("exact AM2 controller/compatible/MAC/boot tuple differs")
    from dcent_toolbox.preflight.retired import check_retired
    if check_retired(mac) is not None:
        raise Am2FirstInstallError("retired unit cannot enter the signed first-install journey")
    if (mac == "aa:bb:cc:dd:ee:ff" or transport.target_host == "203.0.113.25") and confirm_non_fan_install is not True:
        raise Am2FirstInstallError("protected lab unit unit requires its separate non-fan operation acknowledgement")
    proc = transport.read_file("/proc/mtd", 16384)
    from .am2_first_install_executor import refuse_braiins_2610
    refuse_braiins_2610(proc.decode("ascii", errors="replace"))
    configured = []
    raw_model = _optional(transport, "/config/CONF_MINER_TYPE", 4096)
    if raw_model is not None:
        configured.append(_model_target(_text(raw_model)))
    bos = _optional(transport, "/etc/bos_version", 4096)
    lux = _optional(transport, "/config/luxminer.toml")
    bos_config = _optional(transport, "/etc/bosminer.toml")
    if bos_config is not None:
        document = tomllib.loads(bos_config.decode("utf-8"))
        if "model" in document:
            configured.append(_model_target(document["model"]))
    if not configured or any(item != target for item in configured):
        raise Am2FirstInstallError("vendor configured SKU is missing, conflicting or foreign")
    if proc == STOCK_PROC_MTD:
        if bos is not None or lux is not None:
            raise Am2FirstInstallError("stock8 source has conflicting third-party firmware markers")
        source, firmware = SOURCE_STOCK_8PART, "bitmain-stock"
        env, env_config = None, None
    else:
        validate_partition_map(proc.decode("ascii"))
        if (bos is None) == (lux is None):
            raise Am2FirstInstallError("dual-UBI source firmware is ambiguous")
        source = "braiins-dual-ubi-mtd7-mtd8" if bos is not None else "luxos-dual-ubi-mtd7-mtd8"
        firmware = "braiinsos" if bos is not None else "luxos"
        env_config = transport.read_file("/etc/fw_env.config", 4096)
        validate_fw_env_config(env_config)
        code, output = transport.run("fw_printenv -c /etc/fw_env.config", 30)
        if code:
            raise Am2FirstInstallError("original complete environment could not be read")
        env = _parse_kv(output)
        if not env.get("miner_hwid"):
            raise Am2FirstInstallError("original environment has no hardware ID")
    observation = {"board_target": target, "model": model, "compatible": compatible, "mac": mac,
            "boot_id": boot, "source_layout": source, "firmware": firmware,
            "configured_sku_target": target, "identity_scope": "controller_and_vendor_configured_sku",
            "proc_mtd_sha256": hashlib.sha256(proc).hexdigest(), "environment": env,
            "firmware_fingerprint": fingerprint}
    return {"observation": observation,
            "public_inputs": {"proc_mtd": proc.decode("ascii"),
                              "fw_env_config": env_config.decode("ascii") if env_config is not None else None},
            "source_markers": {"braiins": bos is not None, "luxos": lux is not None}}


def observe_install_source(transport, target: str, *, confirm_non_fan_install=False) -> dict:
    """Preserve the existing twelve-field observation and default operation trace."""
    return _observe_install_source_details(transport, target,
        confirm_non_fan_install=confirm_non_fan_install)["observation"]


def retained_partition(path: Path, size: int, *, sparse=False):
    """Read one captured file without following a replacement or extra link."""
    from .stock_revert_transaction import SparseImage
    before = path.lstat()
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    digest, blocks = hashlib.sha256(), {}
    erased = b"\xff" * 131072
    def identity(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink, value.st_size, value.st_mtime_ns)
    with os.fdopen(descriptor, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or opened.st_size != size
                or identity(before) != identity(opened)):
            raise Am2FirstInstallError("retained NAND file identity/size differs")
        for index in range(size // 131072):
            data = handle.read(131072)
            if len(data) != 131072:
                raise Am2FirstInstallError("retained NAND file was truncated")
            digest.update(data)
            if sparse and data != erased:
                blocks[index] = data
        if handle.read(1) or identity(os.fstat(handle.fileno())) != identity(opened) or identity(path.lstat()) != identity(before):
            raise Am2FirstInstallError("retained NAND file changed during verification")
    return digest.hexdigest(), SparseImage(size, 131072, blocks) if sparse else None


def verify_dual_ubi_backup(transport, directory: Path, observation: dict, manifest: dict,
                           *, return_public_observation=False) -> dict | None:
    """Rejoin a retained full backup to the same live source before deployment."""
    if type(return_public_observation) is not bool:
        raise Am2FirstInstallError("public observation return option must be boolean")
    rows = manifest.get("partitions", [])
    if (len(rows) != len(EXPECTED_PARTITIONS) or (directory / "full_nand").is_symlink()
            or manifest.get("readback_verified") is not True):
        raise Am2FirstInstallError("complete independently read back backup required")
    for index, (name, size) in enumerate(EXPECTED_PARTITIONS):
        row = rows[index]
        device, relative = f"/dev/mtd{index}", f"full_nand/mtd{index}.bin"
        if (row.get("dev") != device or row.get("name") != name or row.get("path") != relative
                or row.get("size_bytes") != size):
            raise Am2FirstInstallError("retained backup geometry/path differs")
        digest, _ = retained_partition(directory / relative, size)
        code, output = transport.run("sha256sum " + device, 600)
        if (code or not re.fullmatch(r"[0-9a-f]{64}  /dev/mtd[0-9]+\n?", output)
                or output.split()[0] != digest or row.get("sha256") != digest):
            raise Am2FirstInstallError("independent complete NAND readback differs")
    if return_public_observation:
        details = _observe_install_source_details(transport, observation["board_target"],
            confirm_non_fan_install=True)
        current = details["observation"]
    else:
        current = observe_install_source(transport, observation["board_target"], confirm_non_fan_install=True)
    if current != observation:
        raise Am2FirstInstallError("source tuple/boot/environment changed during full backup")
    if return_public_observation:
        return details


def stage_dual_ubi_restore_source(directory: Path, observation: dict, manifest: dict) -> Path:
    """Compose L05's exact same-layout source from independently captured bytes.

    This restores the captured Braiins/LuxOS state, not original Bitmain stock8.
    The complete backup and specialized install rollback remain retained too.
    """
    from .am2_first_install_executor import runtime_board_target
    from .stock_revert_transaction import AM2_DUAL_UBI, build_stock_restore_source
    from .stock_onramp_backup import stage_revert_kit
    if observation["source_layout"] not in ("braiins-dual-ubi-mtd7-mtd8", "luxos-dual-ubi-mtd7-mtd8"):
        raise Am2FirstInstallError("same-layout restore source cannot represent stock8")
    images = {}
    for part, _ in AM2_DUAL_UBI.windows:
        row = manifest["partitions"][part]
        path = directory / f"full_nand/mtd{part}.bin"
        digest, image = retained_partition(path, EXPECTED_PARTITIONS[part][1], sparse=True)
        if row["dev"] != f"/dev/mtd{part}" or digest != row["sha256"]:
            raise Am2FirstInstallError("restore source differs from the complete backup")
        images[part] = image
    unit = {key: observation[key] for key in ("model", "compatible", "mac")}
    unit["board_target"] = runtime_board_target(observation["board_target"])
    source = build_stock_restore_source(family_key=AM2_DUAL_UBI.key, unit=unit, images=images,
        stock_env=tuple(sorted(observation["environment"].items())),
        expected_stock_fingerprint=observation["firmware_fingerprint"])
    destination = directory / "restore-source"
    if stage_revert_kit(source=source, directory=destination).state != "restore_source_staged":
        raise Am2FirstInstallError("actual saved restore source was not staged")
    return destination


def capture_dual_ubi_backup(transport, directory: Path, observation: dict) -> dict:
    """Capture the existing schema using exact geometry and a full readback pass.

The caller keeps the authenticated transport open. Partial files are retained;
an incomplete directory can never be silently overwritten by a retry.
"""
    if observation["source_layout"] not in ("braiins-dual-ubi-mtd7-mtd8", "luxos-dual-ubi-mtd7-mtd8"):
        raise Am2FirstInstallError("this backup owner requires the exact dual-UBI source")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    (directory / "full_nand").mkdir(mode=0o700)
    rows = []
    for index, (name, size) in enumerate(EXPECTED_PARTITIONS):
        device = "/dev/mtd" + str(index)
        relative = "full_nand/mtd" + str(index) + ".bin"
        path = directory / relative
        transport.download_file(device, path, size)
        if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
            raise Am2FirstInstallError("complete exact-length NAND dump required")
        rows.append({"dev": device, "name": name, "path": relative, "declared_size": size,
                     "erasesize": 131072, "size_bytes": size, "read_method": "pinned_ssh_stream",
                     "size_policy": "exact_proc_mtd_size", "shortfall_bytes": 0,
                     "sha256": retained_partition(path, size)[0], "ok": True})
    # This second traversal is deliberately separate from download completion.
    # A changing original partition or failed remote read cannot pass readback.
    for row in rows:
        code, output = transport.run("sha256sum " + row["dev"], 600)
        if (code or not re.fullmatch(r"[0-9a-f]{64}  /dev/mtd[0-9]+\n?", output)
                or output.split()[0] != row["sha256"]):
            raise Am2FirstInstallError("independent complete NAND readback differs")
    current = observe_install_source(transport, observation["board_target"], confirm_non_fan_install=True)
    if current != observation:
        raise Am2FirstInstallError("source tuple/boot/environment changed during full backup")
    if backup_hardware_id((directory / "full_nand/mtd4.bin").read_bytes()) != observation["environment"]["miner_hwid"]:
        raise Am2FirstInstallError("raw backup hardware ID differs from observed environment")
    aggregate = hashlib.sha256()
    for row in sorted(rows, key=lambda item: item["dev"]):
        aggregate.update((row["dev"] + ":" + row["sha256"] + "\n").encode())
    manifest = {"schema_version": 2, "kind": "am2_full_nand_backup",
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "miner": {"ip": transport.target_host, "model": observation["configured_sku_target"],
                          "board_target": observation["board_target"], "firmware": observation["firmware"], "mac": observation["mac"]},
                "required_partitions": ["/dev/mtd4", "/dev/mtd7", "/dev/mtd8"], "required_partitions_present": True,
                "expected_partitions": [row["dev"] for row in rows], "full_inventory_present": True,
                "readback_verified": True, "partitions": rows, "total_size_bytes": sum(row["size_bytes"] for row in rows),
                "total_sha256": aggregate.hexdigest()}
    from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST
    _atomic_json(directory / AM2_FULL_NAND_MANIFEST, manifest, new=True)
    return manifest
