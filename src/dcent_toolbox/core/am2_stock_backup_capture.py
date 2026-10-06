# SPDX-License-Identifier: GPL-3.0-only
"""Read-only exact stock8 full-NAND and serial custody acquisition."""
from __future__ import annotations

from pathlib import Path
import re

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, Am2TargetTransport, _atomic_json, _file_sha, _sha,
)
from dcent_toolbox.core.am2_stock_recovery import (
    BACKUP_MANIFEST, BACKUP_SCHEMA, PARTITIONS, PROC_MTD, PROC_MTD_SHA256,
    SOURCE_STOCK_8PART, _identity, derive_stock8_hwid, validated_stock8_hwid,
)


def capture_am2_stock8_backup(transport: Am2TargetTransport, directory: Path,
                              target: str, mac: str, *, expected_context: dict | None = None) -> dict:
    """Capture all eight exact partitions; retain incomplete files on failure.

    The transport must support bounded binary `download_file`; stock Dropbear
    needs no SFTP. Every captured partition is independently hashed on target
    after capture, and source map/MAC/serial are read again before publication.
    No service is stopped and no miner file is created or changed.
    """
    target = _identity(target, mac)
    if not callable(getattr(transport, "download_file", None)):
        raise Am2FirstInstallError("transport cannot stream a full stock NAND snapshot")
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "full_nand").mkdir(mode=0o700)
    (directory / "stock").mkdir(mode=0o700)
    manifest = {"schema": BACKUP_SCHEMA, "source_layout": SOURCE_STOCK_8PART,
                "board_target": target, "mac": mac, "proc_mtd_sha256": PROC_MTD_SHA256,
                "partitions": []}
    try:
        transport.open()
        if expected_context is not None:
            from .am2_install_capture import observe_install_source
            if observe_install_source(transport, target, confirm_non_fan_install=True) != expected_context:
                raise Am2FirstInstallError("stock8 source context changed before capture")
        if (transport.read_file("/proc/mtd") != PROC_MTD
                or transport.read_file("/sys/class/net/eth0/address").decode().strip() != mac):
            raise Am2FirstInstallError("stock8 capture source map/unit differs")
        serial = transport.read_file("/config/sn", 4096)
        hwid = derive_stock8_hwid(serial, mac)
        (directory / "stock/config-sn").write_bytes(serial)
        manifest["stock_identity"] = {"serial_path": "stock/config-sn",
                                       "serial_sha256": _sha(serial), "hwid": hwid}
        for index, (name, size) in enumerate(PARTITIONS):
            device = f"/dev/mtd{index}"
            path = directory / f"full_nand/mtd{index}.bin"
            transport.download_file(device, path, size)
            from .am2_install_capture import retained_partition
            digest, _ = retained_partition(path, size)
            code, output = transport.run("sha256sum " + device, timeout=600)
            if code or not re.fullmatch(r"[0-9a-f]{64}  /dev/mtd[0-9]+\n?", output) or output.split()[0] != digest:
                raise Am2FirstInstallError("stock NAND changed during capture or readback differs")
            manifest["partitions"].append({"dev": device, "name": name, "size_bytes": size,
                                            "erasesize": 131072, "path": f"full_nand/mtd{index}.bin",
                                            "sha256": digest})
            _atomic_json(directory / "capture-progress.json", manifest,
                         new=not (directory / "capture-progress.json").exists())
        # Complete second pass: a partition that changed after its immediate
        # transfer check must not become an admitted original-stock source.
        for row in manifest["partitions"]:
            code, output = transport.run("sha256sum " + row["dev"], timeout=600)
            if (code or not re.fullmatch(r"[0-9a-f]{64}  /dev/mtd[0-9]+\n?", output)
                    or output.split()[0] != row["sha256"]):
                raise Am2FirstInstallError("complete stock NAND readback differs")
        if (transport.read_file("/proc/mtd") != PROC_MTD
                or transport.read_file("/sys/class/net/eth0/address").decode().strip() != mac
                or transport.read_file("/config/sn", 4096) != serial):
            raise Am2FirstInstallError("stock source identity changed during full capture")
        if expected_context is not None and observe_install_source(transport, target, confirm_non_fan_install=True) != expected_context:
            raise Am2FirstInstallError("stock8 source context changed during capture")
        _atomic_json(directory / BACKUP_MANIFEST, manifest, new=True)
        if validated_stock8_hwid(directory, target, mac) != hwid:
            raise Am2FirstInstallError("retained stock identity did not verify")
        return manifest
    finally:
        transport.close()
