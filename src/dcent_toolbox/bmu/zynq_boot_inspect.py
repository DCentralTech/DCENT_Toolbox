# SPDX-License-Identifier: GPL-3.0-only
"""Inspect a plaintext Zynq BMU boot contract without running target code.

The positive result is an observed component/storage map and standard SD
loader plan. Signature structures, declared RAM/flash geometry and loader
strings confer no authentication, physical identity or install authority.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import lzma
import re
import struct
import zlib

from .parser import BmuSingleHeader
from dcent_toolbox.core.flattened_device_tree import parse_fdt
from dcent_toolbox.core.uboot_legacy_image import parse_uboot_legacy_image
from dcent_toolbox.core.zynq_boot_image import analyze_zynq_boot_image
from dcent_toolbox.core.zynq_boot_signatures import verify_zynq_boot_signatures

SCHEMA = "dcentos.zynq-bmu-boot-inspection/v1"
MAX_IMAGE_BYTES = 256 * 1024**2
MAX_RAMDISK_BYTES = 64 * 1024**2
REQUIRED = frozenset(("BOOT.bin", "devicetree.dtb", "uImage", "update.image.gz"))
CONFIG_FLAGS = ("CONFIG_EXT2_FS", "CONFIG_EXT3_FS", "CONFIG_EXT4_FS", "CONFIG_BLK_DEV_INITRD",
    "CONFIG_RD_GZIP", "CONFIG_MMC", "CONFIG_MMC_BLOCK", "CONFIG_MMC_SDHCI",
    "CONFIG_MMC_SDHCI_PLTFM", "CONFIG_MMC_SDHCI_OF_ARASAN", "CONFIG_MTD", "CONFIG_MTD_BLOCK",
    "CONFIG_MTD_OF_PARTS", "CONFIG_MTD_NAND", "CONFIG_MTD_NAND_PL35X", "CONFIG_I2C",
    "CONFIG_I2C_CADENCE", "CONFIG_DEVTMPFS", "CONFIG_DEVTMPFS_MOUNT", "CONFIG_PROC_FS",
    "CONFIG_SYSFS", "CONFIG_TMPFS", "CONFIG_SQUASHFS", "CONFIG_SQUASHFS_ZLIB",
    "CONFIG_SQUASHFS_XZ", "CONFIG_UIO", "CONFIG_UIO_PDRV_GENIRQ")


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _gunzip(raw, maximum=MAX_RAMDISK_BYTES):
    decoder = zlib.decompressobj(31)
    try:
        decoded = decoder.decompress(raw, maximum + 1)
    except zlib.error as error:
        raise ValueError("invalid update ramdisk gzip") from error
    if (len(decoded) > maximum or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail):
        raise ValueError("one complete bounded update ramdisk gzip required")
    return decoded


def _tree(raw):
    tree = parse_fdt(raw)
    if "xlnx,zynq-7000" not in tree.string_list("/", "compatible"):
        raise ValueError("Zynq-7000 device tree required")
    # reg uses the parent's cells. A PL353 controller's MMIO aperture must
    # never be mistaken for NAND chip capacity or partition data geometry.
    if tree.u32_cells("/", "#address-cells") != (1,) or tree.u32_cells("/", "#size-cells") != (1,):
        raise ValueError("one-cell Zynq address/size declarations required")
    memory, nand, mmc, serial = [], [], [], []
    for node in tree.nodes:
        if node.property("device_type") == b"memory\0":
            cells = tree.u32_cells(node.path, "reg")
            if len(cells) % 2:
                raise ValueError("whole declared memory ranges required")
            memory += [{"address": cells[index], "bytes": cells[index + 1]}
                       for index in range(0, len(cells), 2)]
        compatible = tree.string_list(node.path, "compatible") if node.property("compatible") else ()
        if "arm,pl353-nand-r2p1" in compatible:
            if tree.u32_cells(node.path, "#address-cells") != (1,) or tree.u32_cells(node.path, "#size-cells") != (1,):
                raise ValueError("one-cell NAND partition address/size declarations required")
            partitions = []
            for child in tree.nodes:
                if child.path.rsplit("/", 1)[0] != node.path or child.property("label") is None:
                    continue
                cells = tree.u32_cells(child.path, "reg")
                if len(cells) != 2 or not cells[1] or sum(cells) > 2**32:
                    raise ValueError("bounded NAND partition offset/size required")
                partitions.append({"path": child.path, "label": tree.ascii_string(child.path, "label"),
                                   "offset": cells[0], "bytes": cells[1]})
            partitions.sort(key=lambda row: row["offset"])
            if any(a["offset"] + a["bytes"] > b["offset"] for a, b in zip(partitions, partitions[1:])):
                raise ValueError("declared NAND partitions overlap")
            nand.append({"path": node.path, "controller_register_cells": list(tree.u32_cells(node.path, "reg")),
                         "partitions": partitions,
                         "declared_partition_span_bytes": max((p["offset"] + p["bytes"] for p in partitions), default=0),
                         "physical_chip_capacity_measured": False})
        if "arasan,sdhci-8.9a" in compatible:
            mmc.append({"path": node.path, "register_cells": list(tree.u32_cells(node.path, "reg")),
                        "declared_status": tree.ascii_string(node.path, "status") if node.property("status") else "okay"})
        if "xlnx,xuartps" in compatible:
            serial.append({"path": node.path, "register_cells": list(tree.u32_cells(node.path, "reg")),
                           "current_speed": list(tree.u32_cells(node.path, "current-speed")) if node.property("current-speed") else None})
    if not memory or any(not row["bytes"] or row["address"] + row["bytes"] > 2**32 for row in memory):
        raise ValueError("bounded nonempty declared RAM required")
    memory.sort(key=lambda row: row["address"])
    if any(a["address"] + a["bytes"] > b["address"] for a, b in zip(memory, memory[1:])):
        raise ValueError("declared RAM overlaps")
    return {"identity": _pin(raw), "model": tree.ascii_string("/", "model") if tree.node("/").property("model") else None,
            "compatible": list(tree.string_list("/", "compatible")), "memory_declarations": memory,
            "nand_controllers": nand, "mmc_controllers": mmc, "console_controllers": serial,
            "hardware_population_verified": False}


def _environment(raw, base_offset):
    """Recover complete NUL-delimited entries without skipping adjacent keys."""
    result, offset = {}, base_offset
    for field in raw.split(b"\0")[:-1]:
        if len(field) <= 4096 and re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]{0,63}=[\x20-\x7e]*", field):
            name, value = field.decode("ascii").split("=", 1)
            result.setdefault(name, []).append({"value": value, "boot_file_offset": offset})
        offset += len(field) + 1
    return result


def _kernel_config(payload):
    """Recover one bounded embedded IKCONFIG, with offsets and no execution.

    Optional metadata: unavailable, ambiguous or excessive candidates remain
    explicitly unknown and never become a kernel/filesystem admission gate.
    """
    result = {"status": "not_observed", "flags": {}, "runtime_behavior_verified": False}
    if len(payload) < 48 or struct.unpack_from("<I", payload, 36)[0] != 0x016f2818:
        return result
    start, end = struct.unpack_from("<II", payload, 40)
    if end <= start or end - start > len(payload):
        return result
    candidates = []
    for magic, kind in ((b"\x1f\x8b\x08", "gzip"), (b"\xfd7zXZ\0", "xz")):
        offset = 0
        while (offset := payload.find(magic, offset)) >= 0:
            candidates.append((offset, kind))
            offset += 1
            if len(candidates) > 32:
                return dict(result, status="candidate_limit_exceeded")
    configurations = []
    for offset, kind in sorted(candidates):
        try:
            decoder = zlib.decompressobj(31) if kind == "gzip" else lzma.LZMADecompressor(
                format=lzma.FORMAT_XZ, memlimit=128 * 1024**2)
            expanded = decoder.decompress(payload[offset:], MAX_RAMDISK_BYTES + 1)
            if not decoder.eof or len(expanded) > MAX_RAMDISK_BYTES:
                continue
        except (zlib.error, lzma.LZMAError):
            continue
        marker, count = 0, 0
        while (marker := expanded.find(b"IKCFG_ST", marker)) >= 0:
            count += 1
            if count > 16:
                return dict(result, status="config_marker_limit_exceeded")
            config_start = marker + 8
            marker += 8
            try:
                config_decoder = zlib.decompressobj(31)
                config = config_decoder.decompress(expanded[config_start:], 1024**2 + 1)
                if (not config_decoder.eof or len(config) > 1024**2
                        or not config_decoder.unused_data.startswith(b"IKCFG_ED")):
                    continue
                lines = config.decode("ascii").splitlines()
            except (zlib.error, UnicodeError):
                continue
            flags = {name: next((line.split("=", 1)[1] for line in lines if line.startswith(name + "=")),
                "not_set" if "# " + name + " is not set" in lines else None) for name in CONFIG_FLAGS}
            configurations.append({"status": "marker-gzip-and-END-verified", "config": _pin(config),
                "flags": flags, "zimage_compression": kind, "stream_offset_in_kernel_payload": offset,
                "decoded_kernel": _pin(expanded), "stream_trailing_bytes": len(decoder.unused_data),
                "marker_offset_in_decoded_kernel": config_start - 8, "runtime_behavior_verified": False})
    if len({row["config"]["sha256"] for row in configurations}) > 1:
        return dict(result, status="ambiguous_embedded_configs")
    return configurations[0] if configurations else result


def _loader_plan(environment, components, memory, uboot):
    names = ("kernel_image", "kernel_load_address", "devicetree_image", "devicetree_load_address",
             "ramdisk_image", "ramdisk_load_address", "sdboot", "bootcmd")
    observed = {name: environment.get(name, []) for name in names}
    plan = {"supported_standard_contract": False, "observed_defaults": observed,
            "conditions": ["actual boot-mode and secure-boot selection remain unobserved",
                           "CRC checks and static load strings do not establish bootm signature admission",
                           "declared RAM is not a physical memory measurement",
                           "shipped update ramdisk is not a DCENT_OS SD trial runtime"],
            "execution_performed": False, "automatic_boot_authority": False}
    if any(len({row["value"] for row in observed[name]}) != 1 for name in names):
        plan["unresolved"] = "required default environment entry absent or ambiguous"
        return plan
    values = {name: observed[name][0]["value"] for name in names}
    command = " ".join(values["sdboot"].split())
    pattern = (r"if mmcinfo; then echo [A-Za-z0-9 .:!_-]+ && "
        r"load mmc 0 \$\{kernel_load_address\} \$\{kernel_image\} && "
        r"load mmc 0 \$\{devicetree_load_address\} \$\{devicetree_image\} && "
        r"load mmc 0 \$\{ramdisk_load_address\} \$\{ramdisk_image\} && "
        r"bootm \$\{kernel_load_address\} \$\{ramdisk_load_address\} \$\{devicetree_load_address\}; fi")
    if values["bootcmd"] != "run $modeboot" or re.fullmatch(pattern, command) is None:
        plan["unresolved"] = "default sdboot is outside the observed standard load-mmc/bootm contract"
        return plan
    ranges, issues = [], []
    for role in ("kernel", "devicetree", "ramdisk"):
        name = values[role + "_image"]
        if name not in components or not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", values[role + "_load_address"]):
            plan["unresolved"] = "loader file or bounded staging address is not present"
            return plan
        address = int(values[role + "_load_address"], 16)
        length = len(components[name])
        if not any(row["address"] <= address and address + length <= row["address"] + row["bytes"] for row in memory):
            issues.append(role + " staging leaves declared RAM")
        ranges.append({"role": role, "filename": name, "address": address, **_pin(components[name])})
    all_ranges = ranges + [{"role": "BOOT-declared initial U-Boot", "address": int(uboot.load_address_hex, 16),
                            "bytes": uboot.unencrypted_length_bytes}]
    if not any(row["address"] <= all_ranges[-1]["address"]
            and all_ranges[-1]["address"] + all_ranges[-1]["bytes"] <= row["address"] + row["bytes"] for row in memory):
        issues.append("BOOT-declared initial U-Boot leaves declared RAM")
    for index, first in enumerate(all_ranges):
        for second in all_ranges[index + 1:]:
            if first["address"] < second["address"] + second["bytes"] and second["address"] < first["address"] + first["bytes"]:
                issues.append(first["role"] + " overlaps " + second["role"])
    plan.update(supported_standard_contract=True, files=ranges, staging_issues=issues,
                component_staging_within_declared_RAM_and_nonoverlapping=not issues,
                selected_modeboot_unknown=True, runtime_relocation_and_kernel_entry_unexecuted=True)
    return plan


def inspect_zynq_bmu_boot(raw: bytes, *, check_bootgen_signatures: bool = False) -> dict:
    """Return a reusable, bounded boot/storage inspection and default SD plan."""
    if type(raw) is not bytes or not 2048 <= len(raw) <= MAX_IMAGE_BYTES:
        raise ValueError("bounded immutable single-BMU byte snapshot required")
    header = BmuSingleHeader.from_bytes(raw[:2048])
    if header.expected_file_size() != len(raw) or header.file_count != header.content_popcount:
        raise ValueError("complete single-BMU extent/count required")
    components, rows = {}, []
    for file in header.files:
        if file.name in components:
            raise ValueError("duplicate component name")
        body = raw[file.data_offset:file.data_offset + file.size]
        if len(body) != file.size or file.sig_offset + 256 > len(raw):
            raise ValueError("component or signature extent leaves BMU")
        components[file.name] = body
        rows.append({"name": file.name, "file_offset": file.data_offset, **_pin(body),
                     "signature_offset": file.sig_offset,
                     "signature_sha256": _pin(raw[file.sig_offset:file.sig_offset + 256])["sha256"],
                     "signature_cryptographically_verified": False})
    if not REQUIRED <= components.keys():
        raise ValueError("plaintext BOOT.bin, devicetree.dtb, uImage and update.image.gz required")
    boot = analyze_zynq_boot_image(components["BOOT.bin"])
    signature_check = verify_zynq_boot_signatures(components["BOOT.bin"]) if check_bootgen_signatures else None
    candidates = [p for p in boot.partitions if p.observed_image_name == "u-boot.elf" and p.destination_id == 1]
    if len(candidates) != 1:
        raise ValueError("one declared unencrypted U-Boot processing-system partition required")
    uboot = candidates[0]
    environment = _environment(components["BOOT.bin"][uboot.data_offset:uboot.data_offset + uboot.unencrypted_length_bytes], uboot.data_offset)
    tree = _tree(components["devicetree.dtb"])
    kernel = parse_uboot_legacy_image(components["uImage"])
    ramdisk = parse_uboot_legacy_image(components["update.image.gz"])
    if (kernel.os_id, kernel.architecture_id, kernel.image_type_id) != (5, 2, 2):
        raise ValueError("ARM Linux kernel legacy image required")
    if (ramdisk.os_id, ramdisk.architecture_id, ramdisk.image_type_id, ramdisk.compression_id) != (5, 2, 3, 1):
        raise ValueError("ARM Linux gzip ramdisk legacy image required")
    decoded = _gunzip(ramdisk.payload)
    result = {"schema": SCHEMA, "state": "zynq_boot_components_inspected", "input": _pin(raw),
            "declared_miner_type_hash": f"0x{header.miner_type_hash:016x}",
            "components": rows, "bootgen": asdict(boot), "device_tree": tree,
            "kernel": {**kernel.to_evidence(), "embedded_config": _kernel_config(kernel.payload)},
            "update_ramdisk": {**ramdisk.to_evidence(),
                "decoded": _pin(decoded), "filesystem_contents_validated": False,
                "role": "shipped update ramdisk; not a first-party runtime"},
            "loader_plan": _loader_plan(environment, components, tree["memory_declarations"], uboot),
            "proof_scope": {"device_contact": "none", "network_contact": "none", "vendor_code_executed": False,
                "signature_authentication_verified": False, "trust_anchor_admitted": False,
                "install_authority": False, "recovery_execution_authority": False,
                "physical_hardware_identity_verified": False, "same_slot_update_authority": False}}
    if signature_check is not None:
        result["bootgen_signature_check"] = signature_check
        boot_record = result["bootgen"]
        status = "verified-with-embedded-key"
        boot_record["verification_status"] = signature_check["state"]
        boot_record["signature_cryptographically_verified_count"] = len(signature_check["certificates"])
        boot_record["image_header_table"]["header_authentication_status"] = status
        for partition in boot_record["partitions"]:
            partition["authentication_status"] = status
            partition["signature_cryptographically_verified"] = True
    return result
