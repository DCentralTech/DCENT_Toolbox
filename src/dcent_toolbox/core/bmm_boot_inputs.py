# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Inspect and export pinned Mini Miner boot components as ordinary host files."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import subprocess
import tempfile

from .bcb100_braiins_package import (
    BRAIINS_BCB100_EMMC_SHA256,
    BRAIINS_BCB100_RELEASE,
    inspect_stm32mp15_emmc,
)
from .flattened_device_tree import parse_fdt
from .uboot_legacy_image import parse_uboot_legacy_image, require_uboot_legacy_profile
from .zynq_stock_boot_inputs import _pin, _produce


@dataclass(frozen=True)
class _Release:
    target: str
    label: str
    release: str
    source_bytes: int
    source_sha256: str
    selector: str
    role_prefix: str
    board_stem: str
    variant_names: tuple[str, ...] = ("default",)
    version_json: bool = True

    @property
    def source_pin(self) -> dict:
        return {"bytes": self.source_bytes, "sha256": self.source_sha256}

    @property
    def receipt(self) -> str:
        return f"{self.target.upper()}-BOOT-INPUTS.json"

    @property
    def success_state(self) -> str:
        return "bmm_stock_boot_inputs_verified"


_BMM100 = _Release(
    "bmm100", "BMM 100 26.04", BRAIINS_BCB100_RELEASE, 39732069,
    BRAIINS_BCB100_EMMC_SHA256, "stm32mp15_ii1-emmc", "am2", "stm32mp157c-ii1-am2",
    ("default", "p03_a12"),
)
_BMM101 = _Release(
    "bmm101", "BMM 101 26.04", BRAIINS_BCB100_RELEASE, 42281792,
    "9cd3db38275267fda8cc00abead214de89951ce4c5f9efeb229c820d714dea04",
    "stm32mp15_ii2-emmc", "bmm1", "stm32mp157c-ii2-bmm1",
)
_BMM101_FACTORY = _Release(
    "bmm101", "BMM 101 24.10 factory", "2024-11-20-0-8e3abf6a-24.10-plus", 44944202,
    "552b2ccd623bd963178bfdb891b2d0733c1b2386b00d588865dc853c461ad521",
    _BMM101.selector, _BMM101.role_prefix, _BMM101.board_stem, version_json=False,
)
_PROFILES = {"bmm100": (_BMM100,), "bmm101": (_BMM101, _BMM101_FACTORY)}
BMM_BOOT_TARGETS = tuple(_PROFILES)


def _board_name(release: _Release, variant: str) -> str:
    return release.board_stem if variant == "default" else f"{release.board_stem}_{variant}"


def _squashfs_boot_files(rootfs: bytes, names: tuple[str, ...]) -> dict[str, bytes]:
    result = {}
    with tempfile.TemporaryDirectory(prefix="dcent-bmm-") as scratch:
        image = Path(scratch) / "rootfs.img"
        image.write_bytes(rootfs)
        for name in names:
            try:
                extracted = subprocess.run(
                    ["unsquashfs", "-cat", "-processors", "1", str(image), f"boot/{name}"],
                    check=True, capture_output=True, timeout=30,
                )
            except FileNotFoundError as exc:
                raise ValueError("Mini Miner boot-input extraction requires squashfs-tools (unsquashfs)") from exc
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                raise ValueError(f"Cannot read boot/{name} in the pinned SquashFS image") from exc
            result[name] = extracted.stdout
    return result


def _inspect(held, release: _Release) -> tuple[dict, dict[str, bytes]]:
    raw = b"".join(held.chunks())
    boards = {variant: _board_name(release, variant) for variant in release.variant_names}
    mmc_aliases = ("mmc0", "mmc1", "mmc2") if release.target == "bmm101" else ("mmc0", "mmc1")
    package, members = inspect_stm32mp15_emmc(
        raw, sha256=release.source_sha256, release=release.release, target=release.selector,
        product=release.label, role_prefix=release.role_prefix, version_json=release.version_json,
        variants={variant: f"braiins,{name}" for variant, name in boards.items()}, mmc_aliases=mmc_aliases,
    )
    boot = _squashfs_boot_files(members["rootfs.img"], ("zImage", "boot.scr", *(f"{name}.dtb" for name in boards.values())))
    kernel = boot["zImage"]
    if len(kernel) < 48 or struct.unpack_from("<III", kernel, 0x24) != (0x016F2818, 0, len(kernel)):
        raise ValueError("Mini Miner ARM zImage header or extent differs")
    script = parse_uboot_legacy_image(boot["boot.scr"])
    require_uboot_legacy_profile(script, os_id=5, architecture_id=2, image_type_id=6, compression_id=0)

    exported = {"stock-kernel.zImage": kernel}
    for variant, evidence in package["revisions"].items():
        first_stage, fip, dtb = evidence["first_stage_member"], evidence["fip_member"], f"{boards[variant]}.dtb"
        hardware = evidence["fip_entries"]["hw-config"]
        tree = parse_fdt(boot[dtb])
        if (tree.header.total_size != len(boot[dtb]) or tree.string_list("/", "compatible") != hardware["compatible"]
                or tree.u32_cells("/memory@c0000000", "reg") != hardware["declared_ddr_reg"]):
            raise ValueError(f"Linux and U-Boot board data disagree for {variant}")
        controllers = hardware["declared_mmc_aliases"]
        for alias, controller in controllers.items():
            node = tree.require_node(tree.ascii_string("/aliases", alias))
            if (node.path != controller["node"] or tree.u32_cells(node.path, "bus-width") != (controller["bus_width"],)
                    or (node.property("non-removable") is not None) != controller["non_removable"]
                    or node.property("status") not in (None, b"okay\0", b"ok\0")):
                raise ValueError(f"Linux and U-Boot MMC data disagree for {variant} {alias}")
        evidence["linux_device_tree"] = dtb
        exported.update({first_stage: members[first_stage], fip: members[fip], dtb: boot[dtb]})

    return {
        "schema": "dcentos.bmm-published-boot-inputs/v1",
        "board_target": release.target,
        "source_identity": "matched-published-sha256",
        "whole_container_and_component_signatures_verified": False,
        "package": package,
        "boot_script_reference": _pin(boot["boot.scr"]),
        "exported_files": {name: _pin(data) for name, data in exported.items()},
        "proof_scope": "vendor-emmc-boot-components-for-offline-development",
        "bootable_sd_image": False,
        "vendor_updater_exported": False,
        "device_contact": "none",
    }, exported


def process_bmm_boot_inputs(target: str, source: Path, action: str, directory: Path | None = None) -> dict:
    """Authenticate against the published digest and optionally publish or verify an export."""
    profiles = _PROFILES.get(target)
    if profiles is None:
        raise ValueError("Choose one exact Mini Miner target")
    report = _produce(source, directory, action, profiles=profiles, authenticate=_inspect)
    del report["original_bmu_reauthenticated"]
    return {**report, "source_matches_published_sha256": True}
