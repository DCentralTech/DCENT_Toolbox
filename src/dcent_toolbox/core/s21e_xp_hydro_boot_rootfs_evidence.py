# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Executable, read-only evidence for the held S21e XP Hydro single-BMU.

The analyzer reuses the canonical held-media profile, single-BMU parser, and
single-BMU signature verifier. It inspects exact component bytes in memory and
does not materialize a component, execute a vendor script, contact a device or
network, or grant recovery/install/BoardDesc/writer authority.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from dcent_toolbox.bmu.parser import BmuSingleHeader, parse_single_bmu
from dcent_toolbox.bmu.verify import BITMAIN_ROOT_PUBKEYS, verify_bmu
from dcent_toolbox.core.am2_xilinx_held_media_census import (
    HELD_XILINX_MEDIA,
    XilinxHeldMediaError,
    analyze_xilinx_held_media,
)
from dcent_toolbox.core.flattened_device_tree import (
    FdtFormatError,
    FdtLimits,
    parse_fdt,
)
from dcent_toolbox.core.uboot_legacy_image import (
    UBOOT_LEGACY_HEADER_BYTES,
    UbootLegacyFormatError,
    UbootLegacyLimits,
    parse_uboot_legacy_image,
    require_uboot_legacy_profile,
)

__all__ = [
    "S21eXpHydroOfflineIdentity",
    "S21eXpHydroEvidenceError",
    "analyze_held_s21e_xp_hydro_boot_rootfs",
    "classify_s21e_xp_hydro_offline_tuple",
    "parse_stock_board_selector",
    "render_held_s21e_xp_hydro_boot_rootfs",
]

SCHEMA_VERSION = 1
BOARD_TARGET = "am2-xil-s21e-xp-hydro"
MAX_COMPONENT_BYTES = 32 * 1024 * 1024
MAX_DTB_BYTES = 1024 * 1024
MAX_DTB_NODES = 512
MAX_DTB_PROPERTIES = 2048
MAX_EXT2_BYTES = 32 * 1024 * 1024
MAX_EXT2_FILE_BYTES = 2 * 1024 * 1024
MAX_EXT2_DIRECTORY_ENTRIES = 4096
MAX_MINER_BTM_TAR_BYTES = 64 * 1024

_EXPECTED_PARTITIONS = (
    ("BOOT.bin-dts-marker-kernel", 0x00000000, 0x02800000),
    ("ramfs", 0x02800000, 0x02000000),
    ("configs", 0x04800000, 0x00800000),
    ("sig", 0x05000000, 0x00200000),
    ("reserve1", 0x05200000, 0x00E00000),
    ("upgrade-ramfs", 0x06000000, 0x01000000),
    ("upgrade-file", 0x07000000, 0x03800000),
    ("reserve2", 0x0A800000, 0x05800000),
)

_EXPECTED_ENV = {
    "kernel_image": "uImage",
    "kernel_load_address": "0x2000000",
    "kernel_size": "0x800000",
    "ramdisk_image": "update.image.gz",
    "ramdisk_load_address": "0x3800000",
    "ramdisk_size": "0x2000000",
    "devicetree_image": "devicetree.dtb",
    "devicetree_load_address": "0x3000000",
    "devicetree_size": "0x20000",
}

_ROOTFS_PINS = {
    "miner": {
        "component": "minerfs.image.gz",
        "raw_size": 33_554_432,
        "raw_sha256": "8d93f9926bff778a1f789aec88be8e646ae1776721ed58145942f34b0830659c",
        "files": {
            "/etc/subtype": (
                18,
                "d1c3bfaf91e5187b4792a7807901daf2c26020b5dca73a51487198149b59b7f2",
            ),
            "/etc/topol.conf": (
                21_134,
                "d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
            ),
            "/etc/levels.json": (
                989,
                "976deb8d1569cf50b1c4f4ddc309056476b458343cabefef9159b58bb87ecd85",
            ),
            "/usr/bin/FileParser": (
                23_912,
                "299d9b7ba347fba4cff1db18166f18fbf5f781a254fc67c3a31c15111744e8d5",
            ),
            "/usr/bin/bmminer": (
                626_484,
                "e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
            ),
            "/usr/bin/cgminer": (
                297_660,
                "b9f9a457586026b8b6b94c6dc4009eabf6d7a0c15c47124c1d2b367cbd6f271e",
            ),
        },
    },
    "update": {
        "component": "update.image.gz",
        "raw_size": 33_554_432,
        "raw_sha256": "6237d7d42060f6af5c3203ec915e853a4a2a588203635b0a7e874a2ee1d13085",
        "files": {
            "/etc/init.d/Update.sh": (
                5_798,
                "0f3b327dda4fd464d05348265968306793c89d3bd843d7eddffbc890f0d05efc",
            ),
            "/etc/bitmain.pub": (
                451,
                "00b72c28c4f11f09f41f967bbf5ad9a91dd34d4b7eea1b41ed2925ddc46b5ff9",
            ),
            "/usr/bin/FileParser": (
                15_720,
                "b67ca3db84706bfad079b0bfdab7d686f053a146c6cb4fd1128065e191e4ee02",
            ),
        },
    },
}

_EXPECTED_WRITES = (
    ("/dev/mtd3", 0x00000000, "0x08", "sigImage"),
    ("/dev/mtd3", 0x00100000, "0x08", "sigImage"),
    ("/dev/mtd0", 0x00000000, "0x40", "BOOT.bin"),
    ("/dev/mtd0", 0x00800000, "0x40", "BOOT.bin"),
    ("/dev/mtd0", 0x01000000, "0x40", "BOOT.bin"),
    ("/dev/mtd0", 0x01A00000, "0x1", "devicetree.dtb"),
    ("/dev/mtd0", 0x02000000, "0x40", "uImage"),
    ("/dev/mtd1", 0x00000000, "0x0", "minerfs.image.gz"),
    ("/dev/mtd5", 0x00000000, "0x0", "update.image.gz"),
)


@dataclass(frozen=True)
class _StockIdentityProfile:
    release_id: str
    package_sha256: str
    topol_sha256: str
    bmminer_sha256: str
    board_selectors: Tuple[str, ...]
    marketing_name: str


@dataclass(frozen=True)
class S21eXpHydroOfflineIdentity:
    """Exact artifact + unanimous hashboard-EEPROM catalog identity.

    This value is deliberately an offline catalog fact. It carries no chain
    transport, voltage, writer, install, recovery, or mining-runtime authority.
    """

    release_id: str
    marketing_name: str
    control_board_subtype: str
    board_selector: str
    processor: str = "ZYNQ7007"
    asic: str = "BM1370"
    chains: int = 3
    chain_rows: int = 8
    chain_columns: int = 20
    chips_per_chain: int = 160
    domains_per_chain: int = 20
    chips_per_domain: int = 8
    eeprom_catalog_type: str = "AT24C02D"
    eeprom_catalog_i2c_address: int = 0x50
    chain_transport_authorized: bool = False
    voltage_authorized: bool = False
    writer_authorized: bool = False
    install_authorized: bool = False
    recovery_authorized: bool = False
    mining_runtime_authorized: bool = False


_CONTROL_BOARD_SUBTYPE = "zynq7007_HHB70XXX"
_STOCK_IDENTITY_PROFILES = (
    _StockIdentityProfile(
        release_id="s21e-xp-hydro-20250106-h6",
        package_sha256="e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
        topol_sha256="d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
        bmminer_sha256="e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
        board_selectors=("H6HB70602",),
        marketing_name="Antminer S21e XP Hyd.",
    ),
    _StockIdentityProfile(
        release_id="u3s21exph-20260202-h1",
        package_sha256="861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
        topol_sha256="0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
        bmminer_sha256="5b4f6390c68bf974152475c853c9f303a2777a9f2d467d85b102d723b27f080c",
        board_selectors=("H1HB70601", "H1HB70602", "H1HB70603", "H1HB70604"),
        marketing_name="Antminer U3S21EXPH",
    ),
)

_LEGACY_BMMINER_MODEL_MAP = {
    "H6HB70601": "Antminer S21 Pro Hyd.",
    "H6HB70602": "Antminer S21e XP Hyd.",
    "H6HB70501": "Antminer S21 XP Hyd.",
}


def parse_stock_board_selector(value: Union[str, bytes]) -> str:
    """Parse the exact nine-byte stock EEPROM board-name discriminator."""

    if isinstance(value, bytes):
        try:
            selector = value.decode("ascii")
        except UnicodeDecodeError as exc:
            raise S21eXpHydroEvidenceError("stock board selector is not ASCII") from exc
    elif isinstance(value, str):
        selector = value
    else:
        raise S21eXpHydroEvidenceError("stock board selector has an unsupported type")
    if len(selector) != 9 or re.fullmatch(r"H[16]HB[0-9]{5}", selector) is None:
        raise S21eXpHydroEvidenceError(
            "stock board selector is not an exact nine-byte H1/H6 board name"
        )
    return selector


def classify_s21e_xp_hydro_offline_tuple(
    *,
    package_sha256: str,
    topol_sha256: str,
    bmminer_sha256: str,
    control_board_subtype: str,
    chain_board_names: Sequence[Union[str, bytes]],
) -> S21eXpHydroOfflineIdentity:
    """Classify an exact signed release plus a full three-chain board tuple.

    The three-name requirement is DCENT offline-identity hardening. Stock code
    skips absent chains, but a partial chassis is not sufficient to mint a
    complete-board catalog identity. Callers must separately establish the
    provenance of EEPROM observations; strings supplied here are not trusted
    runtime evidence and never authorize hardware mutation.
    """

    profile = next(
        (
            candidate
            for candidate in _STOCK_IDENTITY_PROFILES
            if (
                package_sha256,
                topol_sha256,
                bmminer_sha256,
                control_board_subtype,
            )
            == (
                candidate.package_sha256,
                candidate.topol_sha256,
                candidate.bmminer_sha256,
                _CONTROL_BOARD_SUBTYPE,
            )
        ),
        None,
    )
    if profile is None:
        raise S21eXpHydroEvidenceError("exact stock release identity tuple mismatch")
    if len(chain_board_names) != 3:
        raise S21eXpHydroEvidenceError(
            "offline board identity requires exactly three chain board names"
        )
    selectors = tuple(parse_stock_board_selector(value) for value in chain_board_names)
    if len(set(selectors)) != 1:
        raise S21eXpHydroEvidenceError("chain EEPROM board names do not agree")
    selector = selectors[0]
    if selector not in profile.board_selectors:
        raise S21eXpHydroEvidenceError("board selector is not admitted by the exact stock release")
    return S21eXpHydroOfflineIdentity(
        release_id=profile.release_id,
        marketing_name=profile.marketing_name,
        control_board_subtype=_CONTROL_BOARD_SUBTYPE,
        board_selector=selector,
    )


class S21eXpHydroEvidenceError(ValueError):
    """Exact S21e XP Hydro evidence is missing, unsafe, or has drifted."""


@dataclass(frozen=True)
class _SourceIdentity:
    device: int
    inode: int


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex(value: int, width: int = 8) -> str:
    return f"0x{value:0{width}x}"


def _read_exact_snapshot(
    path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    expected_identity: Optional[_SourceIdentity] = None,
) -> Tuple[bytes, _SourceIdentity]:
    """Read and re-admit one exact regular-file identity through one handle."""

    try:
        pathname_before = path.lstat()
        if not stat.S_ISREG(pathname_before.st_mode):
            raise S21eXpHydroEvidenceError("held S21e source is not a regular file")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(pathname_before, opened):
                raise S21eXpHydroEvidenceError("held S21e source identity changed while opening")
            if opened.st_size != expected_size:
                raise S21eXpHydroEvidenceError("held S21e source size drift")
            data = stream.read(expected_size + 1)
            inspected = os.fstat(stream.fileno())
        pathname_after = path.lstat()
    except S21eXpHydroEvidenceError:
        raise
    except OSError as exc:
        raise S21eXpHydroEvidenceError(f"held S21e source read failed: {exc}") from exc
    if (
        not os.path.samestat(opened, inspected)
        or not os.path.samestat(opened, pathname_after)
        or inspected.st_size != expected_size
    ):
        raise S21eXpHydroEvidenceError("held S21e source identity changed while reading")
    identity = _SourceIdentity(device=opened.st_dev, inode=opened.st_ino)
    if expected_identity is not None and identity != expected_identity:
        raise S21eXpHydroEvidenceError("held S21e source identity changed between admissions")
    if len(data) != expected_size or _sha256(data) != expected_sha256:
        raise S21eXpHydroEvidenceError("held S21e source exact size/SHA-256 drift")
    return data, identity


def _read_components(snapshot: bytes, header: BmuSingleHeader) -> Dict[str, bytes]:
    profile = HELD_XILINX_MEDIA[BOARD_TARGET]
    if tuple(item.name for item in header.files) != profile.expected_member_names:
        raise S21eXpHydroEvidenceError("canonical BMU component order/name drift")
    if len(header.files) != len(profile.expected_component_sha256):
        raise S21eXpHydroEvidenceError("canonical BMU component-count drift")
    components: Dict[str, bytes] = {}
    for descriptor, expected_sha in zip(header.files, profile.expected_component_sha256):
        if descriptor.size < 0 or descriptor.size > MAX_COMPONENT_BYTES:
            raise S21eXpHydroEvidenceError(f"component {descriptor.name} exceeds bounded policy")
        end = descriptor.data_offset + descriptor.size
        if descriptor.data_offset < 0 or end > len(snapshot):
            raise S21eXpHydroEvidenceError(
                f"component {descriptor.name} extends beyond the exact snapshot"
            )
        payload = snapshot[descriptor.data_offset : end]
        if len(payload) != descriptor.size:
            raise S21eXpHydroEvidenceError(f"component {descriptor.name} has a short read")
        if _sha256(payload) != expected_sha:
            raise S21eXpHydroEvidenceError(f"component {descriptor.name} SHA-256 drift")
        components[descriptor.name] = payload
    return components


def _validate_zynq_boot(data: bytes) -> Dict[str, Any]:
    if len(data) < 0x4C:
        raise S21eXpHydroEvidenceError("BOOT.bin is truncated")
    words = struct.unpack_from("<19I", data, 0)
    if words[:8] != (0xEAFFFFFE,) * 8 or words[8:10] != (
        0xAA995566,
        0x584C4E58,
    ):
        raise S21eXpHydroEvidenceError("BOOT.bin is not an exact Zynq boot image")
    computed = (~sum(words[8:18])) & 0xFFFFFFFF
    if computed != words[18]:
        raise S21eXpHydroEvidenceError("BOOT.bin Zynq header checksum mismatch")
    return {
        "format": "zynq-boot-image",
        "header_checksum": _hex(words[18]),
        "header_checksum_state": "verified",
    }


def _environment_value(data: bytes, key: str) -> Tuple[str, int]:
    marker = key.encode("ascii") + b"="
    matches: List[Tuple[str, int]] = []
    cursor = 0
    while True:
        offset = data.find(marker, cursor)
        if offset < 0:
            break
        cursor = offset + 1
        if offset and data[offset - 1] != 0:
            continue
        end = data.find(b"\x00", offset)
        if end < 0 or end - offset > 4096:
            raise S21eXpHydroEvidenceError(f"unbounded U-Boot environment field {key}")
        try:
            field = data[offset:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise S21eXpHydroEvidenceError(f"non-ASCII U-Boot environment field {key}") from exc
        matches.append((field[len(key) + 1 :], offset))
    if len(matches) != 1:
        raise S21eXpHydroEvidenceError(
            f"expected one exact U-Boot environment field {key}, got {len(matches)}"
        )
    return matches[0]


def _boot_environment(data: bytes) -> Dict[str, Any]:
    environment: Dict[str, Any] = {}
    for key, expected in _EXPECTED_ENV.items():
        value, offset = _environment_value(data, key)
        if value != expected:
            raise S21eXpHydroEvidenceError(f"U-Boot environment drift for {key}")
        environment[key] = {"value": value, "component_offset": _hex(offset)}

    nandboot, nandboot_offset = _environment_value(data, "nandboot")
    nandboot_sd, nandboot_sd_offset = _environment_value(data, "nandboot_sd")
    expected_nand_markers = (
        "nand read ${kernel_load_address} 0x2000000 ${kernel_size}",
        "nand read ${devicetree_load_address} 0x1a00000 ${devicetree_size}",
        "nand read ${ramdisk_load_address} 0x2800000 ${ramdisk_size}",
        "bootm ${kernel_load_address} ${ramdisk_load_address} ${devicetree_load_address}",
    )
    if any(marker not in nandboot for marker in expected_nand_markers):
        raise S21eXpHydroEvidenceError("U-Boot NAND boot command drift")
    expected_sd_markers = (
        "fatload mmc 0 ${kernel_load_address} ${kernel_image}",
        "fatload mmc 0 ${devicetree_load_address} ${devicetree_image}",
        "fatload mmc 0 ${ramdisk_load_address} ${ramdisk_image}",
        "bootm ${kernel_load_address} ${ramdisk_load_address} ${devicetree_load_address}",
    )
    if any(marker not in nandboot_sd for marker in expected_sd_markers):
        raise S21eXpHydroEvidenceError("U-Boot NAND/SD boot command drift")
    update_marker = (
        b"nand read ${ramdisk_load_address} 0x6000000 0x1000000 && bootm "
        b"${kernel_load_address} ${ramdisk_load_address} ${devicetree_load_address}"
    )
    update_offset = data.find(update_marker)
    if update_offset < 0 or data.find(update_marker, update_offset + 1) >= 0:
        raise S21eXpHydroEvidenceError("U-Boot update-ramdisk boot marker drift")

    return {
        "fields": environment,
        "nandboot": {
            "component_offset": _hex(nandboot_offset),
            "kernel_nand_offset": _hex(0x02000000),
            "devicetree_nand_offset": _hex(0x01A00000),
            "runtime_ramdisk_nand_offset": _hex(0x02800000),
            "bootm_observed": True,
        },
        "update_ramdisk_boot": {
            "marker_component_offset": _hex(update_offset),
            "nand_offset": _hex(0x06000000),
            "read_size_bytes": 0x01000000,
            "bootm_observed": True,
        },
        "nandboot_sd": {
            "component_offset": _hex(nandboot_sd_offset),
            "fatload_mmc_observed": True,
            "filenames": ("uImage", "devicetree.dtb", "update.image.gz"),
            "bootm_observed": True,
        },
    }


def _validate_uboot(
    data: bytes,
    *,
    expected_type: int,
    expected_compression: int,
    label: str,
) -> Tuple[Dict[str, Any], bytes]:
    try:
        image = parse_uboot_legacy_image(
            data,
            limits=UbootLegacyLimits(
                max_total_bytes=MAX_COMPONENT_BYTES,
                max_payload_bytes=MAX_COMPONENT_BYTES - UBOOT_LEGACY_HEADER_BYTES,
            ),
        )
    except UbootLegacyFormatError as exc:
        raise S21eXpHydroEvidenceError(f"{label} {exc}") from exc
    try:
        require_uboot_legacy_profile(
            image,
            os_id=5,
            architecture_id=2,
            image_type_id=expected_type,
            compression_id=expected_compression,
        )
    except UbootLegacyFormatError as exc:
        raise S21eXpHydroEvidenceError(
            f"{label} is not exact Linux/ARM image kind/compression"
        ) from exc
    image_type = image.image_type_id
    compression = image.compression_id
    return (
        {
            "format": "u-boot-legacy",
            "header_crc_state": "verified",
            "payload_crc_state": "verified",
            "os": "linux",
            "architecture": "arm",
            "image_type": "kernel" if image_type == 2 else "ramdisk",
            "compression": "none" if compression == 0 else "gzip",
            "timestamp": image.timestamp,
            "payload_size_bytes": image.payload_size_bytes,
            "payload_sha256": image.payload_sha256,
            "load_address": _hex(image.load_address),
            "entry_address": _hex(image.entry_address),
            "name": image.name,
        },
        image.payload,
    )


def _bounded_gzip(data: bytes, *, limit: int, label: str) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        output = decoder.decompress(data, limit + 1)
        if len(output) > limit or decoder.unconsumed_tail:
            raise S21eXpHydroEvidenceError(f"{label} expands beyond bounded policy")
        output += decoder.flush(limit + 1 - len(output))
    except zlib.error as exc:
        raise S21eXpHydroEvidenceError(f"{label} has invalid gzip data: {exc}") from exc
    if len(output) > limit or not decoder.eof or decoder.unused_data:
        raise S21eXpHydroEvidenceError(f"{label} has overflow, truncation, or trailing gzip data")
    return output


def _parse_dtb(data: bytes) -> Dict[str, Dict[str, bytes]]:
    try:
        document = parse_fdt(
            data,
            limits=FdtLimits(
                max_total_bytes=MAX_DTB_BYTES,
                max_nodes=MAX_DTB_NODES,
                max_properties=MAX_DTB_PROPERTIES,
                max_property_bytes=MAX_DTB_BYTES,
            ),
        )
    except FdtFormatError as exc:
        raise S21eXpHydroEvidenceError(str(exc)) from exc
    return {
        node.path: {prop.name: prop.value for prop in node.properties} for node in document.nodes
    }


def _dtb_string(value: bytes, label: str) -> str:
    try:
        result = value.rstrip(b"\x00").decode("ascii")
    except UnicodeDecodeError as exc:
        raise S21eXpHydroEvidenceError(f"{label} is not ASCII") from exc
    if not result:
        raise S21eXpHydroEvidenceError(f"{label} is empty")
    return result


def _device_tree_evidence(data: bytes) -> Dict[str, Any]:
    nodes = _parse_dtb(data)
    root = nodes.get("/", {})
    compatible = _dtb_string(root.get("compatible", b""), "root compatible")
    model = _dtb_string(root.get("model", b""), "root model")
    if compatible != "xlnx,zynq-7000" or model != "Xilinx Zynq":
        raise S21eXpHydroEvidenceError("DTB root model/compatible drift")
    nand_paths = [path for path in nodes if path.endswith("/ps7-nand@e1000000")]
    if len(nand_paths) != 1:
        raise S21eXpHydroEvidenceError("DTB NAND node is missing or ambiguous")
    nand_path = nand_paths[0]
    nand = nodes[nand_path]
    if nand.get("compatible") != b"arm,pl353-nand-r2p1\x00":
        raise S21eXpHydroEvidenceError("DTB PL353 NAND compatible drift")
    nand_reg = nand.get("reg", b"")
    if len(nand_reg) != 8:
        raise S21eXpHydroEvidenceError("DTB NAND reg geometry is malformed")
    nand_base, nand_window = struct.unpack(">II", nand_reg)
    if (nand_base, nand_window) != (0xE1000000, 0x01000000):
        raise S21eXpHydroEvidenceError("DTB PL353 NAND address drift")
    partitions: List[Tuple[str, int, int]] = []
    prefix = nand_path + "/"
    for path, properties in nodes.items():
        if not path.startswith(prefix) or "/" in path[len(prefix) :]:
            continue
        if "label" not in properties or "reg" not in properties:
            continue
        reg = properties["reg"]
        if len(reg) != 8:
            raise S21eXpHydroEvidenceError("DTB partition reg geometry is malformed")
        offset, size = struct.unpack(">II", reg)
        partitions.append((_dtb_string(properties["label"], "partition label"), offset, size))
    partitions.sort(key=lambda item: item[1])
    if tuple(partitions) != _EXPECTED_PARTITIONS:
        raise S21eXpHydroEvidenceError("DTB exact NAND partition geometry drift")
    return {
        "format": "flattened-device-tree",
        "total_size_bytes": len(data),
        "compatible": compatible,
        "model": model,
        "nand": {
            "controller": "arm,pl353-nand-r2p1",
            "register_base": _hex(nand_base),
            "register_window_bytes": nand_window,
            "partitions": [
                {"label": label, "offset": _hex(offset), "size_bytes": size}
                for label, offset, size in partitions
            ],
        },
        "marketing_model_identity_authorized": False,
    }


class _Ext2Reader:
    """Small bounded revision-0 ext2 reader for exact in-memory evidence files."""

    def __init__(self, image: bytes, label: str):
        if len(image) < 2048 or len(image) > MAX_EXT2_BYTES:
            raise S21eXpHydroEvidenceError(f"{label} ext2 image size is unsafe")
        self.image = image
        self.label = label
        superblock = image[1024:2048]
        self.inode_count = struct.unpack_from("<I", superblock, 0)[0]
        self.block_count = struct.unpack_from("<I", superblock, 4)[0]
        self.first_data_block = struct.unpack_from("<I", superblock, 20)[0]
        log_block_size = struct.unpack_from("<I", superblock, 24)[0]
        if log_block_size > 2:
            raise S21eXpHydroEvidenceError(f"{label} ext2 block-size exponent is unsupported")
        self.block_size = 1024 << log_block_size
        self.blocks_per_group = struct.unpack_from("<I", superblock, 32)[0]
        self.inodes_per_group = struct.unpack_from("<I", superblock, 40)[0]
        magic = struct.unpack_from("<H", superblock, 56)[0]
        revision = struct.unpack_from("<I", superblock, 76)[0]
        encoded_inode_size = struct.unpack_from("<H", superblock, 88)[0]
        incompat = struct.unpack_from("<I", superblock, 96)[0]
        ro_compat = struct.unpack_from("<I", superblock, 100)[0]
        try:
            self.volume_label = superblock[120:136].split(b"\x00", 1)[0].decode("ascii")
        except UnicodeDecodeError as exc:
            raise S21eXpHydroEvidenceError(f"{label} ext2 volume label is not ASCII") from exc
        if magic != 0xEF53 or revision != 0 or incompat != 0 or ro_compat != 0:
            raise S21eXpHydroEvidenceError(f"{label} is not exact supported revision-0 ext2")
        self.inode_size = encoded_inode_size or 128
        if (
            self.block_size not in (1024, 2048, 4096)
            or self.inode_size != 128
            or not self.blocks_per_group
            or not self.inodes_per_group
            or self.block_count * self.block_size != len(image)
        ):
            raise S21eXpHydroEvidenceError(f"{label} ext2 geometry is inconsistent")
        self.group_count = (
            self.block_count - self.first_data_block + self.blocks_per_group - 1
        ) // self.blocks_per_group
        if not 0 < self.group_count <= 128:
            raise S21eXpHydroEvidenceError(f"{label} ext2 group count is unsafe")
        self.group_table_offset = (
            2 * self.block_size if self.block_size == 1024 else self.block_size
        )
        if self.group_table_offset + self.group_count * 32 > len(image):
            raise S21eXpHydroEvidenceError(f"{label} ext2 group table is out of bounds")

    def identity(self) -> Dict[str, Any]:
        return {
            "format": "ext2-revision-0",
            "size_bytes": len(self.image),
            "sha256": _sha256(self.image),
            "volume_label": self.volume_label,
            "block_size_bytes": self.block_size,
            "block_count": self.block_count,
            "inode_count": self.inode_count,
            "group_count": self.group_count,
        }

    def _block(self, number: int) -> bytes:
        if number <= 0 or number >= self.block_count:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 block pointer is unsafe")
        offset = number * self.block_size
        return self.image[offset : offset + self.block_size]

    def _inode(self, number: int) -> bytes:
        if number <= 0 or number > self.inode_count:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 inode is out of bounds")
        group = (number - 1) // self.inodes_per_group
        index = (number - 1) % self.inodes_per_group
        if group >= self.group_count:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 inode group is out of bounds")
        descriptor = self.group_table_offset + group * 32
        inode_table = struct.unpack_from("<I", self.image, descriptor + 8)[0]
        offset = inode_table * self.block_size + index * self.inode_size
        if offset + self.inode_size > len(self.image):
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 inode table is out of bounds")
        return self.image[offset : offset + self.inode_size]

    def _pointer_block(self, block: int) -> Tuple[int, ...]:
        if not block:
            return (0,) * (self.block_size // 4)
        return struct.unpack(
            "<" + "I" * (self.block_size // 4),
            self._block(block),
        )

    def _data_block_numbers(self, pointers: Tuple[int, ...], needed: int) -> List[int]:
        per_block = self.block_size // 4
        if needed > 12 + per_block + per_block * per_block:
            raise S21eXpHydroEvidenceError(
                f"{self.label} ext2 file requires unsupported triple indirection"
            )
        result = list(pointers[: min(12, needed)])
        remaining = needed - len(result)
        if remaining:
            single = self._pointer_block(pointers[12])
            take = min(remaining, per_block)
            result.extend(single[:take])
            remaining -= take
        if remaining:
            double = self._pointer_block(pointers[13])
            for indirect in double:
                take = min(remaining, per_block)
                result.extend(self._pointer_block(indirect)[:take])
                remaining -= take
                if not remaining:
                    break
        if remaining:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 file block list is truncated")
        return result

    def _inode_data(self, number: int) -> Tuple[int, bytes]:
        inode = self._inode(number)
        mode = struct.unpack_from("<H", inode, 0)[0]
        size = struct.unpack_from("<I", inode, 4)[0]
        if size > MAX_EXT2_FILE_BYTES:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 file exceeds bounded policy")
        pointers = struct.unpack_from("<15I", inode, 40)
        needed = (size + self.block_size - 1) // self.block_size
        blocks = self._data_block_numbers(pointers, needed)
        data = b"".join(
            self._block(block) if block else b"\x00" * self.block_size for block in blocks
        )
        return mode, data[:size]

    def _directory(self, number: int) -> Dict[str, int]:
        mode, data = self._inode_data(number)
        if mode & 0xF000 != 0x4000:
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 path component is not a directory")
        result: Dict[str, int] = {}
        offset = 0
        entries = 0
        while offset + 8 <= len(data):
            inode, record_length, name_length = struct.unpack_from("<IHH", data, offset)
            if (
                record_length < 8
                or record_length % 4
                or offset + record_length > len(data)
                or name_length > record_length - 8
            ):
                raise S21eXpHydroEvidenceError(f"{self.label} ext2 directory is malformed")
            name_bytes = data[offset + 8 : offset + 8 + name_length]
            try:
                name = name_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise S21eXpHydroEvidenceError(
                    f"{self.label} ext2 directory name is invalid UTF-8"
                ) from exc
            if inode and name not in (".", ".."):
                if not name or "/" in name or name in result:
                    raise S21eXpHydroEvidenceError(
                        f"{self.label} ext2 directory name is unsafe/duplicate"
                    )
                result[name] = inode
            entries += 1
            if entries > MAX_EXT2_DIRECTORY_ENTRIES:
                raise S21eXpHydroEvidenceError(
                    f"{self.label} ext2 directory exceeds bounded policy"
                )
            offset += record_length
        if offset != len(data):
            raise S21eXpHydroEvidenceError(f"{self.label} ext2 directory has trailing bytes")
        return result

    def read_file(self, path: str) -> bytes:
        if not path.startswith("/") or "\\" in path:
            raise S21eXpHydroEvidenceError("ext2 evidence path must be absolute POSIX")
        parts = path[1:].split("/")
        if not parts or any(part in ("", ".", "..") for part in parts):
            raise S21eXpHydroEvidenceError("ext2 evidence path is unsafe")
        inode = 2
        for part in parts:
            entries = self._directory(inode)
            if part not in entries:
                raise S21eXpHydroEvidenceError(
                    f"{self.label} exact ext2 evidence path is missing: {path}"
                )
            inode = entries[part]
        mode, data = self._inode_data(inode)
        if mode & 0xF000 != 0x8000:
            raise S21eXpHydroEvidenceError(f"{self.label} evidence path is not a regular file")
        return data


def _file_evidence(reader: _Ext2Reader, pins: Mapping[str, Tuple[int, str]]) -> Dict[str, bytes]:
    result: Dict[str, bytes] = {}
    for path, (expected_size, expected_sha) in pins.items():
        data = reader.read_file(path)
        if len(data) != expected_size or _sha256(data) != expected_sha:
            raise S21eXpHydroEvidenceError(f"exact ext2 file identity drift: {path}")
        result[path] = data
    return result


def _ramdisk_evidence(
    component_name: str,
    component: bytes,
    pin: Mapping[str, Any],
) -> Tuple[Dict[str, Any], _Ext2Reader, Dict[str, bytes]]:
    uboot, compressed = _validate_uboot(
        component,
        expected_type=3,
        expected_compression=1,
        label=component_name,
    )
    raw = _bounded_gzip(compressed, limit=MAX_EXT2_BYTES, label=component_name)
    if len(raw) != pin["raw_size"] or _sha256(raw) != pin["raw_sha256"]:
        raise S21eXpHydroEvidenceError(f"{component_name} expanded ext2 identity drift")
    reader = _Ext2Reader(raw, component_name)
    identity = reader.identity()
    if identity["volume_label"] != "linux":
        raise S21eXpHydroEvidenceError(f"{component_name} ext2 label drift")
    files = _file_evidence(reader, pin["files"])
    return (
        {
            "component": component_name,
            "component_size_bytes": len(component),
            "component_sha256": _sha256(component),
            "uboot": uboot,
            "filesystem": identity,
            "inspected_file_identities": [
                {"path": path, "size_bytes": len(data), "sha256": _sha256(data)}
                for path, data in files.items()
            ],
        },
        reader,
        files,
    )


def _signed_miner_btm(component: bytes) -> Dict[str, Any]:
    if len(component) > 4096 or not component.startswith(b"\x1f\x8b\x08"):
        raise S21eXpHydroEvidenceError("miner.btm.tar.gz format/size is unsafe")
    raw_tar = _bounded_gzip(
        component,
        limit=MAX_MINER_BTM_TAR_BYTES,
        label="miner.btm.tar.gz",
    )
    files: Dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as archive:
            members = archive.getmembers()
            if tuple(member.name for member in members) != (
                "miner.btm",
                "miner.btm.sig",
            ):
                raise S21eXpHydroEvidenceError("miner.btm tar member-set/order drift")
            for member in members:
                if not member.isfile() or member.issparse():
                    raise S21eXpHydroEvidenceError("miner.btm tar contains a non-regular member")
                stream = archive.extractfile(member)
                if stream is None:
                    raise S21eXpHydroEvidenceError("miner.btm tar member is unreadable")
                payload = stream.read(member.size + 1)
                if len(payload) != member.size:
                    raise S21eXpHydroEvidenceError("miner.btm tar member size mismatch")
                files[member.name] = payload
    except S21eXpHydroEvidenceError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise S21eXpHydroEvidenceError(f"miner.btm tar is invalid: {exc}") from exc
    miner_btm = files["miner.btm"]
    signature = files["miner.btm.sig"]
    if (
        len(miner_btm) != 2048
        or _sha256(miner_btm) != "a5443fbfebd548332e31e23576bdd62e5c6607724ed344d9b36d76a0e0a017ce"
        or len(signature) != 256
        or _sha256(signature) != "4e81c666b82a0096fff729b32e0bb93a47efc3d21cbc3bf6e3162ecd313d0533"
    ):
        raise S21eXpHydroEvidenceError("miner.btm exact member identity drift")
    root_pem = BITMAIN_ROOT_PUBKEYS["s21-hyd"]
    try:
        key = serialization.load_pem_public_key(root_pem)
    except (TypeError, ValueError) as exc:  # pragma: no cover - packaged constant
        raise S21eXpHydroEvidenceError("packaged s21-hyd root is invalid") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
        raise S21eXpHydroEvidenceError("packaged s21-hyd root is not RSA-2048")
    try:
        key.verify(signature, miner_btm, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise S21eXpHydroEvidenceError("miner.btm root signature is invalid") from exc
    return {
        "container_size_bytes": len(component),
        "container_sha256": _sha256(component),
        "payload_size_bytes": len(miner_btm),
        "payload_sha256": _sha256(miner_btm),
        "signature_size_bytes": len(signature),
        "signature_sha256": _sha256(signature),
        "signature_scheme": "rsa2048-pkcs1v15-sha256",
        "root_key_id": "s21-hyd",
        "signature_state": "verified",
        "topology_plaintext_state": "opaque-not-decoded",
        "runtime_topology_authorized": False,
    }


def _writer_evidence(script: bytes, bitmain_root: bytes) -> Dict[str, Any]:
    try:
        text = script.decode("ascii")
    except UnicodeDecodeError as exc:
        raise S21eXpHydroEvidenceError("vendor Update.sh is not ASCII") from exc
    if bitmain_root != BITMAIN_ROOT_PUBKEYS["s21-hyd"]:
        raise S21eXpHydroEvidenceError(
            "update-root bitmain.pub differs from canonical s21-hyd root"
        )
    erase: Dict[Tuple[str, int], str] = {}
    for device, offset, blocks in re.findall(
        r"(?m)^\s*flash_erase\s+(/dev/mtd\d+)\s+"
        r"(0x[0-9A-Fa-f]+)\s+(0x[0-9A-Fa-f]+)",
        text,
    ):
        key = (device, int(offset, 16))
        if key in erase:
            raise S21eXpHydroEvidenceError("duplicate vendor flash_erase observation")
        erase[key] = blocks.lower()
    writes: List[Tuple[str, int, str, str]] = []
    for offset, device, payload in re.findall(
        r"(?m)^\s*nandwrite\s+-p\s+-s\s+(0x[0-9A-Fa-f]+)\s+"
        r"(/dev/mtd\d+)\s+([^\s>]+)",
        text,
    ):
        key = (device, int(offset, 16))
        blocks = erase.get(key)
        if blocks is None:
            raise S21eXpHydroEvidenceError("vendor nandwrite lacks matching flash_erase")
        writes.append((device, key[1], blocks, payload))
    if tuple(writes) != _EXPECTED_WRITES:
        raise S21eXpHydroEvidenceError("vendor writer operation evidence drift")
    signature_markers = (
        "openssl dgst -sha256 -verify /etc/bitmain.pub -signature miner.pem.sig miner.pem",
        "openssl dgst -sha256 -verify miner.pem -signature ${sigFile} ${file}",
        "openssl dgst -sha256 -verify /etc/bitmain.pub -signature miner.btm.sig miner.btm",
    )
    if any(marker not in text for marker in signature_markers):
        raise S21eXpHydroEvidenceError("vendor writer signature-gate evidence drift")
    fileparser_marker = "/usr/bin/FileParser -s S19 $1  /etc/bitmain.pub"
    if text.count(fileparser_marker) != 1:
        raise S21eXpHydroEvidenceError("vendor FileParser mode evidence drift")
    return {
        "script_path": "/etc/init.d/Update.sh",
        "script_size_bytes": len(script),
        "script_sha256": _sha256(script),
        "fileparser_mode_argument": "S19",
        "fileparser_mode_marker_verified": True,
        "signature_gate_markers_verified": True,
        "observed_nand_writes": [
            {
                "device": device,
                "offset": _hex(offset),
                "flash_erase_block_count_argument": blocks,
                "payload": payload,
                "observation_only": True,
                "dcent_writer_authority": False,
            }
            for device, offset, blocks, payload in writes
        ],
        "classification": "held-vendor-destructive-writer-observation-only",
        "executed": False,
        "dcent_writer_authority": False,
    }


def analyze_held_s21e_xp_hydro_boot_rootfs(
    workspace_root: Union[str, os.PathLike],
) -> Dict[str, Any]:
    """Analyze the exact held S21e XP Hydro BMU without materialization."""

    root = Path(workspace_root)
    profile = HELD_XILINX_MEDIA[BOARD_TARGET]
    try:
        census = analyze_xilinx_held_media(BOARD_TARGET, root)
    except (XilinxHeldMediaError, OSError, ValueError) as exc:
        raise S21eXpHydroEvidenceError(f"canonical held-media admission failed: {exc}") from exc
    path = Path(census.archive_path)
    snapshot, source_identity = _read_exact_snapshot(
        path,
        expected_size=profile.size_bytes,
        expected_sha256=profile.sha256,
    )
    try:
        container = parse_single_bmu(path)
    except (OSError, ValueError) as exc:
        raise S21eXpHydroEvidenceError(f"canonical single-BMU parse failed: {exc}") from exc
    post_parse_snapshot, _ = _read_exact_snapshot(
        path,
        expected_size=profile.size_bytes,
        expected_sha256=profile.sha256,
        expected_identity=source_identity,
    )
    if post_parse_snapshot != snapshot:
        raise S21eXpHydroEvidenceError("held S21e source bytes changed across canonical parse")
    try:
        snapshot_header = BmuSingleHeader.from_bytes(snapshot)
    except ValueError as exc:
        raise S21eXpHydroEvidenceError(f"exact snapshot header parse failed: {exc}") from exc
    if (
        container.file_size != profile.size_bytes
        or container.header != snapshot_header
        or snapshot_header.firmware_version != profile.expected_firmware_version
        or snapshot_header.miner_type_hash != profile.expected_miner_type_hash
        or snapshot_header.content_bitmap != profile.expected_content_bitmap
    ):
        raise S21eXpHydroEvidenceError("canonical exact S21e profile/header drift")
    try:
        report = verify_bmu(path, scheme="single_bmu", root_key_ids=["s21-hyd"])
    except (OSError, ValueError) as exc:
        raise S21eXpHydroEvidenceError(f"canonical single-BMU verify failed: {exc}") from exc
    post_verify_snapshot, _ = _read_exact_snapshot(
        path,
        expected_size=profile.size_bytes,
        expected_sha256=profile.sha256,
        expected_identity=source_identity,
    )
    if post_verify_snapshot != snapshot:
        raise S21eXpHydroEvidenceError("held S21e source bytes changed across canonical verify")
    single = report.single_bmu
    if (
        report.overall_status() != "PASS_SINGLE_BMU"
        or single is None
        or single.root_key_id != "s21-hyd"
        or single.miner_pem_verified is not True
        or single.master_signature_verified is not True
        or any(item.signature_verified is not True for item in single.components)
    ):
        raise S21eXpHydroEvidenceError("canonical single-BMU signature chain did not pass")
    components = _read_components(snapshot, snapshot_header)

    zynq = _validate_zynq_boot(components["BOOT.bin"])
    environment = _boot_environment(components["BOOT.bin"])
    dtb = _device_tree_evidence(components["devicetree.dtb"])
    kernel, _kernel_payload = _validate_uboot(
        components["uImage"],
        expected_type=2,
        expected_compression=0,
        label="uImage",
    )
    if (
        kernel["name"] != "Linux-4.6.0-xilinx-g03c746f7"
        or kernel["load_address"] != "0x00008000"
        or kernel["entry_address"] != "0x00008000"
        or kernel["payload_size_bytes"] != 4_057_256
        or kernel["payload_sha256"]
        != "1c32a4627aabb901ed5b49e1021bc439c606b0fb444cfc74034c21cf61cda7c5"
    ):
        raise S21eXpHydroEvidenceError("exact held kernel identity drift")
    kernel_slot = int(_EXPECTED_ENV["kernel_size"], 16)
    dtb_slot = int(_EXPECTED_ENV["devicetree_size"], 16)
    if len(components["uImage"]) > kernel_slot or len(components["devicetree.dtb"]) > dtb_slot:
        raise S21eXpHydroEvidenceError("kernel/DTB exceeds held U-Boot read allocation")
    kernel["component_size_bytes"] = len(components["uImage"])
    kernel["component_sha256"] = _sha256(components["uImage"])
    kernel["nand_read_allocation_bytes"] = kernel_slot
    kernel["fits_nand_read_allocation"] = True
    kernel["dcent_kernel_compatibility_authorized"] = False

    miner_rootfs, _miner_reader, miner_files = _ramdisk_evidence(
        "minerfs.image.gz",
        components["minerfs.image.gz"],
        _ROOTFS_PINS["miner"],
    )
    update_rootfs, _update_reader, update_files = _ramdisk_evidence(
        "update.image.gz",
        components["update.image.gz"],
        _ROOTFS_PINS["update"],
    )
    subtype = miner_files["/etc/subtype"].decode("ascii").strip()
    topol = miner_files["/etc/topol.conf"].decode("ascii")
    selectors = sorted(set(re.findall(r'"machine"\s*:\s*"([^"]+)"', topol)))
    if subtype != "zynq7007_HHB70XXX" or selectors != [
        "H1HB70601",
        "H6HB70501",
        "H6HB70601",
        "H6HB70602",
    ]:
        raise S21eXpHydroEvidenceError("shared miner-root topology evidence drift")
    bmminer = miner_files["/usr/bin/bmminer"]
    for selector, marketing_name in _LEGACY_BMMINER_MODEL_MAP.items():
        if bmminer.count(selector.encode("ascii")) != 1:
            raise S21eXpHydroEvidenceError(f"exact bmminer selector inventory drift for {selector}")
        if bmminer.count(marketing_name.encode("ascii")) != 1:
            raise S21eXpHydroEvidenceError(
                f"exact bmminer marketing-name inventory drift for {selector}"
            )
    miner_rootfs["configuration_observations"] = {
        "subtype": subtype,
        "topol_machine_selectors": selectors,
        "stock_bmminer_model_map": _LEGACY_BMMINER_MODEL_MAP,
        "exact_s21e_xp_hydro_selector": "H6HB70602",
        "exact_s21e_xp_hydro_selector_present": True,
        "selector_source": "nine-byte per-chain EEPROM board_name",
        "selector_consensus": "stock compares all present chain board names",
        "topology_scope": "shared-catalog-with-board-bound-selector",
        "physical_chain_eeprom_observation_present": False,
        "offline_board_tuple_classifier_available": True,
        "chain_chip_voltage_sensor_fan_identity_authorized": False,
    }

    signed_btm = _signed_miner_btm(components["miner.btm.tar.gz"])
    writer = _writer_evidence(
        update_files["/etc/init.d/Update.sh"],
        update_files["/etc/bitmain.pub"],
    )
    component_records = [
        {
            "index": descriptor.index,
            "type_id": descriptor.type_id,
            "name": descriptor.name,
            "size_bytes": descriptor.size,
            "sha256": profile.expected_component_sha256[descriptor.index],
            "component_signature_state": "verified",
        }
        for descriptor in snapshot_header.files
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "held_s21e_xp_hydro_boot_rootfs_evidence",
        "source": {
            "board_target": BOARD_TARGET,
            "model_claim": profile.model,
            "model_claim_source": "exact held-media profile and filename",
            "path": profile.relative_path,
            "size_bytes": profile.size_bytes,
            "sha256": profile.sha256,
            "firmware_version": profile.expected_firmware_version,
            "miner_type_header_hash": _hex(profile.expected_miner_type_hash, 16),
            "content_bitmap": _hex(profile.expected_content_bitmap, 4),
            "marketing_model_runtime_identity_authorized": False,
        },
        "bmu_integrity": {
            "parser": "dcent_toolbox.bmu.parser.parse_single_bmu",
            "verifier": "dcent_toolbox.bmu.verify.verify_bmu",
            "overall_state": report.overall_status(),
            "root_key_id": single.root_key_id,
            "miner_pem_signature_state": "verified",
            "component_signature_state": "all-verified",
            "master_signature_state": "verified",
            "components": component_records,
        },
        "boot": {
            "boot_bin": {
                "size_bytes": len(components["BOOT.bin"]),
                "sha256": _sha256(components["BOOT.bin"]),
                **zynq,
            },
            "environment": environment,
        },
        "device_tree": {
            "size_bytes": len(components["devicetree.dtb"]),
            "sha256": _sha256(components["devicetree.dtb"]),
            "uboot_read_allocation_bytes": dtb_slot,
            "fits_uboot_read_allocation": True,
            **dtb,
        },
        "kernel": kernel,
        "rootfs": {
            "miner": miner_rootfs,
            "update": update_rootfs,
            "filesystem_materialization": "none",
        },
        "signed_miner_btm": signed_btm,
        "vendor_writer_observation": writer,
        "blockers": (
            "no physical three-chain EEPROM board-name capture is held for this unit",
            "the exact selector mapping and catalog row do not prove a control-board PCB revision",
            "no DCENT kernel/DTB/ramdisk/runtime or NAND writer contract is proven",
            "no cold boot, rollback, readback, power-loss, thermal, PSU, PIC, fan, sensor, or ASIC behavior is witnessed",
        ),
        "proof_scope": {
            "classification": "offline-exact-held-vendor-evidence-only",
            "analysis_authorized": True,
            "boarddesc_authority": False,
            "component_materializer_provided": False,
            "device_contact": "none",
            "execution_state": "not_started",
            "filesystem_mutation": False,
            "install_authority": False,
            "network_contact": "none",
            "operator_boot_authority": False,
            "output_file_writer_provided": False,
            "payload_substitution_authority": False,
            "recovery_authority": False,
            "vendor_writer_executed": False,
            "writer_authority": False,
        },
    }


def render_held_s21e_xp_hydro_boot_rootfs(
    workspace_root: Union[str, os.PathLike],
) -> str:
    result = analyze_held_s21e_xp_hydro_boot_rootfs(workspace_root)
    return json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit read-only exact held S21e XP Hydro boot/rootfs evidence."
    )
    parser.add_argument("workspace_root", type=Path)
    args = parser.parse_args(argv)
    try:
        rendered = render_held_s21e_xp_hydro_boot_rootfs(args.workspace_root)
    except S21eXpHydroEvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
