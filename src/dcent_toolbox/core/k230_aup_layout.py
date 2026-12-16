# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Compare held Avalon 15x OTA targets with their packaged Linux DTBs."""

from __future__ import annotations

import hashlib

from dcent_toolbox.core.flattened_device_tree import FdtDocument, FdtFormatError, parse_fdt
from dcent_toolbox.core.k230_aup import K230Aup, K230AupError
from dcent_toolbox.core.k230_secure_image import (
    K230_DATA_OFFSET,
    K230_ENC_HASH,
    K230SecureImageError,
    parse_k230_secure_image,
    parse_legacy_multi_components,
)

_EXACT_PACKAGES = {
    ("15x", "KM1v2_X3_AC_LT"): (
        27_332_320,
        "bb00ad3753fd1060177f09cfa63eb0a60d7361ca9f5b061908aca15dd0fa77bb",
    ),
    ("15xHY", "KM1v1_X4_HY"): (
        27_332_192,
        "81089489fe66145744a87aad613aca4e9021e462c6ab796547a0c344fc7973b7",
    ),
}
MAX_LAYOUT_PACKAGE_BYTES = max(size for size, _ in _EXACT_PACKAGES.values())

_ITEMS = ("uboot", "uboot_env", "rtt", "linux", "rootfs", "app")
_PARTITIONS = (
    "uboot_spl_a", "uboot_spl_b",
    *(f"{name}_{slot}" for name in _ITEMS for slot in ("a", "b")),
    "data", "all_flash",
)
_PARTITION_NODE = "/soc/spi@91584000/spi-flash@0/partitions"


def _linux_dtb(linux: bytes) -> bytes:
    if len(linux) < K230_DATA_OFFSET:
        raise K230AupError("truncated K230 Linux envelope")
    image = parse_k230_secure_image(linux)
    image.verify()
    header = image.uimage
    if image.enc_type != K230_ENC_HASH or header is None:
        raise K230AupError("expected a SHA-256 K230 Linux multi-image")
    payload_end = K230_DATA_OFFSET + image.data_len
    if len(linux) - payload_end >= 128 or any(linux[payload_end:]):
        raise K230AupError("unexpected padding after the K230 Linux payload")
    fields = (header.name, header.os, header.architecture, header.image_type, header.compression)
    if fields != ("linux", 5, 26, 4, 1):
        raise K230AupError("expected a Linux RISC-V legacy multi-image")
    end = header.data_offset + header.data_size
    if end != image.data_len:
        raise K230AupError("extra bytes inside the K230 Linux payload")
    components = parse_legacy_multi_components(image.payload[header.data_offset : end])
    if len(components) != 3:
        raise K230AupError("expected kernel, ramdisk and DTB components")
    return components[2]


def _nand_partitions(dtb: FdtDocument) -> dict[str, tuple[int, int]]:
    if dtb.string_list(_PARTITION_NODE, "compatible") != ("fixed-partitions",):
        raise K230AupError("expected fixed partitions in the Linux NAND device tree")
    if any(dtb.u32_cells(_PARTITION_NODE, key) != (1,) for key in ("#address-cells", "#size-cells")):
        raise K230AupError("expected one address and size cell per Linux NAND partition")

    partitions = {}
    prefix = _PARTITION_NODE + "/"
    for node in dtb.nodes:
        if not node.path.startswith(prefix) or "/" in node.path[len(prefix) :]:
            continue
        label = dtb.ascii_string(node.path, "label")
        cells = dtb.u32_cells(node.path, "reg")
        if label in partitions or len(cells) != 2 or cells[1] == 0:
            raise K230AupError(f"invalid Linux NAND partition {label!r}")
        partitions[label] = (cells[0], cells[1])

    if tuple(partitions) != _PARTITIONS:
        raise K230AupError("unexpected ordered Linux NAND partition labels")
    previous_end = 0
    for label in _PARTITIONS[:-1]:
        offset, size = partitions[label]
        if offset < previous_end:
            raise K230AupError(f"Linux NAND partition {label!r} overlaps its predecessor")
        previous_end = offset + size
    if partitions["all_flash"] != (0, previous_end):
        raise K230AupError("Linux all_flash range disagrees with the NAND partition extent")
    return partitions


def verify_aup_linux_layout(raw: bytes, package: K230Aup) -> dict[str, object]:
    """Report Linux partition evidence for either exact held Avalon 15x OTA."""
    profile = _EXACT_PACKAGES.get((package.product, package.hardware_tag))
    if not profile or (package.vendor, package.soc, package.software_tag) != ("canaan", "k230", "MM319"):
        raise K230AupError("Linux layout verification supports the held 15x and 15xHY OTA packages")
    expected_size, expected_sha256 = profile
    if len(raw) != expected_size or tuple(item.name for item in package.items) != _ITEMS:
        raise K230AupError("unexpected Avalon 15x OTA length or item set")
    linux = next(item for item in package.items if item.name == "linux")
    try:
        dtb = _linux_dtb(linux.payload(raw))
        partitions = _nand_partitions(parse_fdt(dtb))
    except (K230SecureImageError, FdtFormatError) as exc:
        raise K230AupError(f"invalid packaged Linux image: {exc}") from exc
    for item in package.items:
        for slot, region in (("a", item.nand_a), ("b", item.nand_b)):
            label = f"{item.name}_{slot}"
            if region != partitions[label]:
                raise K230AupError(f"AUP write range for {label} disagrees with the Linux device tree")
            if item.data_size > region[1]:
                raise K230AupError(f"AUP payload for {label} exceeds its Linux NAND partition")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise K230AupError("Avalon 15x OTA SHA-256 differs from the pinned archive")

    return {
        "dtb_sha256": hashlib.sha256(dtb).hexdigest(),
        "dtb_bytes": len(dtb),
        "nand_bytes": partitions["all_flash"][1],
        "matched_aup_windows": len(package.items) * 2,
        "partitions": [
            {"label": label, "nand_offset": f"0x{offset:08X}", "nand_size": size}
            for label, (offset, size) in partitions.items()
        ],
    }
