# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Structural evidence from published Braiins STM32MP15 eMMC packages."""

from __future__ import annotations

import hashlib
import io
import struct
import tarfile
from uuid import UUID

from dcent_toolbox.core.flattened_device_tree import FdtFormatError, parse_fdt


BRAIINS_BCB100_EMMC_SHA256 = (
    "a91b1795f52041b7ead140b8e83cd602a05cf2691627cb6e9018ae78a1d4d37b"
)
BRAIINS_BCB100_RELEASE = "2026-04-14-0-912d084c-26.04-plus"
BRAIINS_BCB100_RELEASE_PAGE = "https://downloads.braiins.com/braiins-os/"
_TARGET = "stm32mp15_ii1-emmc"
_VARIANTS = {
    "default": "braiins,stm32mp157c-ii1-am2",
    "p03_a12": "braiins,stm32mp157c-ii1-am2_p03_a12",
}
_ROLE_UUIDS = {
    UUID("05d0e189-53dc-1347-8d2b-500a4b7a3e38").bytes: "bl32",
    UUID("d6d0eea7-fcea-d54b-9782-9934f234b6e4").bytes: "bl33",
    UUID("5807e16a-8459-47be-8ed5-648e8dddab0e").bytes: "fw-config",
    UUID("08b8f1d9-c9cf-9349-a962-6fbc6b7265cc").bytes: "hw-config",
    UUID("26257c1a-dbc6-7f47-8d96-c4c4b0248021").bytes: "tos-fw-config",
}
_FIP_HEADER = struct.Struct("<IIQ")
_FIP_ENTRY = struct.Struct("<16sQQQ")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stm32_stage(raw: bytes) -> dict:
    if len(raw) <= 256 or raw[:4] != b"STM2":
        raise ValueError("missing STM32 first-stage image header")
    checksum, version, length, entry, _, load = struct.unpack_from("<6I", raw, 68)
    if version != 0x00010000 or length != len(raw) - 256:
        raise ValueError("STM32 first-stage version or length disagrees with its header")
    if sum(memoryview(raw)[256:]) & 0xFFFFFFFF != checksum:
        raise ValueError("STM32 first-stage payload checksum mismatch")
    return {
        "header_version": "1.0",
        "payload_size": length,
        "payload_checksum": f"0x{checksum:08x}",
        "entry_address": f"0x{entry:08x}",
        "load_address": f"0x{load:08x}",
    }


def _fip(raw: bytes, compatible: str, mmc_aliases: tuple[str, ...] = ("mmc0", "mmc1")) -> dict:
    first_entry = _FIP_HEADER.size
    terminator = first_entry + len(_ROLE_UUIDS) * _FIP_ENTRY.size
    table_end = terminator + _FIP_ENTRY.size
    if len(raw) < table_end or _FIP_HEADER.unpack_from(raw)[0] != 0xAA640001:
        raise ValueError("missing TF-A firmware image package header")
    if _FIP_ENTRY.unpack_from(raw, terminator) != (bytes(16), len(raw), 0, 0):
        raise ValueError("invalid TF-A firmware image package terminator")

    entries = {}
    spans = []
    for position in range(first_entry, terminator, _FIP_ENTRY.size):
        identifier, offset, size, _ = _FIP_ENTRY.unpack_from(raw, position)
        role = _ROLE_UUIDS.get(identifier)
        if not role or role in entries or not (table_end <= offset < offset + size <= len(raw)):
            raise ValueError("unexpected TF-A firmware image package role or extent")
        spans.append((offset, offset + size))
        payload = raw[offset:offset + size]
        item = {"offset": offset, "size": size, "sha256": _sha256(payload)}
        if role.endswith("-config"):
            tree = parse_fdt(payload)
            if tree.header.total_size != size:
                raise ValueError(f"{role} device tree does not cover its whole FIP extent")
            if role != "fw-config":
                compatibility = tree.string_list("/", "compatible")
                if compatibility != (compatible, "st,stm32mp157"):
                    raise ValueError(f"{role} device tree disagrees with the board revision")
                item.update(
                    compatible=compatibility,
                    model=tree.ascii_string("/", "model"),
                    declared_ddr_reg=tree.u32_cells("/memory@c0000000", "reg"),
                )
            if role == "hw-config":
                controllers = {}
                for alias in mmc_aliases:
                    path = tree.ascii_string("/aliases", alias)
                    controllers[alias] = {
                        "node": path,
                        "bus_width": tree.u32_cells(path, "bus-width")[0],
                        "non_removable": tree.require_node(path).property("non-removable") is not None,
                    }
                item["declared_mmc_aliases"] = controllers
        entries[role] = item

    ordered = sorted(spans)
    if any(end > next_start for (_, end), (next_start, _) in zip(ordered, ordered[1:])):
        raise ValueError("TF-A firmware image package payloads overlap")
    return entries


def inspect_stm32mp15_emmc(
    raw: bytes, *, sha256: str, release: str, target: str, product: str,
    role_prefix: str, variants: dict[str, str], version_json: bool,
    mmc_aliases: tuple[str, ...] = ("mmc0", "mmc1"),
) -> tuple[dict, dict[str, bytes]]:
    """Read the exact regular members from one pinned vendor snapshot."""

    digest = _sha256(raw)
    if digest != sha256:
        raise ValueError(f"package SHA-256 does not match the published Braiins {product} eMMC SHA-256")
    directory = f"sysupgrade-{target}"
    filenames = {"COMMAND", "CONTROL", "rootfs.img"}
    if version_json:
        filenames.add("version.json")
    for variant in variants:
        filenames.update((f"fip_{role_prefix}_{variant}.bin", f"tf-a_{role_prefix}_{variant}.stm32"))

    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            files = {}
            for entry in archive:
                if entry.isdir() and entry.name == directory:
                    continue
                name = entry.name.removeprefix(directory + "/")
                if name == entry.name or name not in filenames or name in files or not entry.isfile():
                    raise ValueError(f"unexpected {product} eMMC tar member: {entry.name!r}")
                content = raw[entry.offset_data : entry.offset_data + entry.size]
                if len(content) != entry.size:
                    raise ValueError(f"incomplete {product} eMMC tar member: {entry.name!r}")
                files[name] = content
    except tarfile.TarError as exc:
        raise ValueError(f"published {product} eMMC tar could not be read") from exc

    if files.keys() != filenames or files["CONTROL"] != f"BOARD={target}\n".encode("ascii"):
        raise ValueError(f"{product} eMMC tar role set or CONTROL target disagrees with its release")
    rootfs = files["rootfs.img"]
    if len(rootfs) < 96 or rootfs[:4] != b"hsqs":
        raise ValueError(f"{product} eMMC rootfs lacks a SquashFS superblock")
    major, minor = struct.unpack_from("<HH", rootfs, 28)
    bytes_used = struct.unpack_from("<Q", rootfs, 40)[0]
    if (major, minor) != (4, 0) or bytes_used != len(rootfs):
        raise ValueError(f"{product} eMMC SquashFS version or extent disagrees with its member")

    revisions = {}
    for variant, compatible in variants.items():
        first_stage = f"tf-a_{role_prefix}_{variant}.stm32"
        fip = f"fip_{role_prefix}_{variant}.bin"
        try:
            revisions[variant] = {
                "first_stage_member": first_stage,
                "first_stage": _stm32_stage(files[first_stage]),
                "fip_member": fip,
                "fip_entries": _fip(files[fip], compatible, mmc_aliases),
            }
        except FdtFormatError as exc:
            raise ValueError(f"{product} {variant} FIP device tree is invalid: {exc}") from exc

    return {
        "release": release,
        "release_page": BRAIINS_BCB100_RELEASE_PAGE,
        "archive_sha256": digest,
        "archive_size": len(raw),
        "board_selector": target,
        "boot_medium": "emmc",
        "members": {
            name: {"size": len(data), "sha256": _sha256(data)}
            for name, data in files.items()
        },
        "revisions": revisions,
        "rootfs": {"format": "squashfs-4.0", "bytes_used": bytes_used},
        "archive_identity": "matched-published-sha256",
        "device_admission": "unverified",
    }, files


def analyze_braiins_bcb100_emmc(raw: bytes) -> dict:
    """Join the published BCB100 digest to the original component report."""
    report, _ = inspect_stm32mp15_emmc(
        raw, sha256=BRAIINS_BCB100_EMMC_SHA256, release=BRAIINS_BCB100_RELEASE,
        target=_TARGET, product="26.04 BCB100", role_prefix="am2", variants=_VARIANTS,
        version_json=True,
    )
    return report
