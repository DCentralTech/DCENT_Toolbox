# SPDX-License-Identifier: GPL-3.0-only
"""Separate signed load/identity profile for the source-built BBCtrl recovery."""
from __future__ import annotations

import hashlib
import lzma
import struct
import zlib

SCHEMA = "dcentos.am3-bb-legacy-nvdata-boot/v2"
LOAD_PROFILE = "am335x-zimage32-fdt64-initrd80/v1"
RECOVERY_PROFILE = "bbctrl-s19j-20210622-ram-recovery/v1"
RECOVERY_MODEL = "DCENT BBCtrl S19j NAND RAM recovery"
RECOVERY_COMPATIBLE = ["ti,am335x-bone", "ti,am33xx"]
RECOVERY_KERNEL_SHA256 = "643ef2d09babaeff63f263029874334aef514da7b5a53e6f94ec0c1f54afad42"
RECOVERY_DTB_SHA256 = "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d"
IMAGE_LIMIT = 32*1024*1024
ADDRESSES = (0x80200000, 0x84000000, 0x85000000)


def kernel_envelope(kernel: bytes) -> dict:
    """Decode the actual embedded Image under a bounded modern envelope.

    The actual producer uses CONFIG_KERNEL_LZMA=y, a zImage, and a legacy
    comp=none wrapper. A header assertion or caller-supplied Image size alone
    is insufficient. The compression stream must terminate within the bound.
    Gzip additionally authenticates its inner CRC. LZMA integrity comes from
    the outer uImage data CRC and the release-signed complete kernel digest.
    """
    if not 112 <= len(kernel) <= 8*1024*1024:
        raise ValueError("bounded modern legacy zImage required")
    magic, hcrc, _time, length, load, entry, dcrc, os_id, arch, kind, comp, _name = struct.unpack(
        ">7I4B32s", kernel[:64])
    header = kernel[:4]+bytes(4)+kernel[8:64]
    payload = kernel[64:]
    if (magic != 0x27051956 or zlib.crc32(header) != hcrc or length != len(payload) or
            zlib.crc32(payload) != dcrc or (load, entry, os_id, arch, kind, comp) !=
            (0x80008000, 0x80008000, 5, 2, 2, 0) or
            struct.unpack_from("<I", payload, 36)[0] != 0x016f2818):
        raise ValueError("modern zImage wrapper/header profile differs")
    start, end = struct.unpack_from("<II", payload, 40)
    if end <= start or end-start > len(payload):
        raise ValueError("modern zImage physical span differs")
    candidates, found = 0, []
    # The LZMA-alone header is the exact 64MiB-dictionary producer format.
    for compression, magic in (("gzip", b"\x1f\x8b\x08"),
                               ("lzma", b"\x5d\x00\x00\x00\x04"+b"\xff"*8)):
        cursor = 0
        while True:
            offset = payload.find(magic, cursor)
            if offset < 0:
                break
            candidates += 1
            if candidates > 64:
                raise ValueError("ambiguous modern kernel compression stream")
            cursor = offset+len(magic)
            decoder = (zlib.decompressobj(16+zlib.MAX_WBITS) if compression == "gzip" else
                       lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=80*1024*1024))
            compressed, length, digest = payload[offset:], 0, hashlib.sha256()
            try:
                while not decoder.eof:
                    chunk = decoder.decompress(compressed, 1024*1024)
                    length += len(chunk)
                    if length > IMAGE_LIMIT:
                        raise ValueError("modern uncompressed Image exceeds 32 MiB")
                    digest.update(chunk)
                    compressed = decoder.unconsumed_tail if compression == "gzip" else b""
                    if not decoder.eof and not chunk and not compressed:
                        break
            except (zlib.error, lzma.LZMAError):
                continue
            if decoder.eof and length:
                found.append({"uncompressed_image_bytes": length, "compression_offset": offset,
                              "compression": compression, "uncompressed_image_sha256": digest.hexdigest()})
    if len(found) != 1:
        raise ValueError("one complete bounded embedded compressed Image required")
    return found[0]


def recovery_identity(plan: dict) -> tuple[str, list[str]]:
    if plan.get("schema") == SCHEMA:
        if plan.get("load_profile") != LOAD_PROFILE or plan.get("recovery_profile") != RECOVERY_PROFILE:
            raise ValueError("exact modern load and distinct recovery profiles required")
        return RECOVERY_MODEL, RECOVERY_COMPATIBLE
    return plan["model"], plan["compatible"]


def validate_recovery_pins(plan: dict) -> None:
    if plan.get("schema") != SCHEMA:
        return
    recovery_identity(plan)
    pins = plan["sd_recovery_files"]
    if (pins.get("dcent-recovery/uImage") != RECOVERY_KERNEL_SHA256 or
            pins.get("dcent-recovery/devicetree.dtb") != RECOVERY_DTB_SHA256):
        raise ValueError("modern recovery kernel/DTB differ from the built source profile")
