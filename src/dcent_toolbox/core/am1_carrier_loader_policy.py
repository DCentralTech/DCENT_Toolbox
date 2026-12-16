# SPDX-License-Identifier: GPL-3.0-only
"""Carrier-specific AM1 Zynq FPGA loader policy (RG-14 disposition helper).

Classic S9/S9i/S9j use wrapped Xilinx `.bit` bitstreams loaded with `fpga loadb`.
C43 (S9SE/S9k) and BM1391 (S15/T15) verify a SHA-256-pinned FIT container, extract
the raw bitstream payload, verify exact byte length, and load with `fpga load`.
Unclassified carriers (including T9+) fail closed without inheriting another carrier.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from types import MappingProxyType


@dataclass(frozen=True)
class CarrierLoaderSpec:
    board_target: str
    loader_class: str  # "wrapped-loadb" | "raw-fit-load"
    fpga_command: str  # "fpga loadb" | "fpga load"
    itb_filename: str | None
    fit_image_node: str | None
    expected_bitstream_size: int | None
    expected_bootm: str


CLASSIC_WRAPPED_SIZE = 0x1FCC12
C43_RAW_SIZE = 2083740
BM1391_RAW_SIZE = 2083740

CARRIER_SPECS: MappingProxyType[str, CarrierLoaderSpec] = MappingProxyType({
    "am1-s9": CarrierLoaderSpec(
        board_target="am1-s9",
        loader_class="wrapped-loadb",
        fpga_command="fpga loadb",
        itb_filename=None,
        fit_image_node=None,
        expected_bitstream_size=CLASSIC_WRAPPED_SIZE,
        expected_bootm="bootm 0x2000000 0x4000000 0x3000000",
    ),
    "am1-s9i": CarrierLoaderSpec(
        board_target="am1-s9i",
        loader_class="wrapped-loadb",
        fpga_command="fpga loadb",
        itb_filename=None,
        fit_image_node=None,
        expected_bitstream_size=CLASSIC_WRAPPED_SIZE,
        expected_bootm="bootm 0x2000000 0x4000000 0x3000000",
    ),
    "am1-s9j": CarrierLoaderSpec(
        board_target="am1-s9j",
        loader_class="wrapped-loadb",
        fpga_command="fpga loadb",
        itb_filename=None,
        fit_image_node=None,
        expected_bitstream_size=CLASSIC_WRAPPED_SIZE,
        expected_bootm="bootm 0x2000000 0x4000000 0x3000000",
    ),
    "am1-s9se": CarrierLoaderSpec(
        board_target="am1-s9se",
        loader_class="raw-fit-load",
        fpga_command="fpga load",
        itb_filename="c43-fabric.itb",
        fit_image_node="/images/c43-raw/hash-1",
        expected_bitstream_size=C43_RAW_SIZE,
        expected_bootm="bootm 0x02000000 - 0x03000000",
    ),
    "am1-s9k": CarrierLoaderSpec(
        board_target="am1-s9k",
        loader_class="raw-fit-load",
        fpga_command="fpga load",
        itb_filename="c43-fabric.itb",
        fit_image_node="/images/c43-raw/hash-1",
        expected_bitstream_size=C43_RAW_SIZE,
        expected_bootm="bootm 0x02000000 - 0x03000000",
    ),
    "am1-s15": CarrierLoaderSpec(
        board_target="am1-s15",
        loader_class="raw-fit-load",
        fpga_command="fpga load",
        itb_filename="bm1391-fabric.itb",
        fit_image_node="/images/bm1391-raw/hash-1",
        expected_bitstream_size=BM1391_RAW_SIZE,
        expected_bootm="bootm 0x02000000 - 0x03000000",
    ),
    "am1-t15": CarrierLoaderSpec(
        board_target="am1-t15",
        loader_class="raw-fit-load",
        fpga_command="fpga load",
        itb_filename="bm1391-fabric.itb",
        fit_image_node="/images/bm1391-raw/hash-1",
        expected_bitstream_size=BM1391_RAW_SIZE,
        expected_bootm="bootm 0x02000000 - 0x03000000",
    ),
})


def lookup_carrier_spec(board_target: str) -> CarrierLoaderSpec:
    spec = CARRIER_SPECS.get(board_target)
    if spec is None:
        raise ValueError(
            f"unclassified AM1 carrier '{board_target}' has no qualified native loader policy"
        )
    return spec


def parse_uenv_fields(uenv_text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in uenv_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        fields[key.strip()] = val.strip()
    return fields


def validate_wrapped_bitstream_header(bitstream: bytes, *, expected_sha256: str | None = None) -> None:
    if len(bitstream) != CLASSIC_WRAPPED_SIZE:
        raise ValueError(
            f"wrapped classic bitstream size {len(bitstream)} != expected {CLASSIC_WRAPPED_SIZE}"
        )
    if bitstream[:4] != bytes.fromhex("00090ff0"):
        raise ValueError("wrapped classic bitstream missing Xilinx .bit 0x00090ff0 header")
    declared_len = struct.unpack_from(">I", bitstream, 114)[0]
    if declared_len != len(bitstream) - 118:
        raise ValueError("wrapped classic bitstream internal payload length mismatch")
    if expected_sha256 is not None:
        actual = hashlib.sha256(bitstream).hexdigest()
        if actual != expected_sha256:
            raise ValueError(f"wrapped classic bitstream sha256 {actual} != {expected_sha256}")


def validate_uenv_for_carrier(
    board_target: str,
    fields: dict[str, str],
    *,
    expected_bitstream_size: int | None = None,
) -> CarrierLoaderSpec:
    spec = lookup_carrier_spec(board_target)
    uenvcmd = fields.get("uenvcmd", "")
    if not uenvcmd:
        raise ValueError(f"{board_target}: missing uenvcmd")

    if spec.loader_class == "wrapped-loadb":
        fpgacmd = fields.get("fpgacmd", "")
        if "fpga load " in fpgacmd:
            raise ValueError(f"{board_target}: raw 'fpga load' refused on wrapped classic bitstream; require 'fpga loadb'")
        if fpgacmd.split(" && ") != [
            f"fatload mmc 0 0x2000000 system.bit 0x{CLASSIC_WRAPPED_SIZE:X}",
            f"fpga loadb 0 0x2000000 0x{CLASSIC_WRAPPED_SIZE:X}",
        ]:
            raise ValueError(f"{board_target}: classic fpgacmd must use wrapped fatload + fpga loadb")
        steps = uenvcmd.split(" && ")
        if steps[:2] != ["dcache off", "run fpgacmd"] or steps[-1] != spec.expected_bootm:
            raise ValueError(f"{board_target}: classic uenvcmd missing dcache off / fpgacmd / bootm sequence")
        return spec

    # raw-fit-load (C43 / BM1391)
    load_cmd = fields.get("dcent_fpga_load", "")
    hash_pin = fields.get("dcent_fpga_hash_pin", "")
    if not load_cmd or not hash_pin:
        raise ValueError(f"{board_target}: raw-FIT carrier requires dcent_fpga_load and dcent_fpga_hash_pin")
    if "fpga loadb" in load_cmd:
        raise ValueError(f"{board_target}: 'fpga loadb' refused on raw-FIT payload; require verified 'fpga load'")
    size_pin = expected_bitstream_size if expected_bitstream_size is not None else spec.expected_bitstream_size
    required_fragments = (
        "setenv verify yes",
        f"load mmc 0 0x00800000 {spec.itb_filename}",
        f"fdt get value dcent_hash_algo {spec.fit_image_node} algo",
        "test x${dcent_hash_algo} = xsha256",
        f"fdt get size dcent_hash_size {spec.fit_image_node} value",
        "itest ${dcent_hash_size} == 0x20",
        "run dcent_fpga_hash_pin && cmp.b ${dcent_hash_addr} 0x007f0000 0x20",
        f"itest ${{filesize}} == 0x{size_pin:x}",
        "fpga load 0 0x01200000 ${filesize}",
    )
    for fragment in required_fragments:
        if fragment not in load_cmd:
            raise ValueError(f"{board_target}: raw-FIT dcent_fpga_load missing required check: {fragment}")
    if spec.expected_bootm not in uenvcmd:
        raise ValueError(f"{board_target}: raw-FIT uenvcmd must use no-ramdisk bootm ({spec.expected_bootm})")
    if "run dcent_fpga_load" not in uenvcmd:
        raise ValueError(f"{board_target}: raw-FIT uenvcmd must invoke dcent_fpga_load")
    return spec
