# SPDX-License-Identifier: GPL-3.0-only
"""Structural ELF64 fixture for the offline package tests. It is never run."""
import struct
from dcent_toolbox.core import signed_runtime_image as runtime


def structural_aarch64():
    # ELF64 shape and immutable identity section only. All other bytes synthetic.
    raw = bytearray(1024)
    raw[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2, 183, 1, 0x10000, 64, 768,
                     0, 64, 56, 1, 64, 3, 1)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x10000, 0x10000, 512, 512, 4096)
    names = b"\0.shstrtab\0.dcent.runtime\0"
    raw[128:128 + len(names)] = names
    struct.pack_into("<IIQQQQIIQQ", raw, 832, 1, 3, 0, 0, 128, len(names), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 896, 11, 1, 2, 0x10100, 256, 196, 0, 0, 1, 0)
    raw[256:452] = runtime.BUILD_PROFILE + bytes((1, 0, 6, 0)) + bytes(range(32)) + b"0.11.0".ljust(128,b"\0")
    return bytes(raw)
