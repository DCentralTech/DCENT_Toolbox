# SPDX-License-Identifier: GPL-3.0-only
"""Shared BBCtrl regular-file SD authoring primitives."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import subprocess

MIB = 1024 * 1024
P1_START = 1
P2_START = 128 * MIB // 512
MIN_IMAGE_MIB = 1024


def file_sha(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as source:
        for data in iter(lambda: source.read(MIB), b""):
            result.update(data)
    return result.hexdigest()


def uenv(console: str) -> bytes:
    if console != "ttyS0":
        raise ValueError("unsupported console dialect")
    # Imported by the exact original resident-U-Boot profile on first recovery
    # boot. A committed DCENT selector also loads the same files directly.
    text = ("bootenv=uEnv.txt\n"
            "uenvcmd=setenv bootargs console=" + console + ",115200n8 root=/dev/ram0 rw rdinit=/init panic=0; "
            "mmc dev 0 && mmc rescan && "
            "fatload mmc 0:1 0x80200000 dcent-recovery/uImage && "
            "fatload mmc 0:1 0x84000000 dcent-recovery/devicetree.dtb && "
            "fatload mmc 0:1 0x85000000 dcent-recovery/uramdisk.image.gz && "
            "bootm 0x80200000 0x85000000 0x84000000\n")
    return text.encode("ascii")


def mbr(image_mib: int) -> bytes:
    if type(image_mib) is not int or not MIN_IMAGE_MIB <= image_mib <= 8192:
        raise ValueError("recovery card must be 1024..8192 MiB")
    sectors = image_mib*MIB//512
    result = bytearray(512)
    for index, (status, kind, first, count) in enumerate((
        (0x80, 0x0C, P1_START, P2_START-P1_START),
        (0, 0x83, P2_START, sectors-P2_START),
    )):
        # The held BB resident-loader convention uses active p1 at LBA 1 and
        # FAT16 with type 0x0c. No MLO or alternate U-Boot is placed on the card.
        result[446+index*16:462+index*16] = struct.pack("<B3sB3sII", status,
            b"\xfe\xff\xff", kind, b"\xfe\xff\xff", first, count)
    result[510:512] = b"\x55\xaa"
    return bytes(result)


# The session-22 ext4 determinism law (SD-ADV-M1; ADVERSARIAL-S22 S22-3):
# e2fsprogs >=1.47 gives SOURCE_DATE_EPOCH precedence over
# E2FSPROGS_FAKE_TIME while Buildroot recipes export SOURCE_DATE_EPOCH into
# their environments — so the mke2fs call pins BOTH names to one epoch (the
# release_native_sd.py contract), and the pin is passed at the call site so
# it overrides anything inherited from os.environ, never the reverse. The
# law's other half rides the mke2fs argv: the directory hash seed is bound
# to the capsule-derived identity (-E hash_seed=…) — see the call site.
EPOCH_PIN_ENV = {"E2FSPROGS_FAKE_TIME": "1700000000",
                 "SOURCE_DATE_EPOCH": "1700000000"}


def run(argv: list[str], *, cwd: Path, env_extra: dict[str, str] | None = None) -> str:
    env = dict(os.environ, LC_ALL="C")
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False, env=env)
    if result.returncode:
        raise ValueError(f"filesystem tool failed ({result.returncode}): {argv[0]}\n{result.stdout}")
    return result.stdout


def copy_sparse(source: Path, destination, offset: int) -> None:
    with source.open("rb") as handle:
        while True:
            data = handle.read(MIB)
            if not data:
                return
            if data.strip(b"\0"):
                destination.seek(offset)
                destination.write(data)
            offset += len(data)
