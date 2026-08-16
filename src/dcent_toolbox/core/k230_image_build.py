# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT K230 image assembly — model NAND maps + first DCENT ``.kdimg`` build.

This is the packaging half of the DCENT K230 image pipeline (roadmap M2):
a DCENT boot chain built from the public ``kendryte/k230_linux_sdk`` (see
dcentos-avalon/scripts/) produces the firmware blobs, and this
module lays them onto the device's real SPI-NAND map and wraps them in a
``.kdimg`` container the existing flash stack
(:mod:`dcent_toolbox.core.kdimg` +
:mod:`dcent_toolbox.core.k230_flasher`) already knows how to verify and
write.

Map evidence (Nano 3S, ``USB_UP.AUP`` build 2026-04-02 held in the firmware
archive; dual-slot ``nand_a``/``nand_b`` item records):

    spl        0x0000000 + 0x80000, 0x0080000 + 0x80000   (factory master
               image pair — the Udisk updater never rewrites these)
    uboot      0x0100000 + 0x200000, 0x0300000 + 0x200000
    uboot_env  0x0500000 + 0x80000,  0x0580000 + 0x80000
    rtt        0x0600000 + 0x400000 (both slots identical)
    linux      0x0A0000 + 0x800000 (both slots identical)
    rootfs     0x1200000 + 0x3000000 (UBI)
    app        0x4200000 + 0xC00000 (UBI)

``linux`` at 0x0A00000 matches the public SDK's
``LINUX_SYS_IN_SPI_NAND_OFF`` exactly; the public SDK's uboot/rtt offsets
differ, so a DCENT U-Boot for this board carries a patched
``board/canaan/common/k230_board_common.h`` before it is flashed (documented
in the roadmap M2 notes).

The factory-SPL pair at 0x0/0x80000 is the one region the stock updater
never touches — writing our own SPL there is exactly the BROM-enforcement
bench experiment (open item from ``K230_SECURE_IMAGE_RE.md`` §7): if the
BootROM accepts a plain (no vendor inner layer) SPL container, the whole
chain is ours; if not, the failure is confined to the first stage and the
stock pair can be restored from the held master image.

Erase semantics: UBI partitions (``rootfs``, ``app``) get
``erase_size = NAND_ERASE_BLOCK`` (any non-zero value makes the flasher
full-range erase the partition before writing — the vendor convention);
every other partition is written without a pre-erase, matching the vendor
updater's behaviour for raw firmware slots. No stock ``.kdimg`` is held, so
the erase flag is a documented bench-tunable: re-check it against the first
stock ``.kdimg`` we parse (roadmap M1 step 2).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Sequence, Tuple

from dcent_toolbox.core.kdimg import (
    KdimgBuildResult,
    KdimgError,
    KdimgPartSpec,
    build_kdimg,
)

# A NAND erase block on the K230 home line (128 KiB). Used as the erase_size
# marker for UBI partitions — the value itself only needs to be non-zero.
NAND_ERASE_BLOCK = 0x20000


class K230ImageBuildError(ValueError):
    """A DCENT K230 image could not be assembled from the given parts."""


@dataclass(frozen=True)
class K230NandSlot:
    """One physical write target on SPI-NAND."""

    offset: int
    size: int


@dataclass(frozen=True)
class K230ImagePart:
    """One logical firmware part, replicated to one or more NAND slots."""

    name: str
    slots: Tuple[K230NandSlot, ...]
    is_ubi: bool = False
    required: bool = True
    description: str = ""

    def erase_size(self) -> int:
        """Partition-entry erase flag (non-zero = full-range erase first)."""
        return NAND_ERASE_BLOCK if self.is_ubi else 0


# Evidence: nano3s-udisk-extract/USB_UP.AUP item records (nand_a/nand_b) for
# the updater-managed partitions; the 0x0/0x80000 SPL pair comes from the
# held heater_nano3_master_image.img (identical K230 containers at both
# offsets, never touched by the updater).
NANO3S_IMAGE_MAP: Tuple[K230ImagePart, ...] = (
    K230ImagePart(
        name="spl",
        slots=(
            K230NandSlot(0x0000000, 0x80000),
            K230NandSlot(0x0080000, 0x80000),
        ),
        description="BROM-loaded SPL (K230 container); factory pair, "
                    "updater-untouched — the BROM-enforcement test target.",
    ),
    K230ImagePart(
        name="uboot",
        slots=(
            K230NandSlot(0x0100000, 0x200000),
            K230NandSlot(0x0300000, 0x200000),
        ),
        description="Proper U-Boot (k230-gzip + mkimage + K230 container).",
    ),
    K230ImagePart(
        name="uboot_env",
        slots=(
            K230NandSlot(0x0500000, 0x80000),
            K230NandSlot(0x0580000, 0x80000),
        ),
        description="64 KiB mkenvimage blob; redundant copies.",
    ),
    K230ImagePart(
        name="rtt",
        slots=(K230NandSlot(0x0600000, 0x400000),),
        description="RT-Smart small-core image (K230 container). Optional "
                    "for first light; stock bytes may be reused verbatim.",
    ),
    K230ImagePart(
        name="linux",
        slots=(K230NandSlot(0x00A00000, 0x800000),),
        description="Linux (opensbi fw_payload, mkimage + K230 container).",
    ),
    K230ImagePart(
        name="rootfs",
        slots=(K230NandSlot(0x1200000, 0x3000000),),
        is_ubi=True,
        description="DCENT Buildroot rootfs, ubinize'd (UBI).",
    ),
    K230ImagePart(
        name="app",
        slots=(K230NandSlot(0x4200000, 0xC00000),),
        is_ubi=True,
        required=False,
        description="App/data partition (UBI); optional at first light.",
    ),
)

# Evidence: heater_nano3_master_image.img (the Canaan "Nano 3 Recovery
# Tool" 128 MiB raw-NAND master, held in the firmware archive). Boundary
# scan (2026-08-15): endian-swapped SPL pair at 0x0/0x80000; normal-form
# K230 containers at 0x100000/0x200000 (uboot, 317 KiB each) and
# 0x400000/0xC00000 (linux, 7.2 MiB each); UBI runs at 0x1400000-0x23E0000
# and 0x2C00000-0x3BC0000 (rootfs A/B), 0x4400000/0x5400000 (app A/B),
# 0x6400000 (data). A re-scan (2026-08-15, env wave) found the region the
# first scan called "the unassigned 0x300000-0x400000 gap" is the stock
# REDUNDANT ENV PAIR: both 0x300000 and 0x380000 carry a CRC-valid env_t
# blob (crc 0x2b2e95ab, flags=1, data len 0xfffb => CONFIG_ENV_SIZE
# 0x10000 with the 5-byte redundant header) — an EVB default environment
# (board=k230_evb, bootcmd=k230_boot auto auto_boot, Canaan dev TFTP
# leftovers). No rtt partition exists on this model. Partition sizes are
# boundary-inferred (structure-to-structure); the master carries no
# explicit records.
NANO3_IMAGE_MAP: Tuple[K230ImagePart, ...] = (
    K230ImagePart(
        name="spl",
        slots=(
            K230NandSlot(0x0000000, 0x80000),
            K230NandSlot(0x0080000, 0x80000),
        ),
        description="BROM-loaded SPL (endian-swapped K230 container); "
                    "factory pair from the recovery master.",
    ),
    K230ImagePart(
        name="uboot",
        slots=(
            K230NandSlot(0x0100000, 0x100000),
            K230NandSlot(0x0200000, 0x100000),
        ),
        description="Proper U-Boot pair (317 KiB containers in the master).",
    ),
    K230ImagePart(
        name="uboot_env",
        slots=(
            K230NandSlot(0x0300000, 0x80000),
            K230NandSlot(0x0380000, 0x80000),
        ),
        description="Redundant env pair, matching the stock master (CRC-"
                    "valid env_t blobs at both offsets); 64 KiB redundant-"
                    "format mkenvimage blob.",
    ),
    K230ImagePart(
        name="linux",
        slots=(
            K230NandSlot(0x0400000, 0x800000),
            K230NandSlot(0x0C00000, 0x800000),
        ),
        description="Linux pair (7.2 MiB containers in the master); no rtt "
                    "partition on this model.",
    ),
    K230ImagePart(
        name="rootfs",
        slots=(
            K230NandSlot(0x1400000, 0x1800000),
            K230NandSlot(0x2C00000, 0x1800000),
        ),
        is_ubi=True,
        description="Rootfs A/B (UBI, ~16 MiB used in the master).",
    ),
    K230ImagePart(
        name="app",
        slots=(
            K230NandSlot(0x4400000, 0x1000000),
            K230NandSlot(0x5400000, 0x1000000),
        ),
        is_ubi=True,
        required=False,
        description="App A/B (UBI); optional at first light.",
    ),
)

# Per-model image maps. Avalon Q (512 MiB NAND) and Mini 3 rows are added
# when their stock packages are parsed (roadmap M4); the industrial K230
# reference map (A15x OTA package, true A/B slots, rtt@0x600000/
# 0xA00000, linux@0xE00000/0x1600000, rootfs@0x1E00000/0x4E00000,
# app@0x7E00000/0x8C00000) is recorded in K230_DCENT_IMAGE_PIPELINE.md
# pending a Q-class stock artifact.
K230_IMAGE_MAPS: Dict[str, Tuple[K230ImagePart, ...]] = {
    "nano3s": NANO3S_IMAGE_MAP,
    "nano3": NANO3_IMAGE_MAP,
}


def image_map_for(model_key: str) -> Tuple[K230ImagePart, ...]:
    """The NAND image map for a K230 model key (from ``K230_MODELS``)."""
    try:
        return K230_IMAGE_MAPS[model_key]
    except KeyError:
        raise K230ImageBuildError(
            f"no DCENT image map for K230 model {model_key!r} "
            f"(choose from {sorted(K230_IMAGE_MAPS)})"
        ) from None


def required_parts(model_key: str) -> List[str]:
    """Logical part names the model's image cannot be built without."""
    return [p.name for p in image_map_for(model_key) if p.required]


def missing_parts(model_key: str, parts: Mapping[str, bytes]) -> List[str]:
    """Required part names absent from the given part mapping."""
    need = set(required_parts(model_key))
    return sorted(need - set(parts))


def _check_no_overlap(slots: Sequence[Tuple[int, int]]) -> None:
    ordered = sorted(slots)
    for (off_a, size_a), (off_b, _) in zip(ordered, ordered[1:]):
        if off_a + size_a > off_b:
            raise K230ImageBuildError(
                f"image map overlap: [{off_a:#x}, {off_a + size_a:#x}) "
                f"covers next slot at {off_b:#x}"
            )


def build_dcent_k230_kdimg(
    model_key: str,
    parts: Mapping[str, bytes],
    *,
    image_info: str = "DCENT image",
    board_info: str = "",
) -> KdimgBuildResult:
    """Assemble a DCENT ``.kdimg`` for a K230 model from firmware blobs.

    ``parts`` maps logical names (``spl``, ``uboot``, ``uboot_env``, ``rtt``,
    ``linux``, ``rootfs``, ``app``) to their on-disk bytes. Parts with
    multiple NAND slots (SPL pair, dual U-Boot, redundant env) are replicated
    byte-identically to every slot. The result round-trips through
    :class:`~dcent_toolbox.core.kdimg.KdImage`, so header CRC, table CRC and
    every payload SHA-256 are proven correct at build time.
    """
    nand_map = image_map_for(model_key)

    absent = missing_parts(model_key, parts)
    if absent:
        raise K230ImageBuildError(
            f"missing required parts for {model_key!r}: {', '.join(absent)}"
        )

    all_slots: List[Tuple[int, int]] = []
    specs: List[KdimgPartSpec] = []
    for part in nand_map:
        data = parts.get(part.name)
        if data is None:
            continue  # optional part omitted
        for i, slot in enumerate(part.slots, start=1):
            suffix = f"{part.name}_{i}" if len(part.slots) > 1 else part.name
            try:
                specs.append(
                    KdimgPartSpec(
                        name=suffix,
                        data=data,
                        nand_offset=slot.offset,
                        part_size=slot.size,
                        erase_size=part.erase_size(),
                    )
                )
            except KdimgError as exc:
                raise K230ImageBuildError(
                    f"part {part.name!r} does not fit its slot at "
                    f"{slot.offset:#x}: {exc}"
                ) from exc
            all_slots.append((slot.offset, slot.size))

    _check_no_overlap(all_slots)

    board = board_info or f"DCENT_OS {model_key}"
    return build_kdimg(
        specs,
        image_info=image_info,
        chip_info="k230",
        board_info=board,
    )
