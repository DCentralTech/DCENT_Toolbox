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
    linux      0x0A00000 + 0x800000 (both slots identical)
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
result proves execution only when UART or another early signal is captured;
silence can also mean wrong DDR or board initialization. The stock pair can
be restored from the held master image.

Erase semantics: UBI partitions (``rootfs``, ``app``) get
``erase_size = NAND_ERASE_BLOCK`` (any non-zero value makes the flasher
full-range erase the partition before writing — the vendor convention);
every other partition is written without a pre-erase, matching the vendor
updater's behaviour for raw firmware slots. No stock ``.kdimg`` is held, so
the erase flag is a documented bench-tunable: re-check it against the first
stock ``.kdimg`` we parse (roadmap M1 step 2).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from dcent_toolbox.core.k230_aup import K230AupError, parse_k230_aup
from dcent_toolbox.core.kdimg import (
    KdimgBuildResult,
    KdimgError,
    KdimgPartSpec,
    build_kdimg,
)

# A NAND erase block on the K230 home line (128 KiB). Used as the erase_size
# marker for UBI partitions — the value itself only needs to be non-zero.
NAND_ERASE_BLOCK = 0x20000

# Exact official Nano 3S updater donor held under
# research/firmware-archive/avalon-k230/stock/nano3s-udisk-extract/.
# This pins the only AUP source currently admitted for a stock-slot source;
# structurally similar packages are not interchangeable donor evidence.
NANO3S_STOCK_AUP_SIZE = 34_691_232
NANO3S_STOCK_AUP_SHA256 = "9c6d602d4cc756c2d27eeaa5807ee80bedac9de855bcd38dedd77ca770a9c9ed"
NANO3S_STOCK_AUP_PRODUCT = "Nano3s"
NANO3S_STOCK_AUP_HARDWARE_TAG = "N_MM1v1_X1"
NANO3S_STOCK_AUP_SOFTWARE_TAG = "MM319"
NANO3S_STOCK_AUP_ITEMS: Dict[str, Tuple[int, str]] = {
    "uboot": (
        0x54000,
        "5932e7f0deefcae116f4c510dae3672fe3d895b472f35529eff292d8c2748a82",
    ),
    "uboot_env": (
        0x10000,
        "96d1463b4b6003498c1840a3ff885835ae952b8092f20c5fecd9828ca939b468",
    ),
    "rtt": (
        0x127F20,
        "7378109b8a005f4ad14308b18a663be7e4bab1c880fb8c9fbcc52770260af710",
    ),
    "linux": (
        0x6A9180,
        "8e5f9357b6fbd3432c118f556c9d0ade6b402b47dff205b762909666bfc132ee",
    ),
    "rootfs": (
        0x1480000,
        "69ba50d162aaed3bc821eb219e45cf87e8cbc3dcc3b59efeb2de847732bdea30",
    ),
    "app": (
        0x460000,
        "7faab9f23bfda67c24efe6a8d898a586d01e48e11356783fd5c1ba25e1654c55",
    ),
}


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


@dataclass(frozen=True)
class StockSlotPayload:
    """Exact donor bytes for one named physical NAND slot."""

    name: str
    offset: int
    size: int
    data: bytes
    source_item: str


@dataclass(frozen=True)
class StockSlotSource:
    """Immutable physical-slot donor projection for one exact board profile.

    ``absent_slots`` makes missing evidence explicit.  The Nano 3S AUP source,
    for example, names the factory SPL pair as absent because Canaan's updater
    does not contain it.  Builders may skip such slots but may never replace
    them without donor bytes.
    """

    model_key: str
    source_kind: str
    source_size_bytes: int
    source_sha256: str
    slots: Tuple[StockSlotPayload, ...]
    absent_slots: Tuple[str, ...]
    trim_erased_tail: bool

    def payload_for(self, name: str) -> Optional[StockSlotPayload]:
        """Return the exact payload for ``name`` or ``None`` if evidenced absent."""
        return next((slot for slot in self.slots if slot.name == name), None)

    def slot_names(self) -> Tuple[str, ...]:
        return tuple(slot.name for slot in self.slots)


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


def _physical_slots(
    nand_map: Tuple[K230ImagePart, ...],
) -> Tuple[Tuple[K230ImagePart, str, K230NandSlot], ...]:
    rows: List[Tuple[K230ImagePart, str, K230NandSlot]] = []
    for part in nand_map:
        for index, slot in enumerate(part.slots, start=1):
            name = f"{part.name}_{index}" if len(part.slots) > 1 else part.name
            rows.append((part, name, slot))
    return tuple(rows)


def _validate_stock_slot_source(
    source: StockSlotSource,
    model_key: str,
    nand_map: Tuple[K230ImagePart, ...],
) -> StockSlotSource:
    if type(source) is not StockSlotSource:
        raise K230ImageBuildError("stock source must use the exact StockSlotSource type")
    if source.model_key != model_key:
        raise K230ImageBuildError(
            f"stock source model {source.model_key!r} does not match {model_key!r}"
        )
    if (
        type(source.source_kind) is not str
        or source.source_kind not in {"raw-nand-master", "k230-aup-pinned"}
        or type(source.source_size_bytes) is not int
        or source.source_size_bytes <= 0
        or type(source.source_sha256) is not str
        or len(source.source_sha256) != 64
        or any(character not in "0123456789abcdef" for character in source.source_sha256)
        or type(source.trim_erased_tail) is not bool
        or type(source.slots) is not tuple
        or type(source.absent_slots) is not tuple
    ):
        raise K230ImageBuildError("stock source metadata is malformed")

    physical_slots = _physical_slots(nand_map)
    expected = {name: slot for _part, name, slot in physical_slots}
    expected_logical = {name: part.name for part, name, _slot in physical_slots}
    if any(type(item) is not StockSlotPayload for item in source.slots):
        raise K230ImageBuildError("stock source slots must use exact typed payloads")
    names = source.slot_names()
    if len(names) != len(set(names)):
        raise K230ImageBuildError("stock source repeats a physical slot")
    if len(source.absent_slots) != len(set(source.absent_slots)):
        raise K230ImageBuildError("stock source repeats an absent physical slot")
    if set(names) & set(source.absent_slots):
        raise K230ImageBuildError("stock source marks one slot present and absent")
    if set(names) | set(source.absent_slots) != set(expected):
        raise K230ImageBuildError("stock source must account for every exact physical map slot")
    for item in source.slots:
        slot = expected[item.name]
        if (
            item.offset != slot.offset
            or item.size != slot.size
            or type(item.data) is not bytes
            or not item.data
            or len(item.data) > item.size
            or type(item.source_item) is not str
            or not item.source_item
        ):
            raise K230ImageBuildError(
                f"stock source payload {item.name!r} differs from its exact slot"
            )

    if source.source_kind == "raw-nand-master":
        covered_end = max(slot.offset + slot.size for slot in expected.values())
        if (
            source.source_size_bytes < covered_end
            or source.absent_slots
            or not source.trim_erased_tail
            or any(
                item.source_item != f"raw:{item.offset:#x}+{item.size:#x}"
                or len(item.data) != item.size
                for item in source.slots
            )
        ):
            raise K230ImageBuildError("raw NAND stock source provenance is malformed")
    else:
        if (
            model_key != "nano3s"
            or nand_map != NANO3S_IMAGE_MAP
            or source.source_size_bytes != NANO3S_STOCK_AUP_SIZE
            or source.source_sha256 != NANO3S_STOCK_AUP_SHA256
            or source.absent_slots != ("spl_1", "spl_2")
            or source.trim_erased_tail
        ):
            raise K230ImageBuildError("pinned Nano 3S AUP source provenance is malformed")
        for item in source.slots:
            logical_name = item.source_item.removeprefix("aup:")
            if (
                item.source_item != f"aup:{logical_name}"
                or logical_name not in NANO3S_STOCK_AUP_ITEMS
                or logical_name != expected_logical[item.name]
            ):
                raise K230ImageBuildError(
                    f"pinned Nano 3S AUP payload {item.name!r} has invalid provenance"
                )
            expected_size, expected_sha256 = NANO3S_STOCK_AUP_ITEMS[logical_name]
            if (
                len(item.data) != expected_size
                or hashlib.sha256(item.data).hexdigest() != expected_sha256
            ):
                raise K230ImageBuildError(
                    f"pinned Nano 3S AUP payload {item.name!r} differs from the accepted donor"
                )
    return source


def stock_slot_source_from_raw_nand(
    master: bytes,
    model_key: str,
    *,
    nand_map: Optional[Tuple[K230ImagePart, ...]] = None,
) -> StockSlotSource:
    """Project a full raw NAND donor into exact named physical slots."""
    if type(master) is not bytes or not master:
        raise K230ImageBuildError("raw NAND stock source must be nonempty bytes")
    selected_map = nand_map if nand_map is not None else image_map_for(model_key)
    physical = _physical_slots(selected_map)
    covered_end = max(slot.offset + slot.size for _part, _name, slot in physical)
    if len(master) < covered_end:
        raise K230ImageBuildError(
            f"master image too small ({len(master):#x} bytes) for the "
            f"{model_key!r} map (needs {covered_end:#x}) — wrong file?"
        )
    result = StockSlotSource(
        model_key=model_key,
        source_kind="raw-nand-master",
        source_size_bytes=len(master),
        source_sha256=hashlib.sha256(master).hexdigest(),
        slots=tuple(
            StockSlotPayload(
                name=name,
                offset=slot.offset,
                size=slot.size,
                data=master[slot.offset : slot.offset + slot.size],
                source_item=f"raw:{slot.offset:#x}+{slot.size:#x}",
            )
            for _part, name, slot in physical
        ),
        absent_slots=(),
        trim_erased_tail=True,
    )
    return _validate_stock_slot_source(result, model_key, selected_map)


def _deduplicated_targets(*targets: Tuple[int, int]) -> Tuple[Tuple[int, int], ...]:
    result: List[Tuple[int, int]] = []
    for target in targets:
        if target not in result:
            result.append(target)
    return tuple(result)


def _nano3s_aup_slot_payloads(package: bytes) -> Tuple[StockSlotPayload, ...]:
    """Parse and map the exact Nano 3S AUP structure without donor admission."""
    try:
        aup = parse_k230_aup(package)
        payloads = aup.payloads(package)
    except K230AupError as exc:
        raise K230ImageBuildError(f"Nano 3S AUP source is invalid: {exc}") from exc
    if (
        aup.vendor != "canaan"
        or aup.product != NANO3S_STOCK_AUP_PRODUCT
        or aup.soc != "k230"
        or aup.hardware_tag != NANO3S_STOCK_AUP_HARDWARE_TAG
        or aup.software_tag != NANO3S_STOCK_AUP_SOFTWARE_TAG
    ):
        raise K230ImageBuildError("AUP metadata is not the exact Nano 3S donor profile")

    expected_order = tuple(NANO3S_STOCK_AUP_ITEMS)
    if tuple(item.name for item in aup.items) != expected_order:
        raise K230ImageBuildError("AUP item order/set is not the exact Nano 3S donor")
    map_by_part = {part.name: part for part in NANO3S_IMAGE_MAP}
    rows: List[StockSlotPayload] = []
    for item in aup.items:
        part = map_by_part[item.name]
        declared = _deduplicated_targets(item.nand_a, item.nand_b)
        expected = tuple((slot.offset, slot.size) for slot in part.slots)
        if declared != expected:
            raise K230ImageBuildError(
                f"AUP item {item.name!r} NAND targets differ from the Nano 3S map"
            )
        data = payloads[item.name]
        if not data or any(len(data) > slot.size for slot in part.slots):
            raise K230ImageBuildError(
                f"AUP item {item.name!r} is empty or exceeds its physical slot"
            )
        for index, slot in enumerate(part.slots, start=1):
            name = f"{part.name}_{index}" if len(part.slots) > 1 else part.name
            rows.append(
                StockSlotPayload(
                    name=name,
                    offset=slot.offset,
                    size=slot.size,
                    data=data,
                    source_item=f"aup:{item.name}",
                )
            )
    return tuple(rows)


def inspect_nano3s_aup_stock_slots(package: bytes) -> Tuple[StockSlotPayload, ...]:
    """Return a structural slot projection; this does not admit donor identity."""
    if type(package) is not bytes or not package:
        raise K230ImageBuildError("Nano 3S AUP inspection requires nonempty bytes")
    return _nano3s_aup_slot_payloads(package)


def stock_slot_source_from_k230_aup(
    package: bytes,
    model_key: str,
) -> StockSlotSource:
    """Admit the exact held Nano 3S AUP as a partial stock-slot source.

    The updater contains no SPL donor.  Those two physical slots are recorded
    as explicitly absent, never synthesized from Nano 3 or another K230 board.
    Avalon Q and A15x remain refused until separately pinned donor profiles are
    added.
    """
    if model_key != "nano3s":
        raise K230ImageBuildError("no pinned K230 AUP stock source exists for " + repr(model_key))
    if type(package) is not bytes:
        raise K230ImageBuildError("K230 AUP stock source must be immutable bytes")
    digest = hashlib.sha256(package).hexdigest()
    if len(package) != NANO3S_STOCK_AUP_SIZE or digest != NANO3S_STOCK_AUP_SHA256:
        raise K230ImageBuildError("AUP bytes do not match the exact accepted Nano 3S stock donor")
    slots = _nano3s_aup_slot_payloads(package)
    result = StockSlotSource(
        model_key="nano3s",
        source_kind="k230-aup-pinned",
        source_size_bytes=len(package),
        source_sha256=digest,
        slots=slots,
        absent_slots=("spl_1", "spl_2"),
        trim_erased_tail=False,
    )
    return _validate_stock_slot_source(result, "nano3s", NANO3S_IMAGE_MAP)


StockSlotInput = Union[bytes, StockSlotSource]


def _coerce_stock_slot_source(
    source: StockSlotInput,
    model_key: str,
    nand_map: Tuple[K230ImagePart, ...],
) -> StockSlotSource:
    if type(source) is bytes:
        return stock_slot_source_from_raw_nand(source, model_key, nand_map=nand_map)
    return _validate_stock_slot_source(source, model_key, nand_map)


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
        raise K230ImageBuildError(f"missing required parts for {model_key!r}: {', '.join(absent)}")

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
                    f"part {part.name!r} does not fit its slot at {slot.offset:#x}: {exc}"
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


def _trim_trailing_ff(data: bytes) -> bytes:
    """Drop trailing erase-state bytes (kept for streaming size only)."""
    end = len(data)
    while end > 0 and data[end - 1] == 0xFF:
        end -= 1
    return data[:end]


def build_stock_restore_kdimg(
    source: StockSlotInput,
    model_key: str,
    *,
    nand_map: Optional[Tuple[K230ImagePart, ...]] = None,
) -> KdimgBuildResult:
    """Wrap an admitted stock-slot donor into a flashable ``.kdimg``.

    Raw recovery masters are sliced into each physical slot. Pinned updater
    packages may instead provide a partial physical-slot projection; any
    explicitly absent slots are omitted. Unlike :func:`build_dcent_k230_kdimg`,
    slots are not blindly replicated from a single logical blob.

    Raw-dump trailing 0xFF (erase state) is trimmed per slot to cut the USB
    stream size; the flasher re-pads to the declared partition size on write.
    An optional part whose donor bytes are entirely 0xFF is skipped; a required
    part in that state is rejected as corrupt or wrong-model evidence.
    """
    selected_map = nand_map if nand_map is not None else image_map_for(model_key)
    donor = _coerce_stock_slot_source(source, model_key, selected_map)

    specs: List[KdimgPartSpec] = []
    all_slots: List[Tuple[int, int]] = []
    for part in selected_map:
        slices: List[Tuple[str, K230NandSlot, bytes]] = []
        for index, slot in enumerate(part.slots, start=1):
            name = f"{part.name}_{index}" if len(part.slots) > 1 else part.name
            payload = donor.payload_for(name)
            if payload is None:
                continue
            data = _trim_trailing_ff(payload.data) if donor.trim_erased_tail else payload.data
            slices.append((name, slot, data))
        if slices and all(not data for _name, _slot, data in slices):
            if part.required:
                raise K230ImageBuildError(
                    f"required part {part.name!r} is empty in the stock source — "
                    f"corrupt or wrong-model dump"
                )
            continue
        for name, slot, data in slices:
            specs.append(
                KdimgPartSpec(
                    name=name,
                    data=data,
                    nand_offset=slot.offset,
                    part_size=slot.size,
                    erase_size=part.erase_size(),
                )
            )
            all_slots.append((slot.offset, slot.size))

    _check_no_overlap(all_slots)
    return build_kdimg(
        specs,
        image_info=f"stock restore ({model_key} {donor.source_kind})",
        chip_info="k230",
        board_info=f"stock {model_key}",
    )


def build_stock_hybrid_kdimg(
    source: StockSlotInput,
    model_key: str,
    replacements: Mapping[str, bytes],
    *,
    nand_map: Optional[Tuple[K230ImagePart, ...]] = None,
    image_info: str = "DCENT stock-chain hybrid",
    board_info: str = "",
) -> KdimgBuildResult:
    """Build a stock restore image with explicit physical-slot replacements.

    ``replacements`` is keyed by the physical partition names emitted by a
    stock restore (for example ``rootfs_1`` and ``rootfs_2``).  Every slot not
    named there is copied byte-for-byte from ``source``.  This is deliberately
    slot-specific: Nano 3 A/B UBI images carry different volume names and must
    not be replicated blindly.

    The function is intended for conservative first-light images that retain
    the factory boot chain while changing one well-defined userspace slot.
    Unknown replacement keys, empty required slots, and oversize replacements
    fail closed before a ``.kdimg`` is produced.
    """
    selected_map = nand_map if nand_map is not None else image_map_for(model_key)
    donor = _coerce_stock_slot_source(source, model_key, selected_map)

    known_slots = {name for _part, name, _slot in _physical_slots(selected_map)}
    unknown = sorted(set(replacements) - known_slots)
    if unknown:
        raise K230ImageBuildError(
            "replacement names do not exist in the image map: " + ", ".join(unknown)
        )
    unavailable = sorted(set(replacements) - set(donor.slot_names()))
    if unavailable:
        raise K230ImageBuildError(
            "replacement slots have no exact rollback donor bytes: " + ", ".join(unavailable)
        )

    specs: List[KdimgPartSpec] = []
    all_slots: List[Tuple[int, int]] = []
    for part in selected_map:
        slot_data: List[Tuple[str, K230NandSlot, bytes]] = []
        for index, slot in enumerate(part.slots, start=1):
            name = f"{part.name}_{index}" if len(part.slots) > 1 else part.name
            payload = donor.payload_for(name)
            if payload is None:
                continue
            replacement = replacements.get(name)
            raw = replacement if replacement is not None else payload.data
            if type(raw) is not bytes:
                raise K230ImageBuildError(f"replacement {name!r} must be immutable bytes")
            if len(raw) > slot.size:
                raise K230ImageBuildError(
                    f"replacement {name!r} is {len(raw):#x} bytes but its "
                    f"slot is only {slot.size:#x} bytes"
                )
            data = (
                _trim_trailing_ff(raw) if replacement is not None or donor.trim_erased_tail else raw
            )
            slot_data.append((name, slot, data))

        if slot_data and all(not data for _name, _slot, data in slot_data):
            if part.required:
                raise K230ImageBuildError(
                    f"required part {part.name!r} is empty in the hybrid image"
                )
            continue

        for name, slot, data in slot_data:
            specs.append(
                KdimgPartSpec(
                    name=name,
                    data=data,
                    nand_offset=slot.offset,
                    part_size=slot.size,
                    erase_size=part.erase_size(),
                )
            )
            all_slots.append((slot.offset, slot.size))

    _check_no_overlap(all_slots)
    return build_kdimg(
        specs,
        image_info=image_info,
        chip_info="k230",
        board_info=board_info or f"DCENT_OS stock-chain {model_key}",
    )


def build_stock_mutation_kdimg(
    source: StockSlotInput,
    model_key: str,
    replacements: Mapping[str, bytes],
    *,
    nand_map: Optional[Tuple[K230ImagePart, ...]] = None,
    image_info: str = "DCENT stock-chain mutation",
    board_info: str = "",
) -> KdimgBuildResult:
    """Build a first-light artifact containing only explicit replacements.

    Every selected slot needs exact donor bytes for rollback, but unchanged
    donor slots are deliberately omitted from the KDIMG.  Donor availability
    therefore cannot silently broaden the mutation set.
    """
    if type(replacements) is not dict or not replacements:
        raise K230ImageBuildError("stock mutation requires explicit replacement slots")
    selected_map = nand_map if nand_map is not None else image_map_for(model_key)
    donor = _coerce_stock_slot_source(source, model_key, selected_map)
    rows = _physical_slots(selected_map)
    known = {name for _part, name, _slot in rows}
    unknown = sorted(set(replacements) - known)
    if unknown:
        raise K230ImageBuildError(
            "replacement names do not exist in the image map: " + ", ".join(unknown)
        )
    unavailable = sorted(set(replacements) - set(donor.slot_names()))
    if unavailable:
        raise K230ImageBuildError(
            "replacement slots have no exact rollback donor bytes: " + ", ".join(unavailable)
        )

    specs: List[KdimgPartSpec] = []
    all_slots: List[Tuple[int, int]] = []
    for part, name, slot in rows:
        if name not in replacements:
            continue
        data = replacements[name]
        if type(data) is not bytes or not data:
            raise K230ImageBuildError(f"replacement {name!r} must be nonempty bytes")
        if len(data) > slot.size:
            raise K230ImageBuildError(
                f"replacement {name!r} is {len(data):#x} bytes but its "
                f"slot is only {slot.size:#x} bytes"
            )
        streamed = _trim_trailing_ff(data)
        if not streamed:
            raise K230ImageBuildError(f"replacement {name!r} cannot be only NAND erase-state bytes")
        specs.append(
            KdimgPartSpec(
                name=name,
                data=streamed,
                nand_offset=slot.offset,
                part_size=slot.size,
                erase_size=part.erase_size(),
            )
        )
        all_slots.append((slot.offset, slot.size))

    _check_no_overlap(all_slots)
    return build_kdimg(
        specs,
        image_info=image_info,
        chip_info="k230",
        board_info=board_info or f"DCENT_OS stock-chain mutation {model_key}",
    )
