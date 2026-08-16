# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K230 flash orchestrator — sequences a .kdimg onto a Canaan K230 device.

One flash path serves every DCENT K230 target (Avalon Nano 3 / 3S / Mini 3 and
Avalon Q): all enumerate as ``29F1:0230`` and boot from SPI-NAND, and NAND
geometry is discovered at runtime (``DEV_GET_INFO``), not baked into the
model row.

Sequence (vendor-exact, ``transport/k230_kburn.py`` drives the wire):

1. transport must be OPEN and in LOADER mode (``ensure_loader_mode`` performs
   the BROM→loader upload + re-enumeration dance when needed);
2. ``probe`` (negotiate chunk sizes, medium = SPI-NAND);
3. ``get_info`` — **capacity gate**: refuse unless the device reports a
   capacity that fits the image's highest NAND extent (a truncated/foreign
   image must never reach the erase path);
4. **full-range erase** of every partition with ``erase_size > 0`` (the UBI
   volumes) plus the data-partition fallback
   (``0x0C800000``/``0x03800000``) when no parsed partition covers it —
   anti-brick: never a partial UBI erase;
5. per-partition write of every partition with content (SHA-256-verified,
   0xFF-padded payloads, block-aligned offsets);
6. ``reboot``.

The plan (:func:`plan_flash`) is pure — it describes the erase/write sets
from the container alone, which is what ``dcent flash --k230 --dry-run``
prints with zero device contact.

Wire sequence per Canaan ``k230_flash`` MIT sources (``burners.py``);
cross-verified in D-Central's 2026-07-16 protocol RE (internal record).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from dcent_toolbox.core.kdimg import KdImage, load_kdimg
from dcent_toolbox.transport.k230_kburn import (
    DATA_PART_ERASE,
    DATA_PART_OFFSET,
    DEV_BROM,
    DEV_UBOOT,
    LOADER_ADDRESS,
    MEDIUM_SPI_NAND,
    K230Kburn,
)

# Loader file name shipped with the toolbox (Canaan SDK prebuilt, MIT
# distribution; provenance + SHA-256 recorded next to the bundled copy).
DEFAULT_LOADER_NAME = "loader_spi_nand.bin"


@dataclass(frozen=True)
class K230Model:
    """Per-board row: everything model-specific about a K230 flash."""

    key: str
    display_name: str
    family: str  # "home" | "industrial"
    chips: Optional[int] = None
    notes: str = ""


# Both boards take the SAME loader, medium, and wire path; only the payload
# (.kdimg) differs. Geometry comes from the device at runtime.
K230_MODELS = {
    "nano3": K230Model(
        key="nano3",
        display_name="Avalon Nano 3",
        family="home",
        notes="K230 home USB miner (pre-3S hardware).",
    ),
    "nano3s": K230Model(
        key="nano3s",
        display_name="Avalon Nano 3S",
        family="home",
        chips=12,
        notes="K230 home USB miner, 12x A3197S, SPI-NAND 256 MiB.",
    ),
    "mini3": K230Model(
        key="mini3",
        display_name="Avalon Mini 3",
        family="home",
        notes="K230 home box miner (~37 TH/s class).",
    ),
    "avalonq": K230Model(
        key="avalonq",
        display_name="Avalon Q",
        family="industrial",
        chips=160,
        notes="K230 industrial miner, 160x A3197S, mains PSU.",
    ),
}


class K230FlashError(RuntimeError):
    """A flash was refused or failed (gate, verification, or device error)."""


@dataclass
class K230FlashResult:
    """What actually happened on the device (proof-ladder input)."""

    model: str
    image_info: str
    chip_info: str
    board_info: str
    partitions_written: List[str]
    erases: List[Tuple[int, int]]
    bytes_written: int
    capacity: int
    loader_uploaded: bool = False
    rebooted: bool = False
    stages: List[str] = field(default_factory=list)


# --------------------------------------------------------------- planning


def _erase_set(image: KdImage) -> List[Tuple[int, int]]:
    """Full-range erase spans: UBI partitions + the data fallback if uncovered.

    Anti-brick (vendor rule): every partition with ``erase_size > 0`` is
    erased over its FULL declared span, never a tail. Older images without a
    ``data_ubi`` partition still get the persistent-data region erased at
    ``0x0C800000``/``0x03800000`` so stale volumes cannot corrupt the new
    install.
    """
    erases = [(p.nand_offset, p.erase_size) for p in image.partitions if p.erase_size > 0]
    covered = any(
        p.nand_offset <= DATA_PART_OFFSET < p.nand_offset + p.part_size
        for p in image.partitions
    )
    if not covered:
        erases.append((DATA_PART_OFFSET, DATA_PART_ERASE))
    return sorted(erases)


def plan_flash(image: KdImage, model_key: str) -> dict:
    """Pure flash plan from the parsed container — no device contact.

    This is what ``--dry-run`` prints: the erase set, the write set with
    padded sizes, the total byte stream, and the capacity requirement the
    device must satisfy before any destructive command runs.
    """
    model = K230_MODELS.get(model_key)
    if model is None:
        raise K230FlashError(
            f"unknown K230 model {model_key!r} (choose from {sorted(K230_MODELS)})"
        )
    erases = _erase_set(image)
    writes = [
        {
            "name": p.name,
            "nand_offset": f"0x{p.nand_offset:08X}",
            "write_size": p.part_size,  # 0xFF-padded to part_size
            "content_size": p.content_size,
        }
        for p in image.partitions
        if p.content_size > 0
    ]
    return {
        "model": model_key,
        "model_display": model.display_name,
        "image_info": image.image_info,
        "chip_info": image.chip_info,
        "board_info": image.board_info,
        "kdimg_version": image.version,
        "partition_count": len(image.partitions),
        "capacity_required": image.last_nand_end,
        "erase_set": [{"offset": f"0x{o:08X}", "size": s} for o, s in erases],
        "write_set": writes,
        "bytes_to_stream": sum(w["write_size"] for w in writes),
        "medium": "spi-nand",
        "loader": DEFAULT_LOADER_NAME,
        "stages": ["probe", "capacity-gate", "erase", "write", "reboot"],
        "anti_brick": "full-range UBI erase (never tail-only) + data-partition fallback",
    }


# ------------------------------------------------------------- execution


def ensure_loader_mode(
    tp: K230Kburn,
    loader: bytes,
    reenum: Callable[[], K230Kburn],
) -> Tuple[K230Kburn, bool]:
    """Guarantee an open, LOADER-mode transport.

    ``tp`` must be open. If it is already the U-Boot/loader gadget, it is
    returned unchanged (``loader_uploaded=False``). If it is in BROM mode the
    SPI-NAND stage ``loader`` is streamed to SRAM ``0x80360000`` and started;
    the device then re-enumerates as a NEW USB instance, so ``reenum`` must
    return a FRESH open transport (pyusb: ``wait_for_reenum``; the CLI re-finds
    the device) — the stale BROM handle is unusable by design.
    """
    mode = tp.detect_mode()
    if mode == DEV_UBOOT:
        return tp, False
    if mode == DEV_BROM:
        tp.upload_loader(loader, LOADER_ADDRESS)
        fresh = reenum()
        fresh_mode = fresh.detect_mode()
        if fresh_mode != DEV_UBOOT:
            raise K230FlashError(
                f"loader re-enumerated in unexpected mode {fresh_mode} — expected loader"
            )
        return fresh, True
    raise K230FlashError(
        f"device is not a K230 in BOOT or loader mode (cpu info: {tp.banner!r})"
    )


def flash_image(
    tp: K230Kburn,
    image: KdImage,
    model_key: str,
    *,
    on_stage: Optional[Callable[[str], None]] = None,
    on_progress: Optional[Callable[[int, int, str], None]] = None,
) -> K230FlashResult:
    """Flash a parsed .kdimg onto an open LOADER-mode transport.

    Destructive (erase + write + reboot). The capacity gate refuses an image
    whose highest NAND extent exceeds the device's reported capacity before
    any erase command is issued. Payloads are SHA-256-verified and 0xFF-padded
    by ``KdImage.read_part_data`` immediately before each write.
    """
    model = K230_MODELS.get(model_key)
    if model is None:
        raise K230FlashError(
            f"unknown K230 model {model_key!r} (choose from {sorted(K230_MODELS)})"
        )

    def stage(name: str) -> None:
        if on_stage is not None:
            on_stage(name)

    result = K230FlashResult(
        model=model_key,
        image_info=image.image_info,
        chip_info=image.chip_info,
        board_info=image.board_info,
        partitions_written=[],
        erases=[],
        bytes_written=0,
        capacity=0,
    )

    stage("probe")
    tp.probe(MEDIUM_SPI_NAND)
    result.stages.append("probe")

    stage("capacity-gate")
    info = tp.get_info()
    result.capacity = info.capacity
    if info.capacity <= 0:
        raise K230FlashError("device reported zero capacity — refusing to erase/write")
    required = image.last_nand_end
    if info.capacity < required:
        raise K230FlashError(
            f"image needs {required:#x} bytes of NAND but device reports "
            f"{info.capacity:#x} — wrong image or wrong device; refusing"
        )
    result.stages.append("capacity-gate")

    stage("erase")
    for offset, size in _erase_set(image):
        tp.erase(offset, size)
        result.erases.append((offset, size))
    result.stages.append("erase")

    stage("write")
    for part in image.partitions:
        if part.content_size <= 0:
            continue
        data = image.read_part_data(part)  # SHA-256 verify + 0xFF pad
        tp.write_image(
            data,
            part.nand_offset,
            on_chunk=(
                (lambda sent, total, _name=part.name: on_progress(sent, total, _name))
                if on_progress is not None
                else None
            ),
        )
        result.partitions_written.append(part.name)
        result.bytes_written += len(data)
    result.stages.append("write")

    stage("reboot")
    tp.reboot()
    result.rebooted = True
    result.stages.append("reboot")
    return result


def load_and_plan(path: str | Path, model_key: str, *, verify: bool = True) -> dict:
    """Load a .kdimg from disk, (optionally) verify all payload hashes, plan."""
    image = load_kdimg(path)
    if verify:
        image.verify_all()
    return plan_flash(image, model_key)


def find_loader_file(extra_dirs: Sequence[str | Path] = ()) -> Optional[Path]:
    """Locate the bundled SPI-NAND loader (or an operator-supplied copy)."""
    from dcent_toolbox._loaders import LOADERS_DIR

    candidates = [LOADERS_DIR / DEFAULT_LOADER_NAME]
    candidates += [Path(d) / DEFAULT_LOADER_NAME for d in extra_dirs]
    candidates.append(Path(DEFAULT_LOADER_NAME))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


__all__ = [
    "K230_MODELS",
    "K230Model",
    "K230FlashError",
    "K230FlashResult",
    "DEFAULT_LOADER_NAME",
    "ensure_loader_mode",
    "flash_image",
    "plan_flash",
    "load_and_plan",
    "find_loader_file",
]
