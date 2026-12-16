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
4. an exact Nano 3 rootfs pair runs recovery B erase/write/bounded byte-exact
   read-back before active A is erased, then repeats write/read-back for A;
5. other images retain the generic **full-range erase** of every selected
   system partition with ``erase_size > 0`` followed by per-partition writes.
   Each selected partition with content is SHA-256-verified and 0xFF-padded;
   persistent data is excluded unless the caller explicitly opts in;
6. all writes use block-aligned offsets. Persistent
   data writes are also excluded by default, not merely their erase step;
7. ``reboot``.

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

try:
    from dcent_toolbox.core import k230_nano3s_sdk as sdk3s
except ImportError:  # pragma: no cover - standalone before B8 merges
    sdk3s = None  # type: ignore[assignment]
from dcent_toolbox.core.kdimg import KdImage, load_kdimg
from dcent_toolbox.core.k230_execution_contract import (
    K230_EXECUTION_MAX_READ_BYTES,
    NANO3_ROOTFS_EXECUTION_PROFILE,
    is_nano3_rootfs_execution,
    k230_execution_fact,
    order_nano3_rootfs_parts,
)
from dcent_toolbox.core.k230_fingerprint import (
    TRUSTED_READ_LBA_LOADER_SHA256,
    K230FingerprintError,
    K230FingerprintResult,
    fingerprint_device,
    plan_fingerprint,
)
from dcent_toolbox.transport.k230_kburn import (
    DATA_PART_ERASE,
    DATA_PART_OFFSET,
    DEV_BROM,
    DEV_UBOOT,
    LOADER_ADDRESS,
    MAX_READ_LBA_BYTES,
    K230Kburn,
)

if MAX_READ_LBA_BYTES != K230_EXECUTION_MAX_READ_BYTES:
    raise RuntimeError("K230 execution contract and transport READ_LBA bound differ")

# Loader file name shipped with the toolbox (Canaan SDK prebuilt, MIT
# distribution; provenance + SHA-256 recorded next to the bundled copy).
DEFAULT_LOADER_NAME = "loader_spi_nand.bin"

# Per-model persistent-data region (the explicit --erase-data fallback target
# when no parsed partition fully covers it). Evidence: nano3s = the 3S Udisk/AUP map;
# nano3 = heater_nano3_master_image.img boundary scan (data @0x6400000 on the
# 128 MiB part, so the tail erase runs to end-of-device). mini3/avalonq rows
# land with their stock artifacts (roadmap M4) — using the 3S geometry on a
# smaller part would erase past end-of-device, so those models fail closed.
#
# NANO3S KBURN-vs-TNA linkage (adversarial campaign 2026-11-03, lane
# NANO3S-F / report T-12): the competitor TNA-OS WebUSB flasher drives the
# SAME KBURN wire protocol over the SAME loader on the same 256 MiB SPI-NAND,
# and its kdimg preserves the stock Nano 3S geometry our map below pins
# (A/B-redundant byte-identical bootloader slots; single-slot rootfs/app/data
# with full-range UBI erase). Our rail stays strictly stronger on safety:
# READ_LBA byte-exact readback after write (TNA's flasher has no read
# command at all), a capacity gate against the image extent (TNA logs
# capacity without gating it), and recovery-B-first/verify-before-active-A
# sequencing. No consumer flash path exists for any K230 target yet (the
# destructive CLI stays closed behind the fixture gauntlet); this linkage is
# documentation-only provenance, not an install claim.
K230_DATA_PARTS = {
    "nano3s": (DATA_PART_OFFSET, DATA_PART_ERASE),
    "nano3": (0x06400000, 0x8000000 - 0x06400000),
}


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
    partitions_verified: List[str]
    erases: List[Tuple[int, int]]
    bytes_written: int
    bytes_read_back: int
    capacity: int
    fingerprint_revision: Optional[str] = None
    fingerprint_sha256: str = ""
    fingerprint_bytes_read: int = 0
    loader_uploaded: bool = False
    rebooted: bool = False
    stages: List[str] = field(default_factory=list)


# --------------------------------------------------------------- planning


def _resolve_erase_data(
    *, erase_data: bool, include_data_fallback: Optional[bool]
) -> bool:
    """Resolve the new safe policy and the legacy keyword without ambiguity.

    ``include_data_fallback=False`` was the old way to request the safe path,
    so it remains a supported no-op alias. The destructive ``True`` spelling
    is deliberately refused: old code must make the reviewed migration to
    ``erase_data=True`` rather than acquire destructive behavior implicitly.
    """
    if include_data_fallback is None:
        return erase_data
    if include_data_fallback:
        raise K230FlashError(
            "include_data_fallback=True is no longer accepted; persistent data "
            "is preserved by default — use the explicit erase_data=True opt-in"
        )
    if erase_data:
        raise K230FlashError(
            "conflicting data policy: erase_data=True and "
            "include_data_fallback=False"
        )
    return False


def _data_geometry(model_key: str) -> Tuple[int, int]:
    geometry = K230_DATA_PARTS.get(model_key)
    if geometry is None:
        raise K230FlashError(
            f"no evidenced data-partition geometry for K230 model "
            f"{model_key!r} (known: {sorted(K230_DATA_PARTS)}) — refusing "
            f"because persistent-data preservation cannot be proven"
        )
    return geometry


def _looks_like_data_partition(name: str) -> bool:
    normalized = "".join(char for char in name.lower() if char.isalnum())
    return normalized in {"data", "dataubi", "persist", "persistent", "userdata"}


def _selected_partitions(image: KdImage, model_key: str, erase_data: bool) -> list:
    """Return flashable partitions, excluding persistent data by default.

    Geometry is required even for the preserving path: without it, a renamed
    data partition cannot be distinguished safely from a system partition.
    A partition that straddles the system/data boundary is also refused since
    it cannot be partially erased or written by KBURN.
    """
    data_offset, data_size = _data_geometry(model_key)
    data_end = data_offset + data_size
    selected = []
    for part in image.partitions:
        part_end = part.nand_offset + part.part_size
        overlaps = part.nand_offset < data_end and part_end > data_offset
        contained = part.nand_offset >= data_offset and part_end <= data_end
        named_data = _looks_like_data_partition(part.name)
        if overlaps and not contained:
            raise K230FlashError(
                f"partition {part.name!r} ({part.nand_offset:#x}..{part_end:#x}) "
                f"straddles the evidenced persistent-data boundary "
                f"({data_offset:#x}..{data_end:#x}); refusing"
            )
        if named_data and not contained:
            raise K230FlashError(
                f"partition {part.name!r} is data-class but lies outside the "
                f"evidenced {model_key} data geometry; refusing mismatched image"
            )
        if contained and not erase_data:
            continue
        selected.append(part)
    return selected


def _erase_set(
    image: KdImage,
    model_key: str,
    *,
    erase_data: bool = False,
    include_data_fallback: Optional[bool] = None,
) -> List[Tuple[int, int]]:
    """Return full-range erase spans under the explicit data policy.

    Every selected partition with ``erase_size > 0`` is erased over its FULL
    declared span, never merely the marker size. Persistent-data partitions
    and their fallback are omitted by default. ``erase_data=True`` includes
    them and requires evidenced, model-scoped geometry.
    """
    erase_data = _resolve_erase_data(
        erase_data=erase_data, include_data_fallback=include_data_fallback
    )
    selected = _selected_partitions(image, model_key, erase_data)
    if image.board_info == "K230_nano3s":
        if sdk3s is None:
            raise K230FlashError("Nano 3S SDK transaction module (k230_nano3s_sdk) is unavailable")
        if model_key != "nano3s" or erase_data:
            raise K230FlashError("Nano 3S SDK transaction requires the matching model and protected data")
        fact = sdk3s.execution_fact(selected)
        return [(row["offset"], row["size"]) for row in fact["erase_windows"]]
    erases = [
        (part.nand_offset, part.part_size)
        for part in selected
        if part.erase_size > 0
    ]
    if erase_data:
        data_offset, data_size = _data_geometry(model_key)
        data_end = data_offset + data_size
        fully_covered = any(
            part.erase_size > 0
            and part.nand_offset <= data_offset
            and part.nand_offset + part.part_size >= data_end
            for part in selected
        )
        if not fully_covered:
            erases.append((data_offset, data_size))
    return sorted(set(erases))


def plan_flash(
    image: KdImage,
    model_key: str,
    *,
    erase_data: bool = False,
    include_data_fallback: Optional[bool] = None,
) -> dict:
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
    erase_data = _resolve_erase_data(
        erase_data=erase_data, include_data_fallback=include_data_fallback
    )
    selected = _selected_partitions(image, model_key, erase_data)
    try:
        fingerprint_plan = plan_fingerprint(model_key)
    except K230FingerprintError as exc:
        raise K230FlashError(
            f"no destructive-flash admission profile for {model_key!r}: {exc}"
        ) from exc
    erases = _erase_set(image, model_key, erase_data=erase_data)
    execution = k230_execution_fact(model_key, selected, erase_data=erase_data)
    writes = [
        {
            "name": p.name,
            "nand_offset": f"0x{p.nand_offset:08X}",
            "write_size": p.part_size,  # 0xFF-padded to part_size
            "content_size": p.content_size,
        }
        for p in selected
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
        "persistent_data": "erase_requested" if erase_data else "preserved",
        "preserved_partitions": [
            p.name for p in image.partitions if p not in selected
        ],
        "capacity_required": image.last_nand_end,
        "erase_set": [{"offset": f"0x{o:08X}", "size": s} for o, s in erases],
        "write_set": writes,
        "bytes_to_stream": sum(w["write_size"] for w in writes),
        "medium": "spi-nand",
        "loader": DEFAULT_LOADER_NAME,
        "loader_sha256": TRUSTED_READ_LBA_LOADER_SHA256,
        "fingerprint": {
            "required": True,
            "profile_revision": fingerprint_plan["profile_revision"],
            "bytes_to_read": fingerprint_plan["bytes_to_read"],
            "accepted_revisions": [
                revision["key"] for revision in fingerprint_plan["accepted_revisions"]
            ],
        },
        "execution": execution,
        "stages": (
            [
                "model-fingerprint",
                "capacity-gate",
                "recovery-slot",
                "active-slot",
                "reboot",
            ]
            if execution["profile"] == NANO3_ROOTFS_EXECUTION_PROFILE
            else ["model-fingerprint", "capacity-gate", "verified-system-windows", "reboot"]
            if sdk3s is not None and execution["profile"] == sdk3s.PROFILE
            else ["model-fingerprint", "capacity-gate", "erase", "write", "reboot"]
        ),
        "anti_brick": (
            "full-range UBI erase (never tail-only) + explicit persistent-data erase"
            if erase_data
            else "full-range system UBI erase (never tail-only); persistent data preserved"
        ),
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
    before_erase: Optional[Callable[[K230FingerprintResult], None]] = None,
    erase_data: bool = False,
    include_data_fallback: Optional[bool] = None,
    loader_attested: bool = False,
) -> K230FlashResult:
    """Flash a parsed .kdimg onto an open LOADER-mode transport.

    Destructive (erase + write + reboot). ``loader_attested`` is required so
    callers explicitly prove they uploaded the SHA-pinned loader from BootROM.
    A bounded model fingerprint and exact geometry gate run before the image
    capacity gate and before any erase command. ``before_erase``, when
    supplied, receives the exact accepted read-only fingerprint object created
    by this invocation, is invoked exactly once immediately before the first
    erase, and may fail closed by raising. It is a low-level executor/test hook,
    not production authority by itself. For a legacy write-only image with no
    erase span, it is invoked before the first write so a caller's boundary
    check cannot be bypassed. Every payload is SHA-256
    verified before device contact, then verified again and 0xFF-padded by
    ``KdImage.read_part_data`` before its write.
    """
    model = K230_MODELS.get(model_key)
    if model is None:
        raise K230FlashError(
            f"unknown K230 model {model_key!r} (choose from {sorted(K230_MODELS)})"
        )
    if model_key == "nano3" and before_erase is None:
        raise K230FlashError(
            "Nano 3 core flashing requires an explicit executor boundary "
            "callback; this low-level callback is not production authority"
        )
    erase_data = _resolve_erase_data(
        erase_data=erase_data, include_data_fallback=include_data_fallback
    )
    selected = _selected_partitions(image, model_key, erase_data)
    if not loader_attested:
        raise K230FlashError(
            "destructive K230 flash requires an attested loader uploaded from "
            "BootROM; refusing an already-running or unverified loader"
        )
    # Programmatic callers do not necessarily pass through load_and_plan().
    # Eagerly verify every payload while the operation is still local/read-only;
    # discovering a bad partition hash after UBI erase would be unrecoverable.
    image.verify_all()

    def stage(name: str) -> None:
        if on_stage is not None:
            on_stage(name)

    result = K230FlashResult(
        model=model_key,
        image_info=image.image_info,
        chip_info=image.chip_info,
        board_info=image.board_info,
        partitions_written=[],
        partitions_verified=[],
        erases=[],
        bytes_written=0,
        bytes_read_back=0,
        capacity=0,
    )

    stage("model-fingerprint")
    try:
        fingerprint = fingerprint_device(tp, model_key)
    except K230FingerprintError as exc:
        raise K230FlashError(f"model fingerprint failed: {exc}") from exc
    result.capacity = fingerprint.capacity
    result.fingerprint_revision = fingerprint.accepted_revision
    result.fingerprint_sha256 = fingerprint.fingerprint_sha256
    result.fingerprint_bytes_read = fingerprint.bytes_read
    if result.capacity <= 0:
        raise K230FlashError("device reported zero capacity — refusing to erase/write")
    if not fingerprint.accepted:
        raise K230FlashError(
            f"unknown {model.display_name} NAND fingerprint "
            f"{fingerprint.fingerprint_sha256}; refusing erase/write"
        )
    result.stages.append("model-fingerprint")

    stage("capacity-gate")
    required = image.last_nand_end
    if result.capacity < required:
        raise K230FlashError(
            f"image needs {required:#x} bytes of NAND but device reports "
            f"{result.capacity:#x} — wrong image or wrong device; refusing"
        )
    result.stages.append("capacity-gate")

    erase_boundary_crossed = False

    def admit_mutation_boundary() -> None:
        nonlocal erase_boundary_crossed
        if erase_boundary_crossed:
            return
        if before_erase is not None:
            before_erase(fingerprint)
        erase_boundary_crossed = True

    if image.board_info == "K230_nano3s":
        if sdk3s is None:
            raise K230FlashError("Nano 3S SDK transaction module (k230_nano3s_sdk) is unavailable")
        if model_key != "nano3s" or erase_data or before_erase is None:
            raise K230FlashError("Nano 3S SDK requires exact starting-image admission and protected data")

        def verified(name, written, checked):
            result.erases.append(sdk3s.WINDOWS[name])
            result.partitions_written.append(name)
            result.partitions_verified.append(name)
            result.bytes_written += written
            result.bytes_read_back += checked
            if on_progress is not None:
                on_progress(written, written, name)

        stage("verified-system-windows")
        sdk3s.program_system_windows(image, tp, capacity=result.capacity,
                                     admit=admit_mutation_boundary, on_verified=verified)
        result.stages.append("verified-system-windows")
        stage("reboot")
        tp.reboot()
        result.rebooted = True
        result.stages.append("reboot")
        return result

    rootfs_transaction = not erase_data and is_nano3_rootfs_execution(
        model_key, selected
    )
    if rootfs_transaction:
        read_lba = getattr(tp, "read_lba", None)
        if not callable(read_lba):
            raise K230FlashError(
                "Nano 3 rootfs transaction requires bounded READ_LBA read-back; "
                "refusing before the recovery-slot erase"
            )
        if tp.block_size <= 0 or MAX_READ_LBA_BYTES < tp.block_size:
            raise K230FlashError(
                "Nano 3 rootfs transaction cannot form a bounded aligned "
                "READ_LBA request; refusing before erase"
            )
        ordered_parts = order_nano3_rootfs_parts(selected)
        for part in ordered_parts:
            if part.part_size % tp.block_size:
                raise K230FlashError(
                    f"Nano 3 rootfs slot {part.name} size is not aligned to the "
                    "reported NAND block size; refusing before erase"
                )

        max_read = MAX_READ_LBA_BYTES - (MAX_READ_LBA_BYTES % tp.block_size)

        def verify_written_part(part, expected: bytes) -> None:
            cursor = 0
            while cursor < len(expected):
                request_size = min(max_read, len(expected) - cursor)
                observed = read_lba(part.nand_offset + cursor, request_size)
                if len(observed) != request_size:
                    raise K230FlashError(
                        f"read-back of {part.name} returned {len(observed):#x} "
                        f"bytes for an exact {request_size:#x}-byte request"
                    )
                expected_chunk = expected[cursor : cursor + request_size]
                if observed != expected_chunk:
                    mismatch = next(
                        index
                        for index, (actual, wanted) in enumerate(
                            zip(observed, expected_chunk)
                        )
                        if actual != wanted
                    )
                    raise K230FlashError(
                        f"byte-exact read-back mismatch in {part.name} at "
                        f"NAND {part.nand_offset + cursor + mismatch:#x}; "
                        "refusing to disturb the next slot"
                    )
                cursor += request_size
                result.bytes_read_back += request_size
            result.partitions_verified.append(part.name)

        for part in ordered_parts:
            slot_stage = (
                "recovery-slot" if part.name == "rootfs_2" else "active-slot"
            )
            stage(slot_stage)
            admit_mutation_boundary()
            tp.erase(part.nand_offset, part.part_size)
            result.erases.append((part.nand_offset, part.part_size))
            data = image.read_part_data(part)
            tp.write_image(
                data,
                part.nand_offset,
                on_chunk=(
                    (
                        lambda sent, total, _name=part.name: on_progress(
                            sent, total, _name
                        )
                    )
                    if on_progress is not None
                    else None
                ),
            )
            result.partitions_written.append(part.name)
            result.bytes_written += len(data)
            verify_written_part(part, data)
            result.stages.append(slot_stage)

        stage("reboot")
        tp.reboot()
        result.rebooted = True
        result.stages.append("reboot")
        return result

    stage("erase")
    for offset, size in _erase_set(image, model_key, erase_data=erase_data):
        admit_mutation_boundary()
        tp.erase(offset, size)
        result.erases.append((offset, size))
    result.stages.append("erase")

    stage("write")
    for part in selected:
        if part.content_size <= 0:
            continue
        admit_mutation_boundary()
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


def load_and_plan(
    path: str | Path,
    model_key: str,
    *,
    verify: bool = True,
    erase_data: bool = False,
    include_data_fallback: Optional[bool] = None,
) -> dict:
    """Load a .kdimg from disk, (optionally) verify all payload hashes, plan."""
    image = load_kdimg(path)
    if verify:
        image.verify_all()
    return plan_flash(
        image,
        model_key,
        erase_data=erase_data,
        include_data_fallback=include_data_fallback,
    )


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
