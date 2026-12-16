# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Closed execution contracts shared by K230 planning, signing, and flashing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Tuple

try:
    from . import k230_nano3s_sdk as sdk3s
except ImportError:  # pragma: no cover - standalone before B8 merges
    sdk3s = None  # type: ignore[assignment]


NANO3_ROOTFS_EXECUTION_PROFILE = "nano3-rootfs-recovery-first-r1"
GENERIC_K230_EXECUTION_PROFILE = "k230-erase-set-then-write-set-r1"
K230_EXECUTION_MAX_READ_BYTES = 256 * 1024


@dataclass(frozen=True)
class K230ExecutionSlot:
    """Geometry sufficient to select a model-bound execution profile."""

    name: str
    offset: int
    size: int
    erase_size: int


NANO3_ROOTFS_EXECUTION_SLOTS: Tuple[K230ExecutionSlot, ...] = (
    K230ExecutionSlot("rootfs_2", 0x02C00000, 0x01800000, 0x00020000),
    K230ExecutionSlot("rootfs_1", 0x01400000, 0x01800000, 0x00020000),
)


def _execution_slots(parts: Iterable[object]) -> Tuple[K230ExecutionSlot, ...]:
    return tuple(
        K230ExecutionSlot(
            name=str(getattr(part, "name")),
            offset=int(getattr(part, "nand_offset")),
            size=int(getattr(part, "part_size")),
            erase_size=int(getattr(part, "erase_size")),
        )
        for part in parts
        if int(getattr(part, "content_size", 1)) > 0
    )


def is_nano3_rootfs_execution(model: str, parts: Iterable[object]) -> bool:
    """Return whether *parts* are exactly the reviewed Nano 3 rootfs pair."""

    if model != "nano3":
        return False
    observed = {slot.name: slot for slot in _execution_slots(parts)}
    expected = {slot.name: slot for slot in NANO3_ROOTFS_EXECUTION_SLOTS}
    return observed == expected


def order_nano3_rootfs_parts(parts: Iterable[object]) -> Tuple[object, ...]:
    """Return recovery B then active A, refusing anything but the exact pair."""

    materialized = tuple(parts)
    if not is_nano3_rootfs_execution("nano3", materialized):
        raise ValueError("parts are not the exact Nano 3 rootfs execution pair")
    by_name = {str(getattr(part, "name")): part for part in materialized}
    return tuple(by_name[slot.name] for slot in NANO3_ROOTFS_EXECUTION_SLOTS)


def k230_execution_fact(
    model: str, parts: Iterable[object], *, erase_data: bool = False
) -> dict:
    """Return the exact signed/planned fact for the executor selected by parts."""

    materialized = tuple(parts)
    if model == "nano3s" and sdk3s is not None and {p.name for p in materialized} == set(sdk3s.ORDER):
        if erase_data:
            raise ValueError("Nano 3S SDK first install preserves data")
        return sdk3s.execution_fact(materialized)
    if not erase_data and is_nano3_rootfs_execution(model, materialized):
        return {
            "profile": NANO3_ROOTFS_EXECUTION_PROFILE,
            "model": "nano3",
            "destructive_order": "per-slot-recovery-then-active",
            "write_order": [slot.name for slot in NANO3_ROOTFS_EXECUTION_SLOTS],
            "readback": {
                "required": True,
                "comparison": "byte-exact-full-padded-slot",
                "maximum_request_bytes": K230_EXECUTION_MAX_READ_BYTES,
            },
            "active_slot_disturbance_gate": (
                "rootfs_2-byte-exact-readback-complete"
            ),
            "selector_commit": "none",
            "automatic_fallback_proven": False,
            "live_power_loss_atomicity_proven": False,
        }

    return {
        "profile": GENERIC_K230_EXECUTION_PROFILE,
        "model": model,
        "destructive_order": "all-selected-erases-before-all-selected-writes",
        "write_order": [slot.name for slot in _execution_slots(materialized)],
        "readback": {
            "required": False,
            "comparison": "none",
            "maximum_request_bytes": None,
        },
        "active_slot_disturbance_gate": None,
        "selector_commit": "none",
        "automatic_fallback_proven": False,
        "live_power_loss_atomicity_proven": False,
    }


__all__ = [
    "GENERIC_K230_EXECUTION_PROFILE",
    "K230_EXECUTION_MAX_READ_BYTES",
    "K230ExecutionSlot",
    "NANO3_ROOTFS_EXECUTION_PROFILE",
    "NANO3_ROOTFS_EXECUTION_SLOTS",
    "is_nano3_rootfs_execution",
    "k230_execution_fact",
    "order_nano3_rootfs_parts",
]
