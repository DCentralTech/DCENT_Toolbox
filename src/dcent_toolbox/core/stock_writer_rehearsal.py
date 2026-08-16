# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The nandsim rehearsal arms for the two decoded stock->DCENT_OS stage1
writer contracts (``core/stock_nand_writer_contract.py``).

The contract module typed WHAT must be written; this module REHEARSES it:

* **Arm A — the offline simulated-NAND engine** (pure Python, runs on this
  desk): a byte-exact NAND array per family with erase-block granularity
  and program-once bit physics (a write may only clear bits), seeded with
  deterministic STOCK bytes, executing the exact ordered op program with
  per-op readback verification, mechanical preserved-partition checks, the
  XIL marker-block check, a full rollback proof, and power-loss fault
  injection at EVERY op boundary — each cut classified against the
  family's own atomicity model (before-commit / inside the commit window).
* **Arm B — the lab script emitter**: a POSIX sh script that runs the same
  ordered sequence against a REAL ``nandsim`` device on a lab Linux host,
  fail-closed (refuses any device whose ``/sys/class/mtd/*/name`` is not
  ``nandsim``, wrong erasesize, or too-small geometry). Emitted, never
  executed here; running it is lab work under the operator's eye.

Honesty rails baked into the design:

* BB geometry is the dtb-pinned map (128 MiB, every size exact). XIL
  partition sizes are NOT pinned by held evidence — the XIL rehearsal
  runs on an explicitly SYNTHETIC layout (:data:`SYNTHETIC_XIL_SIZES`)
  that accommodates every pinned sub-write offset; every XIL rehearsal
  payload carries the runtime-pin gate note. The rehearsal proves
  SEQUENCE mechanics (ordering, erase-before-write, commit windows,
  rollback), never unpinned stock sizes.
* The simulated erase block (0x20000) is a SIMULATION parameter that
  divides every pinned offset/size in both family maps; the live unit's
  real erasesize comes from the /proc/mtd capture (recorded, not
  enforced, by the matcher).
* The synthetic member lengths are the REHEARSAL DEFAULT, not pinned
  image sizes: a capsule-member manifest
  (``core/stock_writer_manifest.py``) overrides them via
  ``member_lengths``/``member_bytes`` (real digest-verified bytes), and
  the lab script pins the same digests when given a manifest.
* Fault classification reads the BANK, not the op log's intentions —
  "still boots stock" style claims only appear where the family's own
  contract makes them, and XIL before-commit cuts are explicitly labeled
  NOT a still-boots-stock state.

This module never imports a transport, contacts a miner, starts a
subprocess, opens a block device, or authorizes a persistent write. The
simulated bank is a Python bytearray.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Optional

from dcent_toolbox.core.stock_nand_writer_contract import (
    BB_STOCK_MAP,
    FAMILY_BB_AM335X,
    FAMILY_XIL_ZYNQ7007,
    XIL_STOCK_MAP,
    canonical_stock_family,
    stock_first_install_writer_contract,
)

__all__ = [
    "CLASS_POWER_LOSS_AFTER_COMMIT",
    "CLASS_POWER_LOSS_BEFORE_COMMIT",
    "CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW",
    "CLASS_REHEARSAL_COMPLETE",
    "CLASS_REHEARSAL_FAILED",
    "RehearsalOp",
    "RehearsalProgramError",
    "RehearsalRun",
    "SIM_ERASE_BLOCK",
    "SimNandBank",
    "SimNandDevice",
    "SimNandError",
    "SYNTHETIC_XIL_LAYOUT_NOTE",
    "SYNTHETIC_XIL_SIZES",
    "assert_program_matches_contract",
    "build_rehearsal_bank",
    "emit_nandsim_rehearsal_script",
    "family_partition_bases",
    "family_partition_sizes",
    "family_rehearsal_program",
    "rehearse_fault_sweep",
    "rehearse_stock_writer",
]

# Simulation erase block: 128 KiB. Chosen because it divides EVERY pinned
# intra-partition offset and partition size in both decoded family maps
# (and matches the erase size the /proc/mtd capture records). A simulation
# parameter, not a pinned stock fact — the live unit's erasesize comes
# from the runtime capture.
SIM_ERASE_BLOCK = 0x20000

CLASS_REHEARSAL_COMPLETE = "rehearsal_complete"
CLASS_POWER_LOSS_BEFORE_COMMIT = "power_loss_before_commit"
CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW = "power_loss_inside_commit_window"
CLASS_POWER_LOSS_AFTER_COMMIT = "power_loss_after_commit_verify_pending"
CLASS_REHEARSAL_FAILED = "rehearsal_failed"

# XIL partition sizes are unpinned (Zynq mtdparts live in the boot chain;
# no live /proc/mtd capture is held). The rehearsal still needs geometry,
# so it runs on this SYNTHETIC layout — erase-aligned, large enough to
# span every pinned sub-write offset (uImage @0x2000000 + 1 MiB payload
# ends 0x2100000 < mtd0 0x2200000). It proves sequence mechanics only.
SYNTHETIC_XIL_SIZES = {
    "mtd0": 0x2200000,
    "mtd1": 0x800000,
    "mtd2": 0x400000,
    "mtd3": 0x400000,
    "mtd4": 0x800000,
    "mtd5": 0x1000000,
    "mtd6": 0x1000000,
}
SYNTHETIC_XIL_LAYOUT_NOTE = (
    "SYNTHETIC XIL geometry — the stock partition sizes are NOT pinned by "
    "held evidence and are NOT guessed as stock facts; this layout only "
    "accommodates the pinned sub-write offsets so the SEQUENCE can be "
    "rehearsed. The live /proc/mtd capture (with the labels/sizes pinned "
    "into the corpus) remains a runtime gate before any bench unit."
)

# Synthetic member payloads (name == the lab payload filename). Lengths
# are rehearsal parameters, not pinned image sizes: the lab script sizes
# erases/verifies from the real capsule member files at run time.
XIL_REHEARSAL_MEMBERS = {
    "dcent-rootfs.image.gz": 0x400000,
    "dcent-BOOT.bin": 0x200000,
    "dcent-devicetree.dtb": 0x20000,
    "dcent-uImage": 0x100000,
}
BB_REHEARSAL_MEMBERS = {
    "dcent-nvdata-image": 0x1000000,
    "dcent-bootenv.img": 0x20000,
}


class RehearsalProgramError(RuntimeError):
    """The rehearsal program drifted from the typed writer contract."""


class SimNandError(RuntimeError):
    """A simulated NAND physics/bounds violation (the rehearsal failed)."""


@dataclass(frozen=True)
class RehearsalOp:
    """One atomic simulated operation (an erase or a write).

    ``commit=True`` ops are the commit window: from the first one, the
    bank may hold a state that no longer boots stock without rollback.
    """

    op: str  # "erase" | "write"
    partition: str
    offset: int
    length: int
    member: Optional[str]
    step_order: int
    commit: bool
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _merge_member_lengths(
    family_lengths: dict[str, int],
    member_lengths: Optional[dict[str, int]],
) -> dict[str, int]:
    lengths = dict(family_lengths)
    if member_lengths is not None:
        unknown = sorted(set(member_lengths) - set(lengths))
        if unknown:
            raise RehearsalProgramError(
                f"member length(s) for {unknown} — not members this family "
                "writes"
            )
        lengths.update(member_lengths)
    return lengths


def _xil_program(
    member_lengths: Optional[dict[str, int]] = None,
) -> tuple[RehearsalOp, ...]:
    lengths = _merge_member_lengths(XIL_REHEARSAL_MEMBERS, member_lengths)
    boot = lengths["dcent-BOOT.bin"]
    dtb = lengths["dcent-devicetree.dtb"]
    uimage = lengths["dcent-uImage"]
    return (
        RehearsalOp(
            "erase", "mtd1", 0x0, 0x800000, None, 1, False,
            "whole partition (flash_erase /dev/mtd1 0 0)",
        ),
        RehearsalOp(
            "write", "mtd1", 0x0, lengths["dcent-rootfs.image.gz"],
            "dcent-rootfs.image.gz", 1, False,
            "payload first: the boot chain is still stock",
        ),
        RehearsalOp(
            "erase", "mtd3", 0x0, 0x200000, None, 2, False,
            "erases BOTH sig slots (0x0 + 0x100000) — stale Bitmain sigs "
            "must not survive the transition; readback must be all-0xFF",
        ),
        RehearsalOp(
            "erase", "mtd0", 0x0, boot, None, 3, True,
            "BOOT.bin copy 1 of 3 — the commit window OPENS",
        ),
        RehearsalOp(
            "write", "mtd0", 0x0, boot, "dcent-BOOT.bin", 3, True,
            "copy 1 of 3, readback-verified before copy 2 is touched",
        ),
        RehearsalOp(
            "erase", "mtd0", 0x800000, boot, None, 3, True,
            "BOOT.bin copy 2 of 3",
        ),
        RehearsalOp(
            "write", "mtd0", 0x800000, boot, "dcent-BOOT.bin", 3, True,
            "copy 2 of 3, verified before copy 3",
        ),
        RehearsalOp(
            "erase", "mtd0", 0x1000000, boot, None, 3, True,
            "BOOT.bin copy 3 of 3",
        ),
        RehearsalOp(
            "write", "mtd0", 0x1000000, boot, "dcent-BOOT.bin", 3, True,
            "copy 3 of 3, verified before the dtb step",
        ),
        RehearsalOp(
            "erase", "mtd0", 0x1A00000, dtb, None, 4, True, "",
        ),
        RehearsalOp(
            "write", "mtd0", 0x1A00000, dtb, "dcent-devicetree.dtb",
            4, True, "",
        ),
        RehearsalOp(
            "erase", "mtd0", 0x2000000, uimage, None, 5, True,
            "commit window CLOSES after this member verifies",
        ),
        RehearsalOp(
            "write", "mtd0", 0x2000000, uimage, "dcent-uImage", 5, True,
            "the new chain is self-consistent once this readback passes",
        ),
    )


def _bb_program(
    member_lengths: Optional[dict[str, int]] = None,
) -> tuple[RehearsalOp, ...]:
    lengths = _merge_member_lengths(BB_REHEARSAL_MEMBERS, member_lengths)
    return (
        RehearsalOp(
            "erase", "mtd11", 0x0, 0x6000000, None, 1, False,
            "whole nvdata window (flash_erase /dev/mtd11 0 0); this "
            "consumes the stock /var/log/miner jffs2 — the verified "
            "backup holds it",
        ),
        RehearsalOp(
            "write", "mtd11", 0x0, lengths["dcent-nvdata-image"],
            "dcent-nvdata-image", 1, False,
            "factory boot chain untouched — the unit still boots stock",
        ),
        RehearsalOp(
            "erase", "mtd5", 0x0, 0x20000, None, 2, True,
            "the one-block commit window OPENS (stock env erased)",
        ),
        RehearsalOp(
            "write", "mtd5", 0x0, lengths["dcent-bootenv.img"],
            "dcent-bootenv.img", 2, True,
            "THE COMMIT POINT — only after the verified stock-env backup",
        ),
    )


def family_rehearsal_program(
    family: str,
    member_lengths: Optional[dict[str, int]] = None,
) -> tuple[RehearsalOp, ...]:
    """The ordered op program. ``member_lengths`` (from a capsule-member
    manifest) overrides the synthetic rehearsal lengths — whole-partition
    and pinned-geometry erases stay pinned; member-span erases track the
    member's erase-rounded flash length."""

    key = canonical_stock_family(family)
    if key == FAMILY_BB_AM335X:
        return _bb_program(member_lengths)
    return _xil_program(member_lengths)


def family_rehearsal_members(family: str) -> dict[str, int]:
    key = canonical_stock_family(family)
    return (
        dict(BB_REHEARSAL_MEMBERS)
        if key == FAMILY_BB_AM335X
        else dict(XIL_REHEARSAL_MEMBERS)
    )


_MTD_IN_TARGET = re.compile(r"mtd\d+")


def _contract_step_partitions(step: dict) -> set[str]:
    return set(_MTD_IN_TARGET.findall(step["target"]))


def assert_program_matches_contract(
    family: str,
    program: Optional[tuple[RehearsalOp, ...]] = None,
    members: Optional[dict[str, int]] = None,
) -> None:
    """Fail-closed drift check: the rehearsal program must touch exactly
    the partitions each contract write step names, with a step for every
    contract step, valid erase-before-write geometry, and commit flags
    that begin at the contract's commit step. ``members`` overrides the
    member length table (a capsule-member manifest's flash lengths) so a
    manifest-driven program is checked against the SAME rules. Raises
    :class:`RehearsalProgramError` on any drift."""

    key = canonical_stock_family(family)
    if members is None:
        members = family_rehearsal_members(key)
    else:
        # same merge semantics as the program builder: a member-length
        # override table patches the synthetic defaults, never replaces
        members = _merge_member_lengths(family_rehearsal_members(key), members)
    if program is None:
        program = family_rehearsal_program(key, member_lengths=members)
    contract = stock_first_install_writer_contract(key)
    steps = contract["write_steps"]

    step_orders = [s["order"] for s in steps]
    program_orders = sorted({o.step_order for o in program})
    if program_orders != step_orders:
        raise RehearsalProgramError(
            f"rehearsal program steps {program_orders} != contract steps "
            f"{step_orders} — the rehearsal drifted from the contract"
        )
    for step in steps:
        ops = [o for o in program if o.step_order == step["order"]]
        touched = {o.partition for o in ops}
        named = _contract_step_partitions(step)
        if touched != named:
            raise RehearsalProgramError(
                f"contract step {step['order']} targets {sorted(named)} "
                f"but the rehearsal touches {sorted(touched)}"
            )

    # geometry: every write needs a preceding covering erase, in partition
    # coordinates; every member length must match the member table; every
    # member must actually be written (a dropped final op is drift too).
    erased: list[tuple[str, int, int]] = []  # (partition, start, end)
    written_members: set[str] = set()
    for op in program:
        if op.offset % SIM_ERASE_BLOCK or op.length <= 0:
            raise RehearsalProgramError(
                f"{op.partition} {op.offset:#x}: misaligned op "
                "(every pinned offset is erase-block aligned)"
            )
        if op.op == "erase":
            if op.length % SIM_ERASE_BLOCK:
                raise RehearsalProgramError(
                    f"erase length {op.length:#x} is not erase-aligned"
                )
            erased.append((op.partition, op.offset, op.offset + op.length))
        elif op.op == "write":
            if op.member is None or op.length != members.get(op.member):
                raise RehearsalProgramError(
                    f"write at {op.partition} {op.offset:#x}: member "
                    f"{op.member!r} length does not match the member table"
                )
            written_members.add(op.member)
            end = op.offset + op.length
            if not any(
                p == op.partition and s <= op.offset and end <= e
                for p, s, e in erased
            ):
                raise RehearsalProgramError(
                    f"write at {op.partition} {op.offset:#x} has no "
                    "preceding covering erase (erase-before-write)"
                )
        else:
            raise RehearsalProgramError(f"unknown op kind {op.op!r}")
    missing = sorted(set(members) - written_members)
    if missing:
        raise RehearsalProgramError(
            f"member(s) {missing} are never written — the program is "
            "incomplete against the member table"
        )

    first_commit = next(o.step_order for o in program if o.commit)
    commit_step_text = " ".join(
        s["role"] for s in steps if s["order"] == first_commit
    )
    if "COMMIT POINT" not in commit_step_text.upper():
        raise RehearsalProgramError(
            f"rehearsal commit window opens at step {first_commit}, but "
            "the contract's commit-point step disagrees"
        )


def family_partition_bases(family: str) -> dict[str, int]:
    """Absolute device offsets per partition: BB from the dtb-pinned map;
    XIL cumulative over the SYNTHETIC layout (the lab script needs one
    contiguous device, so the reserve/geometry is per the family source)."""

    key = canonical_stock_family(family)
    if key == FAMILY_BB_AM335X:
        return {f"mtd{p.index}": p.offset for p in BB_STOCK_MAP.partitions}
    sizes = SYNTHETIC_XIL_SIZES
    bases: dict[str, int] = {}
    cursor = 0
    for index in range(len(XIL_STOCK_MAP.partitions)):
        name = f"mtd{index}"
        bases[name] = cursor
        cursor += sizes[name]
    return bases


# --- the simulated NAND bank ---------------------------------------------------------


def _tile(seed: str) -> bytes:
    """A deterministic 64 KiB tile (2048 chained sha256 digests)."""
    return b"".join(
        hashlib.sha256(f"{seed}:{i}".encode()).digest() for i in range(2048)
    )


_TILE_LEN = 64 * 1024


class SimNandDevice:
    """One simulated MTD partition: erase-block granularity, program-once
    bit physics (a write may only CLEAR bits — writing un-erased flash
    fails exactly like real NAND), seeded with deterministic STOCK bytes."""

    def __init__(self, name: str, size: int, erase_block: int = SIM_ERASE_BLOCK):
        if size <= 0 or size % erase_block:
            raise SimNandError(
                f"{name}: size {size:#x} is not erase-aligned"
            )
        self.name = name
        self.size = size
        self.erase_block = erase_block
        tile = _tile(f"STOCK:{name}")
        self._tile = tile
        self._data = bytearray(tile * (size // _TILE_LEN))
        if size % _TILE_LEN:
            self._data += tile[: size % _TILE_LEN]

    # -- stock-byte regeneration (what pristine stock holds at a span) ------
    def stock_bytes(self, offset: int, length: int) -> bytes:
        # the seed is the tile repeated from absolute position 0, so the
        # pristine byte at any position p is tile[p % 64 KiB]
        self._bounds(offset, length)
        tile = self._tile
        out = bytearray()
        pos = 0
        while pos < length:
            phase = (offset + pos) % _TILE_LEN
            chunk = tile[phase : phase + min(length - pos, _TILE_LEN - phase)]
            out += chunk
            pos += len(chunk)
        return bytes(out)

    def _bounds(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise SimNandError(
                f"{self.name}: span {offset:#x}+{length:#x} exceeds size "
                f"{self.size:#x}"
            )

    def erase(self, offset: int, length: int) -> None:
        self._bounds(offset, length)
        if offset % self.erase_block or length % self.erase_block:
            raise SimNandError(
                f"{self.name}: erase {offset:#x}/{length:#x} is not "
                "erase-block aligned"
            )
        self._data[offset : offset + length] = b"\xff" * length

    def write(self, offset: int, data: bytes) -> None:
        length = len(data)
        self._bounds(offset, length)
        if offset % self.erase_block:
            raise SimNandError(
                f"{self.name}: write offset {offset:#x} is not erase-block "
                "aligned (every pinned decode offset is)"
            )
        span = bytes(self._data[offset : offset + length])
        # Strict erase-before-write discipline, deliberately stricter than
        # raw bit physics: raw NAND would silently AND-corrupt a write to
        # un-erased flash (zeros always "succeed") — the rehearsal must
        # fail LOUDLY on exactly that program bug instead.
        if span.count(0xFF) != length:
            dirty = next(i for i, b in enumerate(span) if b != 0xFF)
            raise SimNandError(
                f"{self.name}: write at {offset:#x} programs non-erased "
                f"flash (byte {offset + dirty:#x} is not 0xFF) — "
                "erase-before-write discipline violated"
            )
        self._data[offset : offset + length] = data

    def read(self, offset: int, length: int) -> bytes:
        self._bounds(offset, length)
        return bytes(self._data[offset : offset + length])

    def is_stock(self, offset: int, length: int) -> bool:
        return self.read(offset, length) == self.stock_bytes(offset, length)

    def is_all_ff(self, offset: int, length: int) -> bool:
        return self.read(offset, length).count(0xFF) == length

    def snapshot(self) -> bytes:
        return bytes(self._data)

    def matches_snapshot(self, snapshot: bytes) -> bool:
        return bytes(self._data) == snapshot


class SimNandBank:
    """The per-family simulated array (one device per partition)."""

    def __init__(
        self,
        family: str,
        devices: dict[str, SimNandDevice],
        layout_source: str,
        layout_note: str,
        erase_block: int = SIM_ERASE_BLOCK,
    ):
        self.family = family
        self.devices = devices
        self.layout_source = layout_source
        self.layout_note = layout_note
        self.erase_block = erase_block

    def __getitem__(self, name: str) -> SimNandDevice:
        return self.devices[name]


def build_rehearsal_bank(family: str) -> SimNandBank:
    """BB: the dtb-pinned geometry, exact. XIL: the SYNTHETIC layout with
    the runtime-pin gate note attached to every rehearsal payload."""

    key = canonical_stock_family(family)
    if key == FAMILY_BB_AM335X:
        devices = {
            f"mtd{p.index}": SimNandDevice(f"mtd{p.index}", p.size)
            for p in BB_STOCK_MAP.partitions
        }
        return SimNandBank(
            key, devices, "dtb-pinned (128 MiB, every size exact)", ""
        )
    devices = {
        f"mtd{p.index}": SimNandDevice(
            f"mtd{p.index}", SYNTHETIC_XIL_SIZES[f"mtd{p.index}"]
        )
        for p in XIL_STOCK_MAP.partitions
    }
    return SimNandBank(
        key, devices, "synthetic (XIL sizes unpinned — sequence rehearsal)",
        SYNTHETIC_XIL_LAYOUT_NOTE,
    )


# --- payloads + the rehearsal executor ------------------------------------------------


def _synthetic_payload(name: str, length: int) -> bytes:
    tile = _tile(f"DCENT:{name}")
    whole, tail = divmod(length, _TILE_LEN)
    data = tile * whole
    if tail:
        data += tile[:tail]
    return data


@dataclass(frozen=True)
class RehearsalRun:
    kind: str = "stock_writer_nandsim_rehearsal"
    family: str = ""
    layout_source: str = ""
    synthetic_layout_note: str = ""
    erase_block: int = SIM_ERASE_BLOCK
    payload_provenance: str = "synthetic_rehearsal_members"
    program_length: int = 0
    ops: tuple[dict, ...] = ()
    fault_cut: Optional[int] = None
    classification: str = ""
    notes: tuple[str, ...] = ()
    preserved_stock: tuple[dict, ...] = ()
    marker_check: Optional[dict] = None
    all_verifies_green: bool = False
    rollback: Optional[dict] = None
    error: Optional[str] = None
    simulation: bool = True
    device_contact: str = "none"
    network_contact: str = "none"
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    live_executor: str = "not_built"

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "family": self.family,
            "layout_source": self.layout_source,
            "synthetic_layout_note": self.synthetic_layout_note,
            "erase_block": self.erase_block,
            "payload_provenance": self.payload_provenance,
            "program_length": self.program_length,
            "ops": list(self.ops),
            "fault_cut": self.fault_cut,
            "classification": self.classification,
            "notes": list(self.notes),
            "preserved_stock": list(self.preserved_stock),
            "marker_check": self.marker_check,
            "all_verifies_green": self.all_verifies_green,
            "rollback": self.rollback,
            "error": self.error,
            "simulation": self.simulation,
            "device_contact": self.device_contact,
            "network_contact": self.network_contact,
            "authorizes_execution": self.authorizes_execution,
            "persistent_write_authorized": self.persistent_write_authorized,
            "live_executor": self.live_executor,
        }


def _payloads(
    program: tuple[RehearsalOp, ...],
    member_bytes: Optional[dict[str, bytes]] = None,
) -> dict[str, bytes]:
    """The payload per member: REAL member bytes 0xFF-padded to the op's
    flash length (nandwrite -p models the same padding) when a
    capsule-member manifest provided them, else the deterministic
    synthetic tile."""

    if member_bytes is not None:
        expected = {
            op.member for op in program if op.op == "write" and op.member
        }
        missing = sorted(expected - set(member_bytes))
        if missing:
            raise ValueError(
                f"member_bytes is missing payload(s) {missing} for this program"
            )
    cache: dict[str, bytes] = {}
    for op in program:
        if op.op == "write" and op.member and op.member not in cache:
            if member_bytes is not None:
                data = member_bytes[op.member]
                if len(data) > op.length:
                    raise ValueError(
                        f"{op.member}: {len(data)} real bytes exceed the "
                        f"op flash length {op.length:#x} (the manifest's "
                        "erase rounding disagrees with the program)"
                    )
                cache[op.member] = data + b"\xff" * (op.length - len(data))
            else:
                cache[op.member] = _synthetic_payload(op.member, op.length)
    return cache


def _preserved_check(
    bank: SimNandBank, write_partitions: set[str]
) -> tuple[dict, ...]:
    results = []
    for name in sorted(bank.devices, key=lambda n: int(n[3:])):
        if name in write_partitions:
            continue
        device = bank.devices[name]
        results.append(
            {
                "partition": name,
                "bytes": hex(device.size),
                "stock_byte_identical": device.is_stock(0, device.size),
            }
        )
    return tuple(results)


def _marker_check(bank: SimNandBank) -> dict:
    device = bank.devices["mtd0"]
    ok = device.is_stock(0x1B00000, SIM_ERASE_BLOCK)
    return {
        "block": "mtd0 @ 0x1B00000",
        "stock_byte_identical": ok,
        "note": (
            "the stock two-reboot marker block is deliberately NEVER "
            "written by the DCENT writer (arming it is Bitmain's signed "
            "rail, CLOSED BY KEY)"
        ),
    }


def _region_state(
    bank: SimNandBank,
    partition: str,
    offset: int,
    length: int,
    payload: Optional[bytes],
) -> str:
    device = bank.devices[partition]
    span = device.read(offset, length)
    if payload is not None and span == payload:
        return "dcent-bytes-verified"
    if span.count(0xFF) == length:
        return "erased-not-written"
    return "stock-bytes"


def _member_spans(
    program: tuple[RehearsalOp, ...]
) -> dict[str, list[tuple[str, int, int]]]:
    """Per-member write spans (partition, offset, length) AS THE PROGRAM
    DEFINES THEM — manifest-driven lengths included, never the synthetic
    defaults assumed."""

    spans: dict[str, list[tuple[str, int, int]]] = {}
    for op in program:
        if op.op == "write" and op.member:
            spans.setdefault(op.member, []).append(
                (op.partition, op.offset, op.length)
            )
    return spans


def _classify_fault(
    family: str,
    program: tuple[RehearsalOp, ...],
    cut: int,
    bank: SimNandBank,
    payloads: dict[str, bytes],
) -> tuple[str, tuple[str, ...]]:
    commit_seqs = [i for i, o in enumerate(program, start=1) if o.commit]
    first, last = commit_seqs[0], commit_seqs[-1]
    is_bb = family == FAMILY_BB_AM335X
    spans = _member_spans(program)

    if cut == 0:
        bucket = CLASS_POWER_LOSS_BEFORE_COMMIT
        notes = [
            "power lost before the first op — nothing was written; the "
            "whole bank verifies stock-byte-identical"
        ]
        return bucket, tuple(notes)

    if cut < first:
        bucket = CLASS_POWER_LOSS_BEFORE_COMMIT
    elif cut >= last:
        bucket = CLASS_POWER_LOSS_AFTER_COMMIT
    else:
        bucket = CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW

    notes: list[str] = []
    if is_bb:
        part, off, length = spans["dcent-nvdata-image"][0]
        state = _region_state(
            bank, part, off, length, payloads["dcent-nvdata-image"]
        )
        if state == "dcent-bytes-verified":
            notes.append(
                "mtd11 nvdata window holds the verified DCENT image; the "
                "factory boot chain is stock-byte-identical, so the unit "
                "still boots stock per the contract's own atomicity claim"
            )
            notes.append(
                "honest cost: the stock /var/log/miner jffs2 lived on "
                "mtd11 and is already consumed — the verified full-NAND "
                "backup holds it"
            )
        elif state == "erased-not-written":
            notes.append(
                "mtd11 was erased but the DCENT image did not land — "
                "re-run safe (boot chain untouched)"
            )
        if bucket == CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW:
            env_part, env_off, env_len = spans["dcent-bootenv.img"][0]
            env_state = _region_state(
                bank, env_part, env_off, env_len, payloads["dcent-bootenv.img"]
            )
            notes.append(
                f"{env_part} bootenv is {env_state} — this is the ENTIRE "
                "commit window (one erase block); rollback = the verified "
                "bootenv backup restore"
            )
    else:
        boot_spans = sorted(spans["dcent-BOOT.bin"], key=lambda s: s[1])
        for label, (part, off, length) in zip(
            ("copy 1", "copy 2", "copy 3"), boot_spans
        ):
            state = _region_state(
                bank, part, off, length, payloads["dcent-BOOT.bin"]
            )
            notes.append(f"BOOT.bin {label} @ {off:#x}: {state}")
        for member, label in (
            ("dcent-devicetree.dtb", "dtb"),
            ("dcent-uImage", "uImage"),
        ):
            part, off, length = spans[member][0]
            state = _region_state(bank, part, off, length, payloads[member])
            notes.append(f"{label} @ {off:#x}: {state}")
        if bucket == CLASS_POWER_LOSS_BEFORE_COMMIT:
            notes.append(
                "mtd0 boot chain verified stock-byte-identical — the "
                "mtd1 rootfs (+ erased mtd3 sigs) changes are re-runnable"
            )
            notes.append(
                "NOT a still-boots-stock claim: stock chain + DCENT "
                "rootfs is an unproven boot state (the contract orders "
                "payload-first to shrink the window; recovery is the "
                "verified full-NAND backup + the AM2 SD recovery image)"
            )
        elif bucket == CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW:
            notes.append(
                "power lost INSIDE the mtd0 commit window — this is the "
                "window the one-verified-copy-at-a-time ordering bounds; "
                "recovery is the verified full-NAND backup"
            )
    return bucket, tuple(notes)


def rehearse_stock_writer(
    family: str,
    fault_after_ops: Optional[int] = None,
    rollback_proof: bool = False,
    member_lengths: Optional[dict[str, int]] = None,
    member_bytes: Optional[dict[str, bytes]] = None,
    payload_provenance: str = "synthetic_rehearsal_members",
) -> RehearsalRun:
    """Execute the family's writer-contract op program on the simulated
    bank: erase/write with per-op readback verification, the preserved-
    partition mechanical checks, the XIL marker check, optional power-loss
    fault after ``fault_after_ops`` ops, and an optional rollback proof
    (restore the pristine stock snapshot and verify byte equality).

    ``member_lengths`` / ``member_bytes`` come from a capsule-member
    manifest (``core/stock_writer_manifest.py``): lengths drive the op
    program, real bytes (digest-verified by the caller) replace the
    synthetic payloads, and ``payload_provenance`` records which arm ran.

    Pure simulation: no device, no network, no authorization."""

    key = canonical_stock_family(family)
    assert_program_matches_contract(key, members=member_lengths)
    program = family_rehearsal_program(key, member_lengths=member_lengths)
    payloads = _payloads(program, member_bytes=member_bytes)
    bank = build_rehearsal_bank(key)
    write_partitions = {o.partition for o in program}

    if fault_after_ops is not None and not (
        0 <= fault_after_ops < len(program)
    ):
        raise ValueError(
            f"fault_after_ops must be within [0, {len(program) - 1}] for "
            f"{key} (got {fault_after_ops})"
        )

    base = RehearsalRun(
        family=key,
        layout_source=bank.layout_source,
        synthetic_layout_note=bank.layout_note,
        erase_block=bank.erase_block,
        payload_provenance=payload_provenance,
        program_length=len(program),
    )

    ledger: list[dict] = []
    try:
        executed = program if fault_after_ops is None else program[:fault_after_ops]
        for seq, op in enumerate(executed, start=1):
            device = bank.devices[op.partition]
            if op.op == "erase":
                device.erase(op.offset, op.length)
                ok = device.is_all_ff(op.offset, op.length)
                detail = "readback all-0xFF" if ok else "READBACK NOT 0xFF"
            else:
                payload = payloads[op.member]
                device.write(op.offset, payload)
                ok = device.read(op.offset, op.length) == payload
                digest = hashlib.sha256(payload).hexdigest()[:16]
                detail = (
                    f"readback sha256:{digest}… == member"
                    if ok
                    else "READBACK MISMATCH"
                )
            ledger.append(
                {
                    "seq": seq,
                    "op": op.op,
                    "partition": op.partition,
                    "offset": f"{op.offset:#x}",
                    "length": f"{op.length:#x}",
                    "member": op.member,
                    "step": op.step_order,
                    "commit": op.commit,
                    "note": op.note,
                    "verified": ok,
                }
            )
            if not ok:
                raise SimNandError(
                    f"op {seq} ({op.op} {op.partition} @ {op.offset:#x}) "
                    f"failed verification: {detail}"
                )
    except SimNandError as exc:
        return RehearsalRun(
            **{
                **base.to_dict(),
                "ops": tuple(ledger),
                "classification": CLASS_REHEARSAL_FAILED,
                "error": str(exc),
                "preserved_stock": _preserved_check(bank, write_partitions),
                "marker_check": (
                    _marker_check(bank) if key == FAMILY_XIL_ZYNQ7007 else None
                ),
            }
        )

    if fault_after_ops is None:
        classification = CLASS_REHEARSAL_COMPLETE
        notes = [
            "every op readback-verified; the ordered sequence is "
            "mechanically executable end-to-end on simulated NAND",
        ]
        if key == FAMILY_XIL_ZYNQ7007:
            notes.append(
                "the mtd0 0x1B00000 marker block is untouched — the "
                "stock two-reboot rail was never armed"
            )
    else:
        classification, notes = _classify_fault(
            key, program, fault_after_ops, bank, payloads
        )

    preserved = _preserved_check(bank, write_partitions)
    marker = _marker_check(bank) if key == FAMILY_XIL_ZYNQ7007 else None

    rollback: Optional[dict] = None
    if rollback_proof:
        rollback_ledger: list[dict] = []
        pristine = {
            name: bank.devices[name].snapshot() for name in sorted(write_partitions)
        }
        for seq, name in enumerate(sorted(write_partitions), start=1):
            device = bank.devices[name]
            device.erase(0, device.size)
            device.write(0, pristine[name])
            ok = device.matches_snapshot(pristine[name])
            rollback_ledger.append(
                {
                    "seq": seq,
                    "partition": name,
                    "action": "erase whole + rewrite pristine stock snapshot",
                    "verified": ok,
                }
            )
            if not ok:
                raise SimNandError(
                    f"rollback of {name} did not restore the pristine bytes"
                )
        rollback = {
            "ops": rollback_ledger,
            "bank_matches_pristine": all(
                bank.devices[name].matches_snapshot(snap)
                for name, snap in pristine.items()
            ),
            "verdict": "rollback_verified (erase+rewrite restores stock bytes)",
        }

    return RehearsalRun(
        **{
            **base.to_dict(),
            "ops": tuple(ledger),
            "fault_cut": fault_after_ops,
            "classification": classification,
            "notes": tuple(notes),
            "preserved_stock": preserved,
            "marker_check": marker,
            "all_verifies_green": all(entry["verified"] for entry in ledger)
            and bool(ledger),
            "rollback": rollback,
        }
    )


def rehearse_fault_sweep(
    family: str,
    member_lengths: Optional[dict[str, int]] = None,
    member_bytes: Optional[dict[str, bytes]] = None,
    payload_provenance: str = "synthetic_rehearsal_members",
) -> tuple[dict, ...]:
    """One power-loss cut at every op boundary (0 .. program-1 ops
    executed). Each entry is classified against the family's atomicity
    model with the preserved-partition check re-run per cut. Manifest
    lengths/bytes pass through to every cut."""

    key = canonical_stock_family(family)
    program = family_rehearsal_program(key, member_lengths=member_lengths)
    entries = []
    for cut in range(len(program)):
        run = rehearse_stock_writer(
            key,
            fault_after_ops=cut,
            member_lengths=member_lengths,
            member_bytes=member_bytes,
            payload_provenance=payload_provenance,
        )
        entries.append(
            {
                "cut": cut,
                "ops_executed": cut,
                "bucket": run.classification,
                "notes": list(run.notes),
                "preserved_all_stock": all(
                    entry["stock_byte_identical"] for entry in run.preserved_stock
                ),
                "marker_stock": (
                    run.marker_check["stock_byte_identical"]
                    if run.marker_check
                    else None
                ),
            }
        )
    return tuple(entries)


# --- arm B: the lab nandsim script emitter ---------------------------------------------


def family_partition_sizes(family: str) -> dict[str, int]:
    """Per-partition sizes without building a bank: BB from the dtb-pinned
    map; XIL from the SYNTHETIC layout."""

    key = canonical_stock_family(family)
    if key == FAMILY_BB_AM335X:
        return {f"mtd{p.index}": p.size for p in BB_STOCK_MAP.partitions}
    return dict(SYNTHETIC_XIL_SIZES)


def emit_nandsim_rehearsal_script(
    family: str,
    nandsim_id_bytes: str,
    member_pins: Optional[dict[str, str]] = None,
    manifest_sha256: Optional[str] = None,
) -> str:
    """Emit the POSIX sh script that rehearses the same ordered sequence
    against a REAL nandsim device on a lab Linux host.

    Fail-closed by construction: the script refuses any device whose
    ``/sys/class/mtd/*/name`` is not ``nandsim``, any erasesize other than
    128 KiB, and any too-small geometry. It backs the whole device up
    first (the backup IS the rollback rail, restore mode rehearses it),
    verifies every write by readback sha256, and cmp-checks every
    preserved partition plus the XIL marker block against the backup. It
    never contains a miner address and it is never executed here —
    running it is lab work under the operator's eye.
    ``nandsim_id_bytes`` is passed through verbatim to the modprobe hint
    (a comment only — the script fail-closes on the resulting geometry,
    not on the id string).

    ``member_pins`` (a capsule-member manifest's per-member sha256 table
    + its ``manifest_sha256``) pins every member FILE digest: the script
    refuses to erase anything until each file matches its pin."""

    key = canonical_stock_family(family)
    program = family_rehearsal_program(key)
    members = family_rehearsal_members(key)
    bases = family_partition_bases(key)
    sizes = family_partition_sizes(key)
    # the device floor is the HIGHEST ABSOLUTE END any op or preserved
    # check touches (BB: the reserve span is not a partition, but the
    # nvdata erase still ends at the 128 MiB device end)
    device_floor = max(bases[n] + sizes[n] for n in bases)
    is_bb = key == FAMILY_BB_AM335X
    layout_line = (
        "dtb-pinned absolute offsets (128 MiB total, kernel->root reserve "
        "span included)"
        if is_bb
        else "SYNTHETIC absolute offsets — XIL stock sizes are unpinned "
        "(sequence rehearsal only; pin the live /proc/mtd into the corpus "
        "before any bench unit)"
    )

    lines = [
        "#!/bin/sh",
        "# LAB-ONLY nandsim rehearsal — generated by",
        f"#   dcent stock-nand-writer emit-rehearsal --family {key} \\",
        f"#     --nandsim-id '{nandsim_id_bytes}' > rehearse_{key}.sh",
        "#",
        "# This script ERASES AND REWRITES the mtd device it is pointed at.",
        "# It refuses to run against anything that is not a nandsim device.",
        "# NEVER point it at miner hardware. Lab/bench use is operator-gated.",
        "#",
        f"# family: {key}",
        f"# geometry: {layout_line}",
        f"# modprobe hint: modprobe nandsim id_bytes={nandsim_id_bytes}",
        "#   (the script fail-closes on the resulting name/erasesize/size,",
        "#    not on the id string)",
        "set -eu",
        "",
        "DEV=${1:?usage: $0 /dev/mtdN <payload_dir> <work_dir> [--restore]}",
        "PAYLOAD_DIR=${2:?missing payload dir (member files: "
        + " ".join(sorted(members))
        + ")}",
        "WORK=${3:?missing work dir (backup + dumps)}",
        "MODE=${4:-run}",
        "mkdir -p \"$WORK\"",
        "",
        "die() { echo \"REFUSING: $*\" >&2; exit 78; }",
        "",
        "# --- fail-closed device guards -------------------------------------------",
        "base=$(basename \"$DEV\")",
        '[ -r "/sys/class/mtd/$base/name" ] || die "$DEV is not an mtd device"',
        'name=$(cat "/sys/class/mtd/$base/name")',
        "[ \"$name\" = nandsim ] || die \"$DEV name is '$name', not nandsim "
        "(real NAND?)\"",
        "esz=$(cat \"/sys/class/mtd/$base/erasesize\")",
        '[ "$esz" -eq 131072 ] || die "erasesize $esz != 131072 (0x20000)"',
        "sz=$(cat \"/sys/class/mtd/$base/size\")",
        f'[ "$sz" -ge {device_floor} ] || die "device size $sz < {device_floor}"',
        "",
        "# --- the pristine whole-device backup IS the rollback rail ---------------",
        "BACKUP=\"$WORK/stock-whole.bin\"",
        'nanddump --notoob -f "$BACKUP" "$DEV"',
        "len=$(stat -c%s \"$BACKUP\")",
        "blocks=$(( (len + 131071) / 131072 ))",
        "",
        "# restore mode: the rollback rehearsal on real nandsim",
        'if [ "$MODE" = "--restore" ]; then',
        '  flash_erase -q "$DEV" 0 "$blocks"',
        '  nandwrite -p -q -s 0 "$DEV" "$BACKUP"',
        '  nanddump --notoob -f "$WORK/after-restore.bin" "$DEV"',
        '  cmp -s "$BACKUP" "$WORK/after-restore.bin" '
        '|| die "restore did not reproduce the backup byte-for-byte"',
        '  echo "restore verified byte-for-byte"',
        '  exit 0',
        "fi",
        "",
        "# --- payload existence checks (lengths come from the real members) ------",
    ]
    for member in sorted(members):
        lines.append(f'[ -f "$PAYLOAD_DIR/{member}" ] || die "missing {member}"')
    if member_pins:
        unknown = sorted(set(member_pins) - set(members))
        if unknown:
            raise ValueError(
                f"member pin(s) {unknown} are not members the {key} "
                "writer program writes"
            )
        missing_pins = sorted(set(members) - set(member_pins))
        if missing_pins:
            raise ValueError(
                f"member pin table is missing {missing_pins} — pin every "
                "member or none"
            )
        lines += [
            "",
            "# --- capsule manifest digest pins (fail closed BEFORE any erase) ---",
        ]
        if manifest_sha256:
            lines.append(f"# capsule manifest sha256: {manifest_sha256}")
        for member in sorted(members):
            pin = member_pins[member]
            lines.append(
                f'[ "$(sha256sum "$PAYLOAD_DIR/{member}" '
                f'| awk \'{{print $1}}\')" = "{pin}" ] '
                f'|| die "{member} sha256 does not match the capsule '
                f'manifest pin"'
            )

    lines += [
        "",
        "verify_write() { # abs offset, length, payload file",
        '  nanddump --notoob -s "$1" -l "$2" -f "$WORK/verify.bin" "$DEV"',
        '  want=$(sha256sum "$3" | awk \'{print $1}\')',
        '  got=$(sha256sum "$WORK/verify.bin" | awk \'{print $1}\')',
        '  [ "$want" = "$got" ] || die "readback mismatch at $1"',
        "}",
        "",
        "write_member() { # abs offset, member file",
        '  len=$(stat -c%s "$2")',
        "  blocks=$(( (len + 131071) / 131072 ))",
        '  flash_erase -q "$DEV" "$1" "$blocks"',
        '  nandwrite -p -q -s "$1" "$DEV" "$2"',
        '  verify_write "$1" "$len" "$2"',
        "}",
        "",
        "span_from_backup() { # out file, abs offset, length (erase-aligned)",
        "  bs=131072",
        "  skip=$(( $2 / bs ))",
        "  count=$(( $3 / bs ))",
        '  dd if="$BACKUP" of="$1" bs="$bs" skip="$skip" count="$count" 2>/dev/null',
        "}",
        "",
        "# --- the ordered program (one banner per contract step) -------------------",
    ]

    current_step = None
    for op in program:
        abs_off = bases[op.partition] + op.offset
        if op.step_order != current_step:
            current_step = op.step_order
            marker = "  [COMMIT WINDOW]" if op.commit else ""
            lines.append(f'echo "step {op.step_order}{marker}"')
        if op.op == "erase":
            blocks = op.length // SIM_ERASE_BLOCK
            comment = f" # {op.partition} erase {op.length:#x} bytes"
            if op.note:
                comment += f" — {op.note}"
            lines.append(f'flash_erase -q "$DEV" {abs_off:#x} {blocks}{comment}')
            if op.partition == "mtd3":
                lines.append(
                    f'nanddump --notoob -s {abs_off:#x} -l {op.length:#x} '
                    '-f "$WORK/ffcheck.bin" "$DEV"'
                )
                lines.append(
                    "[ \"$(tr -d '\\377' < \"$WORK/ffcheck.bin\" | wc -c)\" "
                    '-eq 0 ] || die "sig slots are not all-0xFF"'
                )
        else:
            comment = f" # {op.partition} {op.member}"
            if op.note:
                comment += f" — {op.note}"
            lines.append(
                f'write_member {abs_off:#x} "$PAYLOAD_DIR/{op.member}"{comment}'
            )

    lines += [
        "",
        "# --- preserved checks: untouched partitions must match the backup --------",
    ]
    write_partitions = {op.partition for op in program}
    for name in sorted(bases, key=lambda n: int(n[3:])):
        if name in write_partitions:
            continue
        base_off, size = bases[name], sizes[name]
        lines.append(
            f'nanddump --notoob -s {base_off:#x} -l {size:#x} '
            f'-f "$WORK/pres-{name}.bin" "$DEV"'
        )
        lines.append(
            f'span_from_backup "$WORK/orig-{name}.bin" {base_off:#x} {size:#x}'
        )
        lines.append(
            f'cmp -s "$WORK/pres-{name}.bin" "$WORK/orig-{name}.bin" '
            f'|| die "preserved {name} drifted from stock"'
        )

    if not is_bb:
        lines += [
            "",
            "# XIL: the stock marker block must be UNTOUCHED (arming the",
            "# two-reboot rail is Bitmain's signed lane — CLOSED BY KEY).",
            'nanddump --notoob -s 0x1B00000 -l 0x20000 -f "$WORK/marker.bin" "$DEV"',
            'span_from_backup "$WORK/orig-marker.bin" 0x1B00000 0x20000',
            'cmp -s "$WORK/marker.bin" "$WORK/orig-marker.bin" '
            '|| die "marker block changed — the writer must never touch it"',
        ]
    lines += [
        "",
        'echo "rehearsal complete: writes verified by readback sha256, '
        'preserved spans + marker cmp-verified against the backup"',
        "exit 0",
        "",
    ]
    return "\n".join(lines)
