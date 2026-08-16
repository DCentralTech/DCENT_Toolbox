# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed stock NAND maps + /proc/mtd matcher + the stage1 WRITER contract
for the two fully-decoded stock board families (the stock->DCENT_OS
first-install writer layer the capsule lanes were missing).

The 2026-08-15 desk decodes pinned both apply rails end-to-end from held
plaintext stock bytes (research/extractions/antminer-stock/s19jpro/
README.md):

* XIL (Zynq 7007) — SEVEN-partition single-slot stock, mtd0-mtd6, with
  Bitmain's own two-reboot atomicity (mtd6 staging volume -> one-block
  update-request marker on mtd0 -> ramdisk Update.sh applies mtd0/mtd1/
  mtd3/mtd5). Every intra-partition offset is pinned; the partition
  labels/sizes are NOT (Zynq mtdparts live in the boot chain, not a dtb,
  and no live /proc/mtd capture is held).
* BB (AM335x BeagleBone) — TWELVE-partition stock, mtd0-mtd11, pinned
  label+offset+size for every partition from the stock dtb
  ``gpmc/nand@0,0`` fixed-partitions (128 MiB total), with a LIVE
  direct-write apply (mtd4/6/7/8/10 written immediately in the running
  system — NO staging, NO marker, NO on-board fallback).

This module turns those decodes into mechanical data:

* :data:`STOCK_FAMILY_MAPS` — the typed per-family partition tables with
  roles (write target / preserve / staging / marker) and sub-write offsets.
* :func:`parse_proc_mtd` / :func:`match_stock_nand_map` — parse a live
  /proc/mtd capture and match it against the family map, fail-closed
  (BB strict on count+order+label+size; XIL strict on count, with the
  unpinned fields named as runtime-capture gates).
* :func:`stock_first_install_writer_contract` — the ordered write set,
  the COMMIT POINT, the per-family atomicity model, verification, and
  rollback the DCENT stage1 must implement (what the capsule builders
  build against).
* :func:`build_stock_first_install_writer_plan` — the plan-only ladder.

This module never imports a transport, contacts a miner, starts a
subprocess, writes a block device, or authorizes a persistent write.
The stock 22322 root foothold is TYPED here as access evidence, not as
an executable: running anything on a live miner is operator-gated.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Optional

__all__ = [
    "BB_PARTITION_COUNT",
    "FAMILY_BB_AM335X",
    "FAMILY_XIL_ZYNQ7007",
    "ProcMtdEntry",
    "STOCK_ROOT_FOOTHOLD_22322",
    "StockFamilyMap",
    "StockLayoutMatchReport",
    "StockMtdPartition",
    "StockSubWrite",
    "StockWriterPlan",
    "StockWriterPlanStage",
    "VERDICT_LAYOUT_CAPTURE_INVALID",
    "VERDICT_LAYOUT_MATCH",
    "VERDICT_LAYOUT_MISMATCH",
    "VERDICT_LAYOUT_MATCH_UNPINNED",
    "XIL_PARTITION_COUNT",
    "build_stock_first_install_writer_plan",
    "canonical_stock_family",
    "match_stock_nand_map",
    "parse_proc_mtd",
    "stock_family_map",
    "stock_first_install_writer_contract",
]

FAMILY_XIL_ZYNQ7007 = "xil-zynq7007"
FAMILY_BB_AM335X = "bb-am335x"

XIL_PARTITION_COUNT = 7
BB_PARTITION_COUNT = 12

VERDICT_LAYOUT_MATCH = "layout_match"
VERDICT_LAYOUT_MATCH_UNPINNED = "layout_match_unpinned"
VERDICT_LAYOUT_MISMATCH = "layout_mismatch"
VERDICT_LAYOUT_CAPTURE_INVALID = "layout_capture_invalid"

# Partition roles shared by the family maps.
ROLE_BOOT_CHAIN = "boot_chain"
ROLE_ROOTFS = "rootfs"
ROLE_SIG = "sig"
ROLE_SIG_BACKUP = "sig-backup"
ROLE_STAGING = "staging"
ROLE_MARKER = "update-marker"
ROLE_CONFIG = "config"
ROLE_LOG = "log"
ROLE_UPDATE_RAMDISK = "update-ramdisk"
ROLE_SPL = "spl"
ROLE_UBOOT = "u-boot"
ROLE_BOOTENV = "bootenv"
ROLE_FDT = "fdt"
ROLE_KERNEL = "kernel"
ROLE_FACTORY_RECOVERY = "factory-recovery"
ROLE_NVDATA_WINDOW = "nvdata-window"

# Per-family Bitmain ROOT public keys (/etc/bitmain.pub, RSA-2048 PEM).
# VERIFIED chains on held bytes; distinct per board family — this is why
# the signed-BMU upload lane is CLOSED BY KEY on both (Bitmain's private
# keys, not ours).
XIL_ROOT_PUBKEY_SHA256 = (
    "00b72c28c4f11f09f41f967bbf5ad9a91dd34d4b7eea1b41ed2925ddc46b5ff9"
)
BB_ROOT_PUBKEY_SHA256 = (
    "bba5d1c4603465e1f9bb60677a97d8e2078f909c63714f88ce1447a3d6bb6d6a"
)


@dataclass(frozen=True)
class StockMtdPartition:
    """One stock MTD partition as decoded. ``None`` label/offset/size =
    not pinned by held evidence (a runtime-capture gate, never a guess)."""

    index: int
    roles: tuple[str, ...]
    label: Optional[str] = None
    offset: Optional[int] = None
    size: Optional[int] = None
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class StockSubWrite:
    """An exact intra-partition write offset pinned by the decode."""

    partition: str
    offset: int
    payload: str
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class StockFamilyMap:
    key: str
    board_targets: tuple[str, ...]
    soc: str
    generations: str
    partitions: tuple[StockMtdPartition, ...]
    sub_writes: tuple[StockSubWrite, ...]
    apply_model: str
    volatile_root: bool
    single_firmware_slot: bool
    root_pubkey_sha256: str
    total_bytes: Optional[int] = None
    staging_partition: Optional[str] = None
    update_marker: Optional[str] = None
    persistent_mounts: tuple[tuple[str, str, str], ...] = ()
    layout_note: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "board_targets": list(self.board_targets),
            "soc": self.soc,
            "generations": self.generations,
            "partitions": [p.to_dict() for p in self.partitions],
            "sub_writes": [w.to_dict() for w in self.sub_writes],
            "apply_model": self.apply_model,
            "volatile_root": self.volatile_root,
            "single_firmware_slot": self.single_firmware_slot,
            "root_pubkey_sha256": self.root_pubkey_sha256,
            "total_bytes": self.total_bytes,
            "staging_partition": self.staging_partition,
            "update_marker": self.update_marker,
            "persistent_mounts": [list(m) for m in self.persistent_mounts],
            "layout_note": self.layout_note,
            "evidence": self.evidence,
        }


# --- XIL (Zynq 7007) stock map ----------------------------------------------------
# Decoded from updateporc.sh + ramdisk Update.sh of the held stock BMUs
# (s19jpro 20210515 sd2nand-zynq7007 + the 2022/2023 current-gen BMUs;
# rail identical 2021->2022). Partition labels/sizes are NOT pinned —
# Zynq mtdparts come from the boot chain, not a dtb, and no live
# /proc/mtd capture is held. Every WRITE offset below is pinned.

_XIL_PARTITIONS = (
    StockMtdPartition(
        index=0,
        roles=(ROLE_BOOT_CHAIN, ROLE_MARKER),
        note=(
            "BOOT.bin x3 @0x0/0x800000/0x1000000, devicetree.dtb "
            "@0x1A00000, uImage @0x2000000, one-block update-request "
            "marker @0x1B00000 — all inside mtd0"
        ),
    ),
    StockMtdPartition(
        index=1,
        roles=(ROLE_ROOTFS,),
        note=(
            "minerfs.image.gz — a RAMDISK image; / is VOLATILE (loaded "
            "by bootm), same persistence class as CV"
        ),
    ),
    StockMtdPartition(
        index=2,
        roles=(ROLE_CONFIG,),
        note="ubifs volume config_data mounted at /config (PRESERVE)",
    ),
    StockMtdPartition(
        index=3,
        roles=(ROLE_SIG, ROLE_SIG_BACKUP),
        note="sigImage @0x0 + backup copy @0x100000 (makeSigImg layout)",
    ),
    StockMtdPartition(
        index=4,
        roles=(ROLE_LOG,),
        note="ubifs volume misc mounted at /var/log/miner (PRESERVE)",
    ),
    StockMtdPartition(
        index=5,
        roles=(ROLE_UPDATE_RAMDISK,),
        note="the update ramdisk applied at boot when the marker is set",
    ),
    StockMtdPartition(
        index=6,
        roles=(ROLE_STAGING,),
        note=(
            "ubifs volume update_file — the WHOLE BMU is staged here "
            "before the marker arms the two-reboot apply"
        ),
    ),
)

_XIL_SUB_WRITES = (
    StockSubWrite("mtd0", 0x0, "BOOT.bin", "triple-redundant copy 1 of 3"),
    StockSubWrite("mtd0", 0x800000, "BOOT.bin", "triple-redundant copy 2 of 3"),
    StockSubWrite("mtd0", 0x1000000, "BOOT.bin", "triple-redundant copy 3 of 3"),
    StockSubWrite("mtd0", 0x1A00000, "devicetree.dtb", ""),
    StockSubWrite("mtd0", 0x2000000, "uImage", ""),
    StockSubWrite(
        "mtd0",
        0x1B00000,
        "update-request marker",
        "one erase block, armed by `flash_erase /dev/mtd0 0x1B00000 0x1`",
    ),
    StockSubWrite("mtd1", 0x0, "minerfs.image.gz", "whole-partition write"),
    StockSubWrite("mtd3", 0x0, "sigImage", "concatenated sigs + 0xFF pads"),
    StockSubWrite("mtd3", 0x100000, "sigImage backup", ""),
    StockSubWrite("mtd5", 0x0, "update.image.gz", "whole-partition write"),
)

XIL_STOCK_MAP = StockFamilyMap(
    key=FAMILY_XIL_ZYNQ7007,
    board_targets=("am2-s19jpro-zynq", "am2-s19jpro"),
    soc="Xilinx Zynq-7007S (single-core Cortex-A9)",
    generations=(
        "held stock decode: s19jpro 20210515 sd2nand-zynq7007 + 2022/23 "
        "current-gen BMUs (plain-S19 / S19 Pro AM2 stock layouts are NOT "
        "held — never assumed to match)"
    ),
    partitions=_XIL_PARTITIONS,
    sub_writes=_XIL_SUB_WRITES,
    apply_model=(
        "two-reboot staging+marker: stage whole BMU to mtd6, arm the "
        "mtd0 0x1B00000 marker, reboot; the ramdisk Update.sh verifies "
        "and applies mtd0/mtd1/mtd3/mtd5 — Bitmain's own atomicity"
    ),
    volatile_root=True,
    single_firmware_slot=True,
    root_pubkey_sha256=XIL_ROOT_PUBKEY_SHA256,
    update_marker="flash_erase /dev/mtd0 0x1B00000 0x1",
    persistent_mounts=(
        ("/config", "mtd2", "ubifs"),
        ("/var/log/miner", "mtd4", "ubifs"),
    ),
    layout_note=(
        "partition count/roles pinned by the rail scripts (mtd0-mtd6, 7 "
        "devices, every one with a role); labels/sizes unpinned — capture "
        "/proc/mtd on the exact unit and pin it into the corpus before "
        "the write contract finalizes"
    ),
    evidence=(
        "research/extractions/antminer-stock/s19jpro/README.md "
        "(XIL apply-rail decode, 2026-08-15)"
    ),
)

# --- BB (AM335x) stock map --------------------------------------------------------
# Every label/offset/size pinned from the stock dtb gpmc/nand@0,0
# fixed-partitions (128 MiB total). The kernel->root 0x780000-0x800000
# span is reserve, not a partition (invisible to /proc/mtd).

_BB_PARTITIONS = (
    StockMtdPartition(0, (ROLE_SPL,), "spl", 0x0, 0x20000),
    StockMtdPartition(1, (ROLE_SPL,), "spl_backup1", 0x20000, 0x20000),
    StockMtdPartition(2, (ROLE_SPL,), "spl_backup2", 0x40000, 0x20000),
    StockMtdPartition(3, (ROLE_SPL,), "spl_backup3", 0x60000, 0x20000),
    StockMtdPartition(4, (ROLE_UBOOT,), "u-boot", 0x80000, 0x1C0000),
    StockMtdPartition(5, (ROLE_BOOTENV,), "bootenv", 0x240000, 0x20000),
    StockMtdPartition(6, (ROLE_FDT,), "fdt", 0x260000, 0x20000),
    StockMtdPartition(7, (ROLE_KERNEL,), "kernel", 0x280000, 0x500000),
    StockMtdPartition(
        8, (ROLE_ROOTFS, ROLE_FACTORY_RECOVERY), "root", 0x800000, 0x1400000,
        note=(
            "gz-cpio initrd loaded by bootm — / is VOLATILE; doubles as "
            "the factory recovery rail (preserved by the DCENT transition)"
        ),
    ),
    StockMtdPartition(9, (ROLE_CONFIG,), "config", 0x1C00000, 0x200000),
    StockMtdPartition(
        10, (ROLE_SIG, ROLE_SIG_BACKUP), "sig", 0x1E00000, 0x200000,
        note="dual slot 0x0/0x100000; stock reads back the first 128 KiB",
    ),
    StockMtdPartition(
        11, (ROLE_NVDATA_WINDOW, ROLE_LOG), "nvdata", 0x2000000, 0x6000000,
        note=(
            "96 MiB — the transition window (competitor-proven bootable "
            "OS slot); also carries /var/log/miner jffs2 on stock"
        ),
    ),
)

_BB_SUB_WRITES = (
    StockSubWrite("mtd4", 0x0, "BOOT.bin (TI u-boot.img)", "whole-partition"),
    StockSubWrite("mtd6", 0x0, "devicetree.dtb", "whole-partition"),
    StockSubWrite("mtd7", 0x0, "uImage", "whole-partition"),
    StockSubWrite("mtd8", 0x0, "minerfs.image.gz (gz-cpio)", "whole-partition"),
    StockSubWrite("mtd10", 0x0, "sigImage", "slot 1"),
    StockSubWrite("mtd10", 0x100000, "sigImage backup", "slot 2"),
)

BB_STOCK_MAP = StockFamilyMap(
    key=FAMILY_BB_AM335X,
    board_targets=("am3-bb-s19jpro", "am3-bb"),
    soc="TI AM335x (BeagleBone Black class, A335BNLT)",
    generations="held stock decode: s19jpro 20210622 sd2nand-BBCtrl",
    partitions=_BB_PARTITIONS,
    sub_writes=_BB_SUB_WRITES,
    apply_model=(
        "LIVE direct-write: updateporc.sh writes mtd4/6/7/8/10 "
        "immediately in the running system — NO staging, NO marker, NO "
        "on-board fallback (interrupted OTA = SD reflash)"
    ),
    volatile_root=True,
    single_firmware_slot=True,
    root_pubkey_sha256=BB_ROOT_PUBKEY_SHA256,
    total_bytes=0x8000000,
    persistent_mounts=(
        ("/config", "mtd9", "jffs2"),
        ("/var/log/miner", "mtd11", "jffs2"),
    ),
    layout_note=(
        "every label/offset/size pinned from the stock dtb "
        "gpmc/nand@0,0 fixed-partitions (kernel end 0x780000 -> root "
        "0x800000 is reserve, invisible to /proc/mtd); the matcher "
        "enforces count+order+label+size exactly"
    ),
    evidence=(
        "research/extractions/antminer-stock/s19jpro/README.md "
        "(BB apply-rail decode, 2026-08-15)"
    ),
)

STOCK_FAMILY_MAPS = {
    FAMILY_XIL_ZYNQ7007: XIL_STOCK_MAP,
    FAMILY_BB_AM335X: BB_STOCK_MAP,
}

_FAMILY_ALIASES = {
    FAMILY_XIL_ZYNQ7007: FAMILY_XIL_ZYNQ7007,
    "xil": FAMILY_XIL_ZYNQ7007,
    "am2": FAMILY_XIL_ZYNQ7007,
    "am2-s19jpro-zynq": FAMILY_XIL_ZYNQ7007,
    "am2-s19jpro": FAMILY_XIL_ZYNQ7007,
    FAMILY_BB_AM335X: FAMILY_BB_AM335X,
    "bb": FAMILY_BB_AM335X,
    "am3-bb": FAMILY_BB_AM335X,
    "am3-bb-s19jpro": FAMILY_BB_AM335X,
}


def canonical_stock_family(family: str) -> str:
    """Fail-closed family canonicalizer (aliases -> the two decodes)."""

    key = family.strip().lower()
    if key not in _FAMILY_ALIASES:
        raise ValueError(
            f"unknown stock NAND family: {family!r} (known: "
            f"{FAMILY_XIL_ZYNQ7007} xil/am2 aliases, "
            f"{FAMILY_BB_AM335X} bb/am3-bb aliases)"
        )
    return _FAMILY_ALIASES[key]


def stock_family_map(family: str) -> StockFamilyMap:
    return STOCK_FAMILY_MAPS[canonical_stock_family(family)]


# --- /proc/mtd parser + matcher ---------------------------------------------------


@dataclass(frozen=True)
class ProcMtdEntry:
    index: int
    size: int
    erasesize: int
    name: str

    def to_dict(self) -> dict:
        return asdict(self)


# Real /proc/mtd line: `mtd0: 00020000 00020000 "spl"`
_PROC_MTD_LINE = re.compile(
    r'^mtd(\d+):\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+"(.*)"\s*$'
)


def parse_proc_mtd(text: str) -> tuple[ProcMtdEntry, ...]:
    """Parse a live /proc/mtd capture. Fail-closed: any non-blank line
    that is not an exact ``mtdN: SIZE ERASESIZE "name"`` row, any
    duplicate, or any index not starting at 0 and strictly increasing
    raises ValueError (a malformed capture never becomes a match)."""

    entries: list[ProcMtdEntry] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _PROC_MTD_LINE.match(line)
        if match is None:
            raise ValueError(
                f"line {lineno} is not a /proc/mtd row: {raw_line!r}"
            )
        index = int(match.group(1), 10)
        if entries and index != entries[-1].index + 1:
            raise ValueError(
                f"line {lineno}: mtd{index} does not follow "
                f"mtd{entries[-1].index} (indices must start at 0 and "
                "strictly increase)"
            )
        if not entries and index != 0:
            raise ValueError(f"line {lineno}: first row must be mtd0")
        entries.append(
            ProcMtdEntry(
                index=index,
                size=int(match.group(2), 16),
                erasesize=int(match.group(3), 16),
                name=match.group(4),
            )
        )
    if not entries:
        raise ValueError("capture contains no /proc/mtd rows")
    return tuple(entries)


@dataclass(frozen=True)
class StockLayoutMatchReport:
    verdict: str
    family: str
    failures: tuple[str, ...] = ()
    unpinned: tuple[str, ...] = ()
    entries: tuple[ProcMtdEntry, ...] = ()

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "family": self.family,
            "failures": list(self.failures),
            "unpinned": list(self.unpinned),
            "entries": [e.to_dict() for e in self.entries],
        }


def match_stock_nand_map(proc_mtd_text: str, family: str) -> StockLayoutMatchReport:
    """Match a live /proc/mtd capture against a decoded family map.

    Fail-closed: unknown family raises; malformed capture yields
    ``layout_capture_invalid``; any pinned-field delta yields
    ``layout_mismatch`` naming the exact row. XIL verdicts are
    ``layout_match_unpinned`` (count/roles proven; labels/sizes are
    runtime-pin gates) — honest, not a full match. Offsets are NOT
    verifiable from /proc/mtd (it has no offset column) and eraseblock
    size is recorded, not enforced.
    """

    key = canonical_stock_family(family)
    try:
        entries = parse_proc_mtd(proc_mtd_text)
    except ValueError as exc:
        return StockLayoutMatchReport(
            verdict=VERDICT_LAYOUT_CAPTURE_INVALID,
            family=key,
            failures=(f"capture is not parseable /proc/mtd: {exc}",),
        )

    spec = STOCK_FAMILY_MAPS[key]
    failures: list[str] = []
    unpinned: list[str] = []

    if len(entries) != len(spec.partitions):
        failures.append(
            f"partition count {len(entries)} != decoded "
            f"{len(spec.partitions)} (mtd0-mtd{len(spec.partitions) - 1})"
        )
    for part in spec.partitions:
        if part.index >= len(entries):
            break
        entry = entries[part.index]
        if part.label is not None and entry.name != part.label:
            failures.append(
                f"mtd{part.index}: label {entry.name!r} != pinned "
                f"{part.label!r}"
            )
        elif part.label is None:
            unpinned.append(
                f"mtd{part.index}: label {entry.name!r} recorded (not "
                "pinned by held evidence — pin into the corpus)"
            )
        if part.size is not None and entry.size != part.size:
            failures.append(
                f"mtd{part.index}: size {entry.size:#x} != pinned "
                f"{part.size:#x}"
            )
        elif part.size is None:
            unpinned.append(
                f"mtd{part.index}: size {entry.size:#x} recorded (not "
                "pinned by held evidence — pin into the corpus)"
            )

    if failures:
        return StockLayoutMatchReport(
            verdict=VERDICT_LAYOUT_MISMATCH,
            family=key,
            failures=tuple(failures),
            entries=entries,
        )
    verdict = (
        VERDICT_LAYOUT_MATCH
        if not unpinned
        else VERDICT_LAYOUT_MATCH_UNPINNED
    )
    return StockLayoutMatchReport(
        verdict=verdict,
        family=key,
        unpinned=tuple(unpinned),
        entries=entries,
    )


# --- the stock root foothold, typed once -------------------------------------------

STOCK_ROOT_FOOTHOLD_22322 = {
    "name": "stock update-daemon DaemonConfused foothold (b)",
    "binary": "/usr/sbin/update-daemon (update-daemon.c; argv[0] dispatch)",
    "binary_sizes": {
        FAMILY_XIL_ZYNQ7007: "9,660 B (both held generations)",
        FAMILY_BB_AM335X: "7,240 B (daemons/daemonc are symlinks to it)",
    },
    "server": (
        "daemons = TCP server on 127.0.0.1:22322; recv() -> system() "
        "AS ROOT ('Shell Exec Successfully!', 'Come On WUHAN', "
        "'Cannot Find Command!')"
    ),
    "client": "daemonc = client; the stock rail sends '/usr/sbin/updateporc.sh <path>'",
    "evidence": (
        "a STOCK binary on BOTH decoded families — desk-proven on held "
        "plaintext bytes (2026-08-15 decodes), never executed"
    ),
    "signed_bmu_lane": (
        "CLOSED BY KEY: stock FileParser verifies the Bitmain RSA chain "
        "(root pubkeys sha256 xil=00b72c28..., bb=bba5d1c4... — distinct "
        "per-family roots, CRL-aware); we hold no Bitmain private key"
    ),
    "constraint": (
        "typed as ACCESS evidence only; executing anything on a live "
        "miner is operator-gated exactly like every stock-unlock lane"
    ),
}


# --- the stage1 writer contract -----------------------------------------------------


def _xil_write_steps() -> tuple[dict, ...]:
    return (
        {
            "order": 1,
            "target": "mtd1 @ 0x0",
            "action": "flash_erase /dev/mtd1 0 0 + nandwrite -p -s 0 <rootfs member>",
            "role": "DCENT rootfs image (per the capsule manifest)",
            "verify": "nanddump readback == member sha256",
        },
        {
            "order": 2,
            "target": "mtd3 @ 0x0 + 0x100000",
            "action": "erase BOTH sig slots (the Bitmain sigImage is not "
            "DCENT state; stale sigs must not survive the transition)",
            "role": "invalidate",
            "verify": "readback all-0xFF",
        },
        {
            "order": 3,
            "target": "mtd0 @ 0x0 / 0x800000 / 0x1000000",
            "action": "write BOOT.bin to all THREE redundant copies, in "
            "offset order, one erase+write+readback at a time",
            "role": "DCENT boot chain (commit point BEGINS here)",
            "verify": "per-copy readback == member sha256 before the next copy",
        },
        {
            "order": 4,
            "target": "mtd0 @ 0x1A00000",
            "action": "write the DCENT dtb member",
            "role": "boot chain",
            "verify": "readback == member sha256",
        },
        {
            "order": 5,
            "target": "mtd0 @ 0x2000000",
            "action": "write the DCENT uImage member (COMMIT POINT ends "
            "here — the new chain is self-consistent)",
            "role": "boot chain",
            "verify": "readback == member sha256, then reboot",
        },
    )


def _bb_write_steps() -> tuple[dict, ...]:
    return (
        {
            "order": 1,
            "target": "mtd11 nvdata @ 0x0",
            "action": "flash_erase /dev/mtd11 0 0 + nandwrite -p the "
            "DCENT kernel+rootfs image (the nvdata-window mechanism)",
            "role": "DCENT OS image — factory boot chain untouched, the "
            "unit still boots stock after this step",
            "verify": "nanddump readback == member sha256",
        },
        {
            "order": 2,
            "target": "mtd5 bootenv @ 0x0",
            "action": "write the full-partition U-Boot env image (CRC "
            "header) that selects the DCENT image — ONLY after the "
            "verified full-partition backup of the stock env",
            "role": "boot selector — THE COMMIT POINT",
            "verify": "readback == prepared env image sha256",
        },
    )


_XIL_ATOMICITY = (
    "single-shot ordered write: stock's own two-reboot atomicity "
    "(mtd6 staging + mtd0 marker + ramdisk Update.sh) is CLOSED to a "
    "DCENT writer (it requires a Bitmain-signed BMU), so the writer "
    "orders payload-first / boot-chain-last to shrink the damaging "
    "interruption window; BOOT.bin redundancy is written one verified "
    "copy at a time; recovery for any interruption is the verified "
    "full-NAND backup + the AM2 SD recovery image"
)

_BB_ATOMICITY = (
    "strictly better than stock's own apply (live direct-write with NO "
    "on-board fallback): every step before the bootenv write leaves the "
    "factory boot chain (mtd4/6/7/8) intact and the unit booting stock; "
    "the one-block bootenv write is the entire commit window; rollback "
    "is the verified bootenv backup restore or the mtd8 factory "
    "recovery via the SD flasher"
)

_XIL_ROLLBACK = (
    "verified full-NAND backup (every mtd0-mtd6 partition, SHA-256 "
    "readback) + the AM2 SD recovery image physically in hand; env "
    "changes, if any, via fw_setenv ONLY (pl35x weak-ECC doctrine — "
    "raw writes to the env partition are forbidden)"
)

_BB_ROLLBACK = (
    "verified full-partition bootenv backup (restore = un-commit) + "
    "mtd8 factory recovery applied via the stock SD flasher "
    "(updateporc.sh /mnt/mmc/bin/update.bmu on the SD ramdisk) + the "
    "full-NAND backup; BB ships no fw_setenv — the full-partition env "
    "image write is the documented AM335x exception (BCH-8 GPMC NAND, "
    "not the AM2 pl35x weak-ECC env)"
)


def stock_first_install_writer_contract(family: str) -> dict:
    """The typed stage1 WRITER contract for one decoded stock family.

    This is what the DCENT first-install capsule stage1 (and the bench
    nandsim rehearsal) must implement — ordered write set, commit point,
    atomicity model, verification, rollback. Plan-only: it authorizes
    no execution and binds no install method.
    """

    key = canonical_stock_family(family)
    spec = STOCK_FAMILY_MAPS[key]
    is_bb = key == FAMILY_BB_AM335X
    write_steps = _bb_write_steps() if is_bb else _xil_write_steps()
    return {
        "kind": "stock_nand_writer_contract",
        "family": key,
        "board_targets": list(spec.board_targets),
        "soc": spec.soc,
        "nand_map": spec.to_dict(),
        "access": STOCK_ROOT_FOOTHOLD_22322,
        "ssh_posture": (
            "stock SSH is miner-only (dropbear -w, root shadow locked); "
            "root on stock = the 22322 daemon or local console"
            if is_bb
            else "the stock CGI rail (upgrade.cgi) + the same 22322 "
            "daemon; stock SSH posture per the stock-unlock lane for the "
            "probed label"
        ),
        "closed_by_key": (
            "the signed-BMU upload lane is CLOSED BY KEY on this family "
            f"(root pubkey sha256 {spec.root_pubkey_sha256} — Bitmain's "
            "private key, CRL-aware chain); the DCENT path rides the "
            "stock 22322 foothold for root, then writes NAND directly"
        ),
        "write_steps": list(write_steps),
        "commit_point": (
            "the mtd5 bootenv write (step 2) — everything before it "
            "leaves the unit booting stock"
            if is_bb
            else "the mtd0 boot-chain writes (steps 3-5), ordered "
            "payload-first so every earlier interruption is re-runnable"
        ),
        "atomicity_model": _BB_ATOMICITY if is_bb else _XIL_ATOMICITY,
        "rollback": _BB_ROLLBACK if is_bb else _XIL_ROLLBACK,
        "verification": (
            "every written member is read back (nanddump) and compared "
            "to its sha256 before the next step; erase steps read back "
            "all-0xFF; no reboot is issued by the writer before every "
            "verification passes"
        ),
        "preserved": (
            ["mtd7 kernel + mtd8 factory recovery (the rollback rail)",
             "mtd9 /config (jffs2) — migrate, never overwrite"]
            if is_bb
            else ["mtd2 /config (ubifs config_data)", "mtd4 /var/log/miner (ubifs misc)"]
        ),
        "rehearsal": (
            "the offline simulated-NAND arm is built: `dcent "
            "stock-nand-writer rehearse --family <family> --sweep "
            "--rollback-proof` executes the exact sequence with a "
            "power-loss cut at every op boundary, each classified "
            "against this atomicity model; the lab nandsim script is "
            "`dcent stock-nand-writer emit-rehearsal`; the bench "
            "capstone remains operator-gated"
        ),
        "manifest": (
            "the payload side is typed: `dcent stock-nand-writer manifest "
            "--family <family> --from-dir <dir>` builds the sha256-pinned "
            "capsule-member manifest (per-member digest, byte size, the "
            "erase-rounded on-flash length, the write targets, and the "
            "on-flash ceilings — the BB bootenv member must round to "
            "EXACTLY one erase block, the XIL dtb member may never reach "
            "the 0x1B00000 marker block); `--manifest` drives the "
            "rehearsal op lengths and `--payloads-dir` reuses the REAL "
            "digest-verified member bytes; `emit-rehearsal --manifest` "
            "pins the same digests into the lab script. This is the seam "
            "the first-install capsule builder emits against"
        ),
        "authorizes_execution": False,
        "plan_only": True,
        "persistent_write_authorized": False,
        "device_contact": "none",
        "network_contact": "none",
        "live_executor": "not_built",
    }


# --- the plan-only ladder ------------------------------------------------------------


@dataclass(frozen=True)
class StockWriterPlanStage:
    order: int
    name: str
    state: str
    plan_command: str
    gate: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class StockWriterPlan:
    kind: str = "stock_nand_writer_plan"
    family: str = ""
    board_targets: tuple[str, ...] = ()
    nand_map: dict = field(default_factory=dict)
    layout: Optional[dict] = None
    access: dict = field(default_factory=dict)
    write_steps: tuple[dict, ...] = ()
    commit_point: str = ""
    atomicity_model: str = ""
    rollback: str = ""
    stages: tuple[StockWriterPlanStage, ...] = field(default_factory=tuple)
    blockers: tuple[str, ...] = ()
    plan_only: bool = True
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    live_executor: str = "not_built"
    execution_state: str = "plan_only"
    proof_scope: str = "local-stock-nand-writer-contract-plan-only"

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "family": self.family,
            "board_targets": list(self.board_targets),
            "nand_map": self.nand_map,
            "layout": self.layout,
            "access": self.access,
            "write_steps": list(self.write_steps),
            "commit_point": self.commit_point,
            "atomicity_model": self.atomicity_model,
            "rollback": self.rollback,
            "stages": [s.to_dict() for s in self.stages],
            "blockers": list(self.blockers),
            "plan_only": self.plan_only,
            "authorizes_execution": self.authorizes_execution,
            "persistent_write_authorized": self.persistent_write_authorized,
            "device_contact": self.device_contact,
            "network_contact": self.network_contact,
            "live_executor": self.live_executor,
            "execution_state": self.execution_state,
            "proof_scope": self.proof_scope,
        }


def build_stock_first_install_writer_plan(
    family: str,
    proc_mtd_text: Optional[str] = None,
) -> StockWriterPlan:
    """Plan-only writer ladder for one decoded stock family.

    With a /proc/mtd capture the layout stage runs the matcher
    mechanically; without one it stays blocked on the runtime capture.
    Every later stage stays plan-only; the capstone has no executor.
    """

    key = canonical_stock_family(family)
    spec = STOCK_FAMILY_MAPS[key]
    contract = stock_first_install_writer_contract(key)
    is_bb = key == FAMILY_BB_AM335X

    layout_report = (
        match_stock_nand_map(proc_mtd_text, key) if proc_mtd_text else None
    )
    if layout_report is not None:
        layout_state = layout_report.verdict
    else:
        layout_state = "capture_required"

    blockers: list[str] = [
        "no live writer executor exists; this plan authorizes no device "
        "contact and no write",
        "the full-NAND backup (every partition, SHA-256 readback) plus "
        "its restore proof must precede any write stage",
        "the write sequence must pass the nandsim rehearsal for this "
        "family before any bench unit",
        "the bench capstone is operator-gated: witnessed boot health AND "
        "witnessed manual rollback to the verified backup",
    ]
    if layout_report is not None and layout_report.verdict in {
        VERDICT_LAYOUT_MISMATCH,
        VERDICT_LAYOUT_CAPTURE_INVALID,
    }:
        blockers.append(
            "layout gate FAILED for this unit — no stock dialect match, "
            "no write: " + "; ".join(layout_report.failures)
        )
    elif layout_report is not None and layout_report.verdict == VERDICT_LAYOUT_MATCH_UNPINNED:
        blockers.append(
            "layout matched on count/roles but labels/sizes are unpinned "
            "for this family — pin the captured values into the corpus "
            "before the write contract finalizes"
        )
    if is_bb:
        blockers.append(
            "the BB lane keeps its own capsule + SD cold-boot witness "
            "gates (`dcent bb-nand-first-install plan`): DCENT_OS has "
            "never cold-booted on BB metal, and that ladder orders every "
            "NAND stage"
        )
    else:
        blockers.append(
            "the AM2/XIL lane keeps its own capsule gate (`dcent "
            "am2-first-install inspect`): no first-install capsule is "
            "published, and this writer contract binds no install method"
        )

    layout_stage_state = (
        "capture_required" if layout_report is None else layout_report.verdict
    )
    stages = (
        StockWriterPlanStage(
            order=1,
            name="live layout capture + mechanical match",
            state=layout_stage_state,
            plan_command=(
                "dcent stock-nand-writer match --family "
                f"{key} --proc-mtd <capture.txt>"
            ),
            gate=(
                "exact /proc/mtd capture on the target unit matches the "
                "decoded family map (fail closed on any delta; XIL "
                "additionally requires pinning the captured labels/sizes "
                "into the corpus)"
            ),
        ),
        StockWriterPlanStage(
            order=2,
            name="root access rail (foothold typed, operator-gated)",
            state="ready_for_operator_gate",
            plan_command="dcent stock-unlock plan (the per-label lane)",
            gate=(
                "the stock 22322 update-daemon foothold is typed here as "
                "ACCESS evidence (desk-proven on held bytes); executing "
                "anything on a live miner is operator-gated exactly like "
                "every stock-unlock lane"
            ),
        ),
        StockWriterPlanStage(
            order=3,
            name="full-NAND backup + readback + restore proof",
            state="ready_for_operator",
            plan_command="dcent backup nand <ip> --artifact-dir <dir>",
            gate=(
                "every partition backed up with SHA-256 readback AND a "
                "proven restore before any write ("
                + ("BB: mtd8 factory recovery is the rollback rail and is never written"
                   if is_bb else "AM2: the SD recovery image is physically in hand")
                + ")"
            ),
        ),
        StockWriterPlanStage(
            order=4,
            name="nandsim rehearsal of the exact write sequence",
            state="offline_sim_ready_bench_gated",
            plan_command=(
                f"dcent stock-nand-writer rehearse --family {key} --sweep "
                "--rollback-proof (offline sim arm; emit-rehearsal emits "
                "the lab nandsim script)"
            ),
            gate=(
                "the ordered write steps, commit point, and verification "
                "rehearsed end-to-end on simulated NAND — every "
                "op-boundary power-loss cut classified against the "
                "atomicity model and the rollback proven — plus the lab "
                "nandsim script run before any bench unit"
            ),
        ),
        StockWriterPlanStage(
            order=5,
            name="witnessed capstone",
            state="operator_gated_executor_not_built",
            plan_command="(no live executor exists — build only after stages 1-4)",
            gate=(
                "operator-authorized live first install on a bench unit "
                "with witnessed boot health AND witnessed manual rollback "
                "to the verified backup"
            ),
        ),
    )

    return StockWriterPlan(
        family=key,
        board_targets=spec.board_targets,
        nand_map=spec.to_dict(),
        layout=layout_report.to_dict() if layout_report is not None else None,
        access=STOCK_ROOT_FOOTHOLD_22322,
        write_steps=tuple(contract["write_steps"]),
        commit_point=contract["commit_point"],
        atomicity_model=contract["atomicity_model"],
        rollback=contract["rollback"],
        stages=stages,
        blockers=tuple(blockers),
    )
