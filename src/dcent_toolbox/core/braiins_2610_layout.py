# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Recognition-only model of the Braiins OS 26.10 twelve-partition Zynq NAND map.

Evidence basis (desk-only, no live unit):
internal development notes §2 — the
twelve-partition ``system``/``overlay`` mtdparts the 26.10 ``zynq-bm3-am2``
transitional installer declares, sha-pinned through the official intake receipt
(``90463915…``) and the static member census (``363272e3…``). Partition
names/sizes are vendor OBSERVATIONs (common.sh mtdparts comment + the
``BOS_*_MTD_NAME`` constants); the absolute bases below are cumulative
arithmetic over the contiguous sizes, each boundary independently anchored by
an explicit installer constant (PARTITION_MAP §2 anchor column).

This module is the ADMISSION SEAM: it RECOGNIZES the geometry without
AUTHORIZING anything. Every recognition record carries
``install_route_status = "DESIGN_ONLY"`` plus the evidence classes still
missing before an am2 promotion could even be proposed. There is no write
path, no executor, and no board_desc / install-matrix change; the refusal
validators import it only to NAME a recognized layout in their message — never
to accept one.

Distinct layouts stay distinct: the legacy AM2 dual-UBI 10-partition map
(``am2_first_install_executor.EXPECTED_PARTITIONS``) and the S9 BraiinsOS
10-partition map (``nand_layout.S9_BRAIINS_EXPECTED_PARTITIONS``) are NOT
recognized here — exactly as this twelve-row map is refused by them.

The PRE-install state of this route is the stock 8-partition S19j Pro-class
map, pinned on both sides by SHA256 ``7aca7b8a…`` over ``/proc/mtd`` (the 26.10
installer's ``preinstall_check`` gate and our stock8 model
``am2_stock_recovery.PROC_MTD_SHA256`` — twin pins asserted equal by tests).
No hash pin exists for the declared twelve-row map itself and none may exist
until a live 26.10-unit ``/proc/mtd`` capture is held (that is precisely the
first missing evidence class); recognition is exact-row comparison only.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

MIB = 1024 * 1024

# Stable identifier for the recognized (never-yet-observed-live) layout.
LAYOUT_ID = "braiins-26.10-zynq-12part-system-overlay"
SCHEMA = "dcent-toolbox.braiins-2610-recognition.v1"

# Design doc for the (refused) am2 promotion — named in every refusal record.
DESIGN_DOC = "internal development notes"

# ── The declared twelve-partition map (PARTITION_MAP.md §2) ─────────────────
# Names/sizes: OBSERVATION (26.10 common.sh mtdparts comment + BOS_*_MTD_NAME).
# Twelve contiguous rows totalling the 256 MiB pl35x-nand chip; erasesize
# 0x20000 (128 KiB) on every row (install.sh erasesize column — same raw
# eraseblock as the stock8 map and our S9/AM2 pins).
BRAIINS_2610_EXPECTED_PARTITIONS = (
    ("boot", 8 * MIB), ("boot-failover", 12 * MIB),
    ("fpga1", 2 * MIB), ("fpga2", 2 * MIB),
    ("uboot_env", 512 * 1024), ("miner_cfg", 512 * 1024),
    ("uboot", 15 * MIB), ("stock1", 32 * MIB),
    ("antminer_configs", 8 * MIB), ("stock2", 32 * MIB),
    ("system", 84 * MIB), ("overlay", 60 * MIB),
)
BRAIINS_2610_EXPECTED_ERASESIZE = 0x20000
BRAIINS_2610_NAND_SIZE = 0x10000000  # 256 MiB

# Absolute bases (INFERENCE from cumulative arithmetic; every boundary is
# anchored by an explicit OBSERVATION — PARTITION_MAP §2 anchor column, e.g.
# LOCAL_FPGA1_OFFSET=0x1400000, miner_cfg.config /dev/mtd0 0x1880000,
# GLOBAL_BOS_UBOOT_OFFSET=0x02000000 -> uboot base 0x1900000, stock mtd1 ramfs
# base 0x2800000 = stock1, stock mtd2 configs base 0x4800000 =
# antminer_configs, GLOBAL_RO_STOCK_FW_BACKUP_OFFSET=0x05300000 -> stock2 base
# 0x5000000, system 0x7000000, common.sh "system tail regions end at
# 0xC400000" -> overlay base).
BRAIINS_2610_PARTITION_BASES = (
    ("boot", 0x0000000), ("boot-failover", 0x0800000),
    ("fpga1", 0x1400000), ("fpga2", 0x1600000),
    ("uboot_env", 0x1800000), ("miner_cfg", 0x1880000),
    ("uboot", 0x1900000), ("stock1", 0x2800000),
    ("antminer_configs", 0x4800000), ("stock2", 0x5000000),
    ("system", 0x7000000), ("overlay", 0xC400000),
)

# ── Never-write regions (PARTITION_MAP §3/§6.2) ──────────────────────────────
# mtd7 `stock1` (= stock mtd1 ramfs — the recover-to-stock OS) and mtd8
# `antminer_configs` (= stock mtd2 configs — Braiins's own "deliberately left
# untouched" vendor-config contract). The 26.10 installer itself never writes
# them; neither would any DCENT route on this geometry. Maps onto the S9 law
# "mtd5 miner_cfg (never write) / mtd9 factory (never write)".
NEVER_WRITE_MTD_NAMES = ("mtd7", "mtd8")
NEVER_WRITE_NAMES = ("stock1", "antminer_configs")
NEVER_WRITE_DEVICES = ("/dev/mtd7", "/dev/mtd8")

# ── The two env regions (PARTITION_MAP §2/§6.3) ──────────────────────────────
# U-Boot env: mtd4-relative 0x0 / 0x20000, 128 KiB per copy (BOS_ENV_SIZE ==
# our S9_UBOOT_ENV_SIZE / AM2 FW_ENV_CONFIG geometry — fw_setenv ONLY, never
# raw dd/flash_erase/nandwrite on env; load-bearing am2 rule).
# miner_cfg env: absolute 0x1880000 / 0x18a0000 (miner_cfg.config rows +
# LOCAL_MINER_CFG_REDUNDANT_OFFSET), same 128 KiB copy size.
ENV_COPY_SIZE = 0x20000
UBOOT_ENV_REGION = ("uboot_env", 4, 0x1800000, 0x1820000)
MINER_CFG_ENV_REGION = ("miner_cfg", 5, 0x1880000, 0x18a0000)

# ── Pre-install state of the 26.10 route (stock 8-partition) ────────────────
# Twin pin: the 26.10 installer's preinstall_check() gates on this exact hash
# over /proc/mtd, and our stock8 model (am2_stock_recovery.PROC_MTD_SHA256)
# encodes the same map. Tests assert the two constants and the synthesized
# stock8 text still agree.
STOCK8_PREINSTALL_LAYOUT_ID = "am2-stock-8part"
STOCK8_PREINSTALL_PROC_MTD_SHA256 = (
    "7aca7b8ac3114fd261b219c9b454025bd2e28fc786280f4eb146f27550facb93"
)

# ── Install-route status (the admission seam) ────────────────────────────────
INSTALL_ROUTE_STATUS = "DESIGN_ONLY"
# Evidence classes that must be satisfied — each mapped to the repo gate that
# would consume it — before ANY promotion of an am2 route on this geometry
# (INSTALL_ROUTE_DESIGN.md §6; internal development notes
# tasks.md "exact-unit geometry, complete backups, migration/recovery and
# firmware-version runtime evidence before any Braiins12 route" + detached
# signatures stay unqualified).
MISSING_EVIDENCE_CLASSES = (
    "live_proc_mtd_from_2610_unit",
    "detached_signature_verification",
    "antminer_configs_migration_rehearsal",
    "bootloader_rollback_recovery_proof",
)

# /proc/mtd row grammar — identical shape to the AM2 strict decoder
# (am2_first_install_executor.validate_partition_map) and the S9 stock
# decoder (stock_installer._PROC_MTD_ROW_RE).
_PROC_MTD_ROW_RE = re.compile(r'mtd(\d+): ([0-9a-f]{8}) ([0-9a-f]{8}) "([^"\r\n]+)"')


class Braiins2610LayoutError(ValueError):
    """Observed /proc/mtd is not the declared Braiins 26.10 twelve-row map."""


@dataclass(frozen=True)
class Braiins2610Partition:
    """One row of the declared map, with its anchored absolute extent."""
    index: int
    name: str
    size: int
    erasesize: int
    base: int
    end: int

    @property
    def mtd_name(self) -> str:
        return f"mtd{self.index}"

    @property
    def device(self) -> str:
        return f"/dev/mtd{self.index}"


@dataclass(frozen=True)
class Braiins2610EnvRegion:
    """A redundant U-Boot env pair on this geometry (fw_setenv-only)."""
    name: str
    mtd_index: int
    primary_offset: int
    redundant_offset: int
    copy_size: int

    @property
    def device(self) -> str:
        return f"/dev/mtd{self.mtd_index}"


@dataclass(frozen=True)
class Braiins2610Layout:
    """Structured recognition record: recognition WITHOUT authorization.

    ``install_route_status`` is always ``DESIGN_ONLY``; ``refusal`` names the
    missing evidence classes and the design doc. Nothing in this record is a
    write plan, an authorization, or a route registration.
    """
    layout_id: str
    proc_mtd_sha256: str
    rows: tuple[Braiins2610Partition, ...]
    never_write: tuple[Braiins2610Partition, ...]
    env_regions: tuple[Braiins2610EnvRegion, ...]
    install_route_status: str
    missing_evidence_classes: tuple[str, ...]
    preinstall_layout_id: str
    preinstall_proc_mtd_sha256: str
    refusal: str

    def to_record(self) -> dict:
        """JSON-serializable recognition record (observed map + refusal)."""
        def row(record: Braiins2610Partition) -> dict:
            return {
                "mtd": record.mtd_name, "device": record.device,
                "name": record.name, "size": record.size,
                "erasesize": record.erasesize,
                "base": record.base, "end": record.end,
            }
        return {
            "schema": SCHEMA,
            "layout_id": self.layout_id,
            "evidence_basis": "declared-only (PARTITION_MAP.md §2; no live capture held)",
            "install_route_status": self.install_route_status,
            "proc_mtd_sha256": self.proc_mtd_sha256,
            "observed_map": [row(partition) for partition in self.rows],
            "never_write": [row(partition) for partition in self.never_write],
            "env_regions": [
                {
                    "name": region.name, "device": region.device,
                    "primary_offset": region.primary_offset,
                    "redundant_offset": region.redundant_offset,
                    "copy_size": region.copy_size,
                }
                for region in self.env_regions
            ],
            "missing_evidence_classes": list(self.missing_evidence_classes),
            "preinstall_state": {
                "layout_id": self.preinstall_layout_id,
                "proc_mtd_sha256": self.preinstall_proc_mtd_sha256,
            },
            "refusal": self.refusal,
        }


def refusal_text() -> str:
    """The standing refusal every recognition record carries."""
    return (
        f"install_route_status={INSTALL_ROUTE_STATUS}: the Braiins OS 26.10 "
        f"twelve-partition Zynq layout is recognized from declared "
        f"(installer-text) evidence only — no install route exists or is "
        f"enabled, and mtd7 'stock1' / mtd8 'antminer_configs' are never-write "
        f"regions. Revert to stock through Braiins recovery, then use the stock first-install route. Missing evidence classes before any promotion could be "
        f"proposed: " + ", ".join(MISSING_EVIDENCE_CLASSES)
        + f". Design (not authorization): {DESIGN_DOC}"
    )


def parse_proc_mtd(text: str) -> list[tuple[int, str, int, int]]:
    """Decode a /proc/mtd dump into ``(index, name, size, erasesize)`` rows.

    Same grammar and fail-closed behavior as the AM2/S9 strict decoders: any
    record that is not an exact kernel mtd row raises ValueError (the
    ``dev:`` header line is skipped).
    """
    rows: list[tuple[int, str, int, int]] = []
    for line in text.splitlines():
        if line.startswith("dev:"):
            continue
        match = _PROC_MTD_ROW_RE.fullmatch(line)
        if not match:
            raise ValueError(f"invalid /proc/mtd record: {line!r}")
        rows.append((int(match[1]), match[4], int(match[2], 16), int(match[3], 16)))
    return rows


def expected_proc_mtd_rows() -> list[tuple[int, str, int, int]]:
    """The exact twelve-row expected sequence (index, name, size, erasesize)."""
    return [
        (index, name, size, BRAIINS_2610_EXPECTED_ERASESIZE)
        for index, (name, size) in enumerate(BRAIINS_2610_EXPECTED_PARTITIONS)
    ]


def synthetic_proc_mtd() -> str:
    """The canonical /proc/mtd text projected from the declared constants.

    Round-trip helper (mirrors am2_stock_recovery.PROC_MTD construction): a
    synthesized map that this module recognizes is by construction the
    declared layout. It is a synthetic projection of installer text — NOT a
    live capture and NOT evidence of a live unit.
    """
    rows = "\n".join(
        f'mtd{index}: {size:08x} {BRAIINS_2610_EXPECTED_ERASESIZE:08x} "{name}"'
        for index, (name, size) in enumerate(BRAIINS_2610_EXPECTED_PARTITIONS)
    )
    return f"dev:    size   erasesize  name\n{rows}\n"


def _build_partitions() -> tuple[Braiins2610Partition, ...]:
    """Assemble rows with anchored bases; refuse any internal drift."""
    partitions = []
    cursor = 0
    for (name, size), (base_name, base) in zip(
            BRAIINS_2610_EXPECTED_PARTITIONS, BRAIINS_2610_PARTITION_BASES):
        if name != base_name or cursor != base:
            raise Braiins2610LayoutError(
                "declared 26.10 layout constants drifted (cumulative base of "
                f"{name} is {cursor:#x}, anchored base is {base:#x})"
            )
        partitions.append(Braiins2610Partition(
            index=len(partitions), name=name, size=size,
            erasesize=BRAIINS_2610_EXPECTED_ERASESIZE, base=base, end=base + size,
        ))
        cursor = base + size
    if cursor != BRAIINS_2610_NAND_SIZE:
        raise Braiins2610LayoutError(
            f"declared 26.10 layout does not total the 256 MiB chip ({cursor:#x})"
        )
    return tuple(partitions)


def recognize_braiins_2610(text: str) -> Braiins2610Layout:
    """Recognize the EXACT declared twelve-row 26.10 /proc/mtd map.

    Fail-closed exact-only, mirroring ``validate_partition_map``: the FULL
    (index, name, size, erasesize) sequence must equal the declared map. The
    legacy 10-row maps (S9 BraiinsOS, AM2 dual-UBI), the stock 8-partition
    pre-install map, off-by-one row counts, size/erasesize drift, and garbage
    all raise :class:`Braiins2610LayoutError` — distinct layouts stay
    distinct.

    Recognition is not authorization: on SUCCESS this returns a record whose
    ``install_route_status`` is ``DESIGN_ONLY`` with the missing-evidence
    refusal. There is no code path from this record to a write.
    """
    try:
        rows = parse_proc_mtd(text)
    except ValueError as error:
        raise Braiins2610LayoutError(
            f"unreadable /proc/mtd ({error}); nothing is recognized"
        ) from error
    if rows != expected_proc_mtd_rows():
        observed = ", ".join(f"mtd{i}='{name}'" for i, name, _, _ in rows) or "empty map"
        raise Braiins2610LayoutError(
            f"partition map is not the declared Braiins 26.10 twelve-partition "
            f"layout ({len(rows)} rows: {observed}). Recognition is exact-only: "
            f"the S9 BraiinsOS and AM2 dual-UBI 10-partition maps and the stock "
            f"8-partition pre-install map are distinct layouts, exactly as this "
            f"twelve-row map is refused by their validators."
        )
    partitions = _build_partitions()
    never_write = tuple(
        partition for partition in partitions
        if partition.mtd_name in NEVER_WRITE_MTD_NAMES
    )
    if tuple(partition.name for partition in never_write) != NEVER_WRITE_NAMES:
        raise Braiins2610LayoutError("never-write set drifted from mtd7/mtd8")
    env_regions = (
        Braiins2610EnvRegion(
            name=UBOOT_ENV_REGION[0], mtd_index=UBOOT_ENV_REGION[1],
            primary_offset=UBOOT_ENV_REGION[2],
            redundant_offset=UBOOT_ENV_REGION[3], copy_size=ENV_COPY_SIZE,
        ),
        Braiins2610EnvRegion(
            name=MINER_CFG_ENV_REGION[0], mtd_index=MINER_CFG_ENV_REGION[1],
            primary_offset=MINER_CFG_ENV_REGION[2],
            redundant_offset=MINER_CFG_ENV_REGION[3], copy_size=ENV_COPY_SIZE,
        ),
    )
    return Braiins2610Layout(
        layout_id=LAYOUT_ID,
        proc_mtd_sha256=hashlib.sha256(text.encode("ascii")).hexdigest(),
        rows=partitions,
        never_write=never_write,
        env_regions=env_regions,
        install_route_status=INSTALL_ROUTE_STATUS,
        missing_evidence_classes=MISSING_EVIDENCE_CLASSES,
        preinstall_layout_id=STOCK8_PREINSTALL_LAYOUT_ID,
        preinstall_proc_mtd_sha256=STOCK8_PREINSTALL_PROC_MTD_SHA256,
        refusal=refusal_text(),
    )


def is_braiins_2610_map(text: str) -> bool:
    """True only for the exact declared map; never raises on unreadable text.

    Convenience seam for refusal-message wiring (a validator may name the
    recognized layout in its refusal without ever accepting it). Garbage and
    every other geometry return False — distinct layouts stay distinct.
    """
    try:
        return parse_proc_mtd(text) == expected_proc_mtd_rows()
    except ValueError:
        return False


__all__ = [
    "BRAIINS_2610_EXPECTED_ERASESIZE",
    "BRAIINS_2610_EXPECTED_PARTITIONS",
    "BRAIINS_2610_NAND_SIZE",
    "BRAIINS_2610_PARTITION_BASES",
    "Braiins2610EnvRegion",
    "Braiins2610Layout",
    "Braiins2610LayoutError",
    "Braiins2610Partition",
    "DESIGN_DOC",
    "ENV_COPY_SIZE",
    "INSTALL_ROUTE_STATUS",
    "LAYOUT_ID",
    "MINER_CFG_ENV_REGION",
    "MISSING_EVIDENCE_CLASSES",
    "NEVER_WRITE_DEVICES",
    "NEVER_WRITE_MTD_NAMES",
    "NEVER_WRITE_NAMES",
    "SCHEMA",
    "STOCK8_PREINSTALL_LAYOUT_ID",
    "STOCK8_PREINSTALL_PROC_MTD_SHA256",
    "UBOOT_ENV_REGION",
    "expected_proc_mtd_rows",
    "is_braiins_2610_map",
    "parse_proc_mtd",
    "recognize_braiins_2610",
    "refusal_text",
    "synthetic_proc_mtd",
]
