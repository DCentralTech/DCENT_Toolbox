# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure inventory of one observed ePIC UMCOS NAND partition declaration.

Matching these literal FDT cells describes a declaration, not an authenticated
firmware identity or a live device. This module opens no path or device and
does not participate in an installer, writer, backup, restore or boot route.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
import struct
from typing import Any, Mapping, Optional, Tuple, Union

from .flattened_device_tree import FdtFormatError, FdtLimits, FdtProperty, parse_fdt


class DeclaredNandLayoutError(ValueError):
    """The immutable FDT does not contain this bounded declaration profile."""


@dataclass(frozen=True)
class DeclaredNandAuthority:
    """Recognition grants none of the authorities listed here."""

    authenticated_artifact: bool = field(default=False, init=False)
    live_hardware: bool = field(default=False, init=False)
    live_mtd_mapping: bool = field(default=False, init=False)
    physical_geometry: bool = field(default=False, init=False)
    boot_hashing_or_thermal: bool = field(default=False, init=False)
    installation_or_recovery: bool = field(default=False, init=False)
    device_write: bool = field(default=False, init=False)


@dataclass(frozen=True)
class DeclaredCellContext:
    """Explicit ancestor cells and uninterpreted literal node properties."""

    path: str
    address_cells_bytes: bytes
    size_cells_bytes: bytes
    node_properties: Tuple[FdtProperty, ...]


@dataclass(frozen=True)
class DeclaredNandPartition:
    """One span in its declared NAND parent space; no device is bound."""

    path: str
    label_bytes: bytes
    reg_bytes: bytes
    parent_relative_offset: int
    declared_bytes: int
    node_properties: Tuple[FdtProperty, ...]
    live_mtd_device: Optional[str] = field(default=None, init=False)

    @property
    def label(self) -> str:
        return self.label_bytes[:-1].decode("ascii")

    @property
    def end_exclusive(self) -> int:
        return self.parent_relative_offset + self.declared_bytes


@dataclass(frozen=True)
class DeclaredNandInventory:
    """Immutable literal profile report, without live or write authority."""

    profile_key: str
    dtb_sha256: str
    dtb_bytes: int
    nand_path: str
    cell_context: Tuple[DeclaredCellContext, ...]
    partitions: Tuple[DeclaredNandPartition, ...]
    wire_partition_order: Tuple[str, ...]
    declared_epickernel: DeclaredNandPartition
    preserved_epicdata: DeclaredNandPartition
    preserved_partitions: Tuple[DeclaredNandPartition, ...]
    authority: DeclaredNandAuthority = field(
        default_factory=DeclaredNandAuthority, init=False
    )
    declaration_only: bool = field(default=True, init=False)
    nonoverlapping_in_declared_parent_space: bool = field(default=True, init=False)
    node_suffix_is_live_mtd_number: bool = field(default=False, init=False)
    physical_bus_ranges_or_phandles_resolved: bool = field(default=False, init=False)
    stock_or_lux_layout_alias: bool = field(default=False, init=False)
    payload_or_bad_block_capacity_qualified: bool = field(default=False, init=False)


_PROFILE_KEY = "epic-umcos-bb-v1.26.3-13part-declaration/v1"
_NAND = "/ocp/target-module@50000000/gpmc@50000000/nand@0,0"
_ONE = b"\x00\x00\x00\x01"
_TWO = b"\x00\x00\x00\x02"
_CELL_CONTEXT = (
    ("/", _ONE, _ONE),
    ("/ocp", _ONE, _ONE),
    ("/ocp/target-module@50000000", _ONE, _ONE),
    ("/ocp/target-module@50000000/gpmc@50000000", _TWO, _ONE),
    (_NAND, _ONE, _ONE),
)
# Names are literal node names. Their numeric-looking suffixes are never
# converted to a device index, offset, partition number, phandle or address.
_PARTITIONS = (
    ("partition@0", b"NAND.SPL\x00", bytes.fromhex("0000000000020000")),
    ("partition@1", b"NAND.SPL.backup1\x00", bytes.fromhex("0002000000020000")),
    ("partition@2", b"NAND.SPL.backup2\x00", bytes.fromhex("0004000000020000")),
    ("partition@3", b"NAND.SPL.backup3\x00", bytes.fromhex("0006000000020000")),
    ("partition@4", b"NAND.u-boot\x00", bytes.fromhex("00080000001c0000")),
    ("partition@5", b"NAND.bootenv\x00", bytes.fromhex("0024000000020000")),
    ("partition@6", b"NAND.fdt\x00", bytes.fromhex("0026000000020000")),
    ("partition@7", b"NAND.kernel\x00", bytes.fromhex("0028000000500000")),
    ("partition@8", b"NAND.root\x00", bytes.fromhex("0080000001400000")),
    ("partition@9", b"NAND.config\x00", bytes.fromhex("01c0000000200000")),
    ("partition@10", b"NAND.sig\x00", bytes.fromhex("01e0000000200000")),
    ("partition@11", b"NAND.epickernel\x00", bytes.fromhex("0200000002000000")),
    ("partition@12", b"NAND.epicdata\x00", bytes.fromhex("0400000004000000")),
)
_LIMITS = FdtLimits(
    max_total_bytes=1024 * 1024,
    max_nodes=4096,
    max_properties=10000,
    max_property_bytes=1024 * 1024,
)


def inventory_epic_umcos_bb_declaration(data: bytes) -> DeclaredNandInventory:
    """Recognize exact cells/paths/labels/reg bytes in one immutable DTB.

    This identifies only the observed thirteen-partition declaration profile.
    Unrelated nodes and additional properties are retained where reported but
    do not authenticate a firmware version, physical board or live NAND map.
    Cell values are explicit: there is no inherited/default-cell assumption,
    bus translation, phandle resolution, MTD lookup or node-suffix arithmetic.
    Every non-epickernel partition, including epicdata, is marked preserved.
    That marking is a declaration constraint, not a qualified write operation.
    """

    if type(data) is not bytes:
        raise DeclaredNandLayoutError("input must be one immutable bytes snapshot")
    try:
        document = parse_fdt(data, limits=_LIMITS)
    except FdtFormatError as exc:
        raise DeclaredNandLayoutError("invalid bounded FDT: " + str(exc)) from exc

    contexts = []
    for path, address_cells, size_cells in _CELL_CONTEXT:
        node = document.node(path)
        if node is None:
            raise DeclaredNandLayoutError("required cell context is absent: " + path)
        address = node.property("#address-cells")
        size = node.property("#size-cells")
        if address != address_cells or size != size_cells:
            raise DeclaredNandLayoutError("explicit cell context differs: " + path)
        contexts.append(DeclaredCellContext(path, address, size, node.properties))

    expected_paths = tuple(_NAND + "/" + name for name, _, _ in _PARTITIONS)
    subtree = tuple(node for node in document.nodes if node.path.startswith(_NAND + "/"))
    if len(subtree) != 13 or {node.path for node in subtree} != set(expected_paths):
        raise DeclaredNandLayoutError("NAND subtree must contain exactly thirteen declared leaf paths")
    nodes = {node.path: node for node in subtree}
    partitions = []
    labels = set()
    for path in expected_paths:
        node = nodes[path]
        label = node.property("label")
        reg = node.property("reg")
        if (
            label is None or not 2 <= len(label) <= 64
            or label[-1:] != b"\x00" or b"\x00" in label[:-1]
            or any(value < 0x20 or value > 0x7E for value in label[:-1])
        ):
            raise DeclaredNandLayoutError("partition label must be one bounded ASCII NUL string: " + path)
        if label in labels:
            raise DeclaredNandLayoutError("duplicate declared partition label")
        labels.add(label)
        if reg is None or len(reg) != 8:
            raise DeclaredNandLayoutError("partition reg must be one address and one size cell: " + path)
        offset, length = struct.unpack(">II", reg)
        if length == 0 or offset + length > 1 << 32:
            raise DeclaredNandLayoutError("partition span is zero or exceeds its declared cell space")
        partitions.append(DeclaredNandPartition(path, label, reg, offset, length, node.properties))

    ordered = sorted(partitions, key=lambda row: row.parent_relative_offset)
    if any(left.end_exclusive > right.parent_relative_offset for left, right in zip(ordered, ordered[1:])):
        raise DeclaredNandLayoutError("declared partition spans overlap")
    for row, (_, label, reg) in zip(partitions, _PARTITIONS):
        if row.label_bytes != label or row.reg_bytes != reg:
            raise DeclaredNandLayoutError("literal partition label/reg differs from observed profile: " + row.path)

    epickernel, epicdata = partitions[11], partitions[12]
    if (
        epickernel.parent_relative_offset != 0x02000000
        or epickernel.declared_bytes != 32 * 1024 * 1024
        or epickernel.end_exclusive != epicdata.parent_relative_offset
        or epicdata.parent_relative_offset != 0x04000000
        or epicdata.declared_bytes != 64 * 1024 * 1024
    ):
        raise DeclaredNandLayoutError("32MiB epickernel/64MiB preserved epicdata declaration differs")
    return DeclaredNandInventory(
        profile_key=_PROFILE_KEY,
        dtb_sha256=hashlib.sha256(data).hexdigest(),
        dtb_bytes=len(data),
        nand_path=_NAND,
        cell_context=tuple(contexts),
        partitions=tuple(partitions),
        wire_partition_order=tuple(node.path for node in subtree),
        declared_epickernel=epickernel,
        preserved_epicdata=epicdata,
        preserved_partitions=tuple(row for row in partitions if row is not epickernel),
    )


# ---------------------------------------------------------------------------
# Live BeagleBone am3-bb-s19jpro 12-MTD (/proc/mtd) verification & backup
# manifest contract (SD card remains the primary safe boot rail; zero writes).
# ---------------------------------------------------------------------------

AM3_BB_S19JPRO_BOARD_TARGET = "am3-bb-s19jpro"
AM3_BB_PRIMARY_SAFE_BOOT_RAIL = "dcentos-am3-bb-s19jpro-sdcard.tar"
AM3_BB_12MTD_PROFILE_KEY = "am3-bb-s19jpro-stock-12mtd-nand/v1"
AM3_BB_BACKUP_MANIFEST_SCHEMA = "dcent.am3-bb-s19jpro.12mtd-backup-manifest/v1"
AM3_BB_12MTD_EXPECTED_ERASESIZE = 0x20000
AM3_BB_12MTD_TOTAL_BYTES = 0x8000000
AM3_BB_12MTD_RESERVE_GAP_START = 0x780000
AM3_BB_12MTD_RESERVE_GAP_END = 0x800000
AM3_BB_12MTD_RESERVE_GAP_BYTES = (
    AM3_BB_12MTD_RESERVE_GAP_END - AM3_BB_12MTD_RESERVE_GAP_START
)

_PROC_MTD_HEADER_RE = re.compile(r"^dev:\s+size\s+erasesize\s+name$")
_PROC_MTD_ROW_RE = re.compile(
    r'^mtd(?P<index>[0-9]+):\s+(?P<size>[0-9a-fA-F]{1,8})\s+'
    r'(?P<erasesize>[0-9a-fA-F]{1,8})\s+"(?P<name>[^"\r\n]+)"$'
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class Am3BbLive12MtdError(ValueError):
    """Fail-closed error for live am3-bb-s19jpro 12-MTD verify/backup checks."""


@dataclass(frozen=True)
class Am3BbMtdPartitionSpec:
    """Expected stock 12-MTD partition row on TI AM335x BeagleBone S19j Pro."""

    index: int
    device: str
    canonical_name: str
    accepted_labels: Tuple[str, ...]
    offset_bytes: int
    size_bytes: int
    erasesize_bytes: int
    role: str
    preserve_on_transition: bool


AM3_BB_12MTD_SPECS: Tuple[Am3BbMtdPartitionSpec, ...] = (
    Am3BbMtdPartitionSpec(0, "mtd0", "spl", ("spl", "NAND.SPL"), 0x0000000, 0x0020000, 0x20000, "spl", True),
    Am3BbMtdPartitionSpec(1, "mtd1", "spl_backup1", ("spl_backup1", "NAND.SPL.backup1"), 0x0020000, 0x0020000, 0x20000, "spl_backup", True),
    Am3BbMtdPartitionSpec(2, "mtd2", "spl_backup2", ("spl_backup2", "NAND.SPL.backup2"), 0x0040000, 0x0020000, 0x20000, "spl_backup", True),
    Am3BbMtdPartitionSpec(3, "mtd3", "spl_backup3", ("spl_backup3", "NAND.SPL.backup3"), 0x0060000, 0x0020000, 0x20000, "spl_backup", True),
    Am3BbMtdPartitionSpec(4, "mtd4", "u-boot", ("u-boot", "NAND.u-boot"), 0x0080000, 0x01C0000, 0x20000, "u-boot", True),
    Am3BbMtdPartitionSpec(5, "mtd5", "bootenv", ("bootenv", "NAND.bootenv"), 0x0240000, 0x0020000, 0x20000, "bootenv", True),
    Am3BbMtdPartitionSpec(6, "mtd6", "fdt", ("fdt", "NAND.fdt"), 0x0260000, 0x0020000, 0x20000, "fdt", True),
    Am3BbMtdPartitionSpec(7, "mtd7", "kernel", ("kernel", "NAND.kernel"), 0x0280000, 0x0500000, 0x20000, "kernel", True),
    Am3BbMtdPartitionSpec(8, "mtd8", "root", ("root", "NAND.root"), 0x0800000, 0x1400000, 0x20000, "factory_recovery_root", True),
    Am3BbMtdPartitionSpec(9, "mtd9", "config", ("config", "NAND.config"), 0x1C00000, 0x0200000, 0x20000, "config", True),
    Am3BbMtdPartitionSpec(10, "mtd10", "sig", ("sig", "NAND.sig"), 0x1E00000, 0x0200000, 0x20000, "sig", True),
    Am3BbMtdPartitionSpec(11, "mtd11", "nvdata", ("nvdata", "NAND.nvdata"), 0x2000000, 0x6000000, 0x20000, "nvdata_transition_window", False),
)


@dataclass(frozen=True)
class ObservedProcMtdRow:
    """One parsed row from a live BeagleBone `/proc/mtd` snapshot."""

    device: str
    index: int
    size_bytes: int
    erasesize_bytes: int
    name: str


@dataclass(frozen=True)
class LiveAm3Bb12MtdVerification:
    """Immutable receipt proving a live `/proc/mtd` matches stock 12-MTD BB NAND.

    Verification is strictly read-only and NEVER authorizes direct NAND writes:
    SD boot media (`dcentos-am3-bb-s19jpro-sdcard.tar`) stays the primary safe
    boot rail.
    """

    profile_key: str
    board_target: str
    primary_safe_boot_rail: str
    proc_mtd_sha256: str
    observed_rows: Tuple[ObservedProcMtdRow, ...]
    expected_specs: Tuple[Am3BbMtdPartitionSpec, ...]
    total_mtd_bytes: int
    reserve_gap_bytes: int
    nand_write_authorized: bool = field(default=False, init=False)
    authority: DeclaredNandAuthority = field(
        default_factory=DeclaredNandAuthority, init=False
    )


@dataclass(frozen=True)
class Am3BbMtdBackupEntry:
    """One verified raw partition dump entry in a 12-MTD backup manifest."""

    device: str
    index: int
    canonical_name: str
    observed_label: str
    offset_bytes: int
    expected_bytes: int
    captured_bytes: int
    erasesize_bytes: int
    sha256: str
    filename: str
    oob_included: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "index": self.index,
            "canonical_name": self.canonical_name,
            "observed_label": self.observed_label,
            "offset_bytes": self.offset_bytes,
            "expected_bytes": self.expected_bytes,
            "captured_bytes": self.captured_bytes,
            "erasesize_bytes": self.erasesize_bytes,
            "sha256": self.sha256,
            "filename": self.filename,
            "oob_included": self.oob_included,
        }


@dataclass(frozen=True)
class Am3Bb12MtdBackupManifest:
    """Deterministic full 12-MTD (`mtd0..mtd11`) backup manifest for `am3-bb-s19jpro`."""

    schema: str
    profile_key: str
    board_target: str
    primary_safe_boot_rail: str
    proc_mtd_sha256: str
    total_captured_bytes: int
    oob_included: bool
    entries: Tuple[Am3BbMtdBackupEntry, ...]
    manifest_sha256: str
    nand_write_authorized: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "profile_key": self.profile_key,
            "board_target": self.board_target,
            "primary_safe_boot_rail": self.primary_safe_boot_rail,
            "proc_mtd_sha256": self.proc_mtd_sha256,
            "total_captured_bytes": self.total_captured_bytes,
            "oob_included": self.oob_included,
            "nand_write_authorized": self.nand_write_authorized,
            "entries": [entry.to_dict() for entry in self.entries],
            "manifest_sha256": self.manifest_sha256,
        }

    def to_canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


def _compute_backup_manifest_sha256(
    *,
    schema: str,
    profile_key: str,
    board_target: str,
    primary_safe_boot_rail: str,
    proc_mtd_sha256: str,
    total_captured_bytes: int,
    oob_included: bool,
    entries: Tuple[Am3BbMtdBackupEntry, ...],
) -> str:
    payload = {
        "schema": schema,
        "profile_key": profile_key,
        "board_target": board_target,
        "primary_safe_boot_rail": primary_safe_boot_rail,
        "proc_mtd_sha256": proc_mtd_sha256,
        "total_captured_bytes": total_captured_bytes,
        "oob_included": oob_included,
        "nand_write_authorized": False,
        "entries": [entry.to_dict() for entry in entries],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def parse_live_proc_mtd(proc_mtd_text: str) -> Tuple[ObservedProcMtdRow, ...]:
    """Strictly parse a live `/proc/mtd` text snapshot into immutable rows."""

    if not isinstance(proc_mtd_text, str):
        raise Am3BbLive12MtdError("live /proc/mtd snapshot must be a str")
    lines = [line.strip() for line in proc_mtd_text.splitlines() if line.strip()]
    if not lines:
        raise Am3BbLive12MtdError("live /proc/mtd snapshot is empty")
    if not _PROC_MTD_HEADER_RE.match(lines[0]):
        raise Am3BbLive12MtdError(
            f"live /proc/mtd missing canonical header line: {lines[0]!r}"
        )
    if len(lines) < 2:
        raise Am3BbLive12MtdError("live /proc/mtd contains no partition rows")

    rows = []
    seen_indices = set()
    for raw_line in lines[1:]:
        match = _PROC_MTD_ROW_RE.match(raw_line)
        if match is None:
            raise Am3BbLive12MtdError(f"unparseable /proc/mtd row: {raw_line!r}")
        index = int(match.group("index"), 10)
        if index in seen_indices:
            raise Am3BbLive12MtdError(f"duplicate MTD device index mtd{index}")
        seen_indices.add(index)
        size_bytes = int(match.group("size"), 16)
        erasesize_bytes = int(match.group("erasesize"), 16)
        if size_bytes <= 0 or erasesize_bytes <= 0:
            raise Am3BbLive12MtdError(
                f"mtd{index} has non-positive size/erasesize: "
                f"size=0x{size_bytes:x} erasesize=0x{erasesize_bytes:x}"
            )
        rows.append(
            ObservedProcMtdRow(
                device=f"mtd{index}",
                index=index,
                size_bytes=size_bytes,
                erasesize_bytes=erasesize_bytes,
                name=match.group("name"),
            )
        )
    return tuple(rows)


def verify_am3_bb_live_12mtd_layout(
    proc_mtd_text: str,
    *,
    board_target: str = AM3_BB_S19JPRO_BOARD_TARGET,
) -> LiveAm3Bb12MtdVerification:
    """Verify a live `/proc/mtd` matches the exact 12-MTD `am3-bb-s19jpro` stock NAND map.

    Refuses generic `am3-bb` (management-only), non-BeagleBone targets,
    13-partition ePIC UMCOS layouts, resized partitions, wrong erasesize, or
    foreign labels. Always preserves `dcentos-am3-bb-s19jpro-sdcard.tar` as the
    primary safe boot rail and grants zero NAND write authority.
    """

    if board_target != AM3_BB_S19JPRO_BOARD_TARGET:
        raise Am3BbLive12MtdError(
            f"12-MTD live BeagleBone verification requires exact board_target "
            f"{AM3_BB_S19JPRO_BOARD_TARGET!r}, got {board_target!r} "
            f"(generic 'am3-bb' stays management-only; primary safe boot rail is "
            f"{AM3_BB_PRIMARY_SAFE_BOOT_RAIL})"
        )

    observed = parse_live_proc_mtd(proc_mtd_text)
    if len(observed) != len(AM3_BB_12MTD_SPECS):
        raise Am3BbLive12MtdError(
            f"expected exactly {len(AM3_BB_12MTD_SPECS)} MTD partitions (mtd0..mtd11) "
            f"for {AM3_BB_S19JPRO_BOARD_TARGET}, observed {len(observed)}"
        )

    for expected, actual in zip(AM3_BB_12MTD_SPECS, observed):
        if actual.index != expected.index or actual.device != expected.device:
            raise Am3BbLive12MtdError(
                f"partition order mismatch: expected {expected.device}, observed {actual.device}"
            )
        if actual.size_bytes != expected.size_bytes:
            raise Am3BbLive12MtdError(
                f"{expected.device} ({expected.canonical_name}) size mismatch: "
                f"expected 0x{expected.size_bytes:08x}, observed 0x{actual.size_bytes:08x}"
            )
        if actual.erasesize_bytes != expected.erasesize_bytes:
            raise Am3BbLive12MtdError(
                f"{expected.device} ({expected.canonical_name}) erasesize mismatch: "
                f"expected 0x{expected.erasesize_bytes:08x}, observed 0x{actual.erasesize_bytes:08x}"
            )
        if actual.name not in expected.accepted_labels:
            raise Am3BbLive12MtdError(
                f"{expected.device} label mismatch: expected one of "
                f"{expected.accepted_labels!r}, observed {actual.name!r}"
            )

    total_mtd_bytes = sum(row.size_bytes for row in observed)
    if total_mtd_bytes + AM3_BB_12MTD_RESERVE_GAP_BYTES != AM3_BB_12MTD_TOTAL_BYTES:
        raise Am3BbLive12MtdError(
            f"total 12-MTD span + 512 KiB kernel->root reserve gap "
            f"(0x{total_mtd_bytes + AM3_BB_12MTD_RESERVE_GAP_BYTES:08x}) "
            f"differs from expected 128 MiB NAND (0x{AM3_BB_12MTD_TOTAL_BYTES:08x})"
        )

    proc_mtd_sha256 = hashlib.sha256(proc_mtd_text.encode("utf-8")).hexdigest()
    return LiveAm3Bb12MtdVerification(
        profile_key=AM3_BB_12MTD_PROFILE_KEY,
        board_target=AM3_BB_S19JPRO_BOARD_TARGET,
        primary_safe_boot_rail=AM3_BB_PRIMARY_SAFE_BOOT_RAIL,
        proc_mtd_sha256=proc_mtd_sha256,
        observed_rows=observed,
        expected_specs=AM3_BB_12MTD_SPECS,
        total_mtd_bytes=total_mtd_bytes,
        reserve_gap_bytes=AM3_BB_12MTD_RESERVE_GAP_BYTES,
    )


def am3_bb_backup_read_commands(
    *,
    output_dir: str = "/tmp/am3-bb-s19jpro-nand-backup",
    include_oob: bool = False,
) -> Tuple[Tuple[str, str], ...]:
    """Return read-only `nanddump` capture commands for all 12 partitions (`mtd0..mtd11`).

    Strictly read-only (never emits `flash_erase` or `nandwrite`). Intended for
    operator backup staging while SD (`dcentos-am3-bb-s19jpro-sdcard.tar`) stays
    the primary safe boot rail.
    """

    if not output_dir or "\n" in output_dir or "\r" in output_dir or "\x00" in output_dir:
        raise Am3BbLive12MtdError("output_dir must be a clean non-empty single-line path")
    clean_dir = output_dir.rstrip("/") or "/"
    oob_flag = " --oob" if include_oob else ""
    commands = []
    for spec in AM3_BB_12MTD_SPECS:
        filename = f"{spec.device}_{spec.canonical_name}.bin"
        cmd = f"nanddump{oob_flag} -f {clean_dir}/{filename} /dev/{spec.device}"
        commands.append((spec.device, cmd))
    return tuple(commands)


def build_am3_bb_12mtd_backup_manifest(
    verification: LiveAm3Bb12MtdVerification,
    captures: Mapping[str, Union[bytes, Tuple[str, int, str]]],
    *,
    oob_included: bool = False,
) -> Am3Bb12MtdBackupManifest:
    """Build a deterministic SHA-256 backup manifest covering all 12 verified MTDs.

    Each entry in `captures` is keyed by `"mtd0".."mtd11"` and supplies either:
      - raw `bytes` (size and SHA-256 computed directly; filename defaults to
        `"<device>_<canonical_name>.bin"`), OR
      - a 3-tuple `(filename, captured_bytes, sha256_hex)` computed externally
        from a streamed `nanddump` capture.

    Fails closed if any of `mtd0..mtd11` is missing, any unexpected device key
    is present, any partition size differs from the verified layout (when
    `oob_included=False`), or any SHA-256/filename is malformed.
    """

    if not isinstance(verification, LiveAm3Bb12MtdVerification):
        raise Am3BbLive12MtdError("verification must be a LiveAm3Bb12MtdVerification")
    if verification.board_target != AM3_BB_S19JPRO_BOARD_TARGET:
        raise Am3BbLive12MtdError(
            f"backup manifest requires board_target {AM3_BB_S19JPRO_BOARD_TARGET!r}"
        )
    if verification.primary_safe_boot_rail != AM3_BB_PRIMARY_SAFE_BOOT_RAIL:
        raise Am3BbLive12MtdError("primary safe boot rail mismatch")

    expected_keys = {spec.device for spec in AM3_BB_12MTD_SPECS}
    actual_keys = set(captures.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    if missing or extra:
        raise Am3BbLive12MtdError(
            f"12-MTD backup captures must cover exact mtd0..mtd11 "
            f"(missing={missing!r}, extra={extra!r})"
        )

    entries = []
    for spec, observed in zip(verification.expected_specs, verification.observed_rows):
        raw = captures[spec.device]
        if isinstance(raw, bytes):
            filename = f"{spec.device}_{spec.canonical_name}.bin"
            captured_bytes = len(raw)
            digest = hashlib.sha256(raw).hexdigest()
        elif isinstance(raw, tuple) and len(raw) == 3:
            filename, captured_bytes, digest = raw
            if not isinstance(filename, str) or not _SAFE_FILENAME_RE.match(filename) or filename in (".", ".."):
                raise Am3BbLive12MtdError(
                    f"{spec.device} backup filename must be a safe basename, got {filename!r}"
                )
            if type(captured_bytes) is not int or captured_bytes <= 0:
                raise Am3BbLive12MtdError(
                    f"{spec.device} captured_bytes must be a positive int, got {captured_bytes!r}"
                )
            if not isinstance(digest, str) or not _SHA256_HEX_RE.match(digest):
                raise Am3BbLive12MtdError(
                    f"{spec.device} sha256 must be 64 lowercase hex chars, got {digest!r}"
                )
        else:
            raise Am3BbLive12MtdError(
                f"{spec.device} capture must be bytes or (filename, captured_bytes, sha256_hex)"
            )

        if not oob_included and captured_bytes != spec.size_bytes:
            raise Am3BbLive12MtdError(
                f"{spec.device} ({spec.canonical_name}) backup byte length mismatch: "
                f"expected 0x{spec.size_bytes:08x} ({spec.size_bytes}), got {captured_bytes}"
            )
        if oob_included and captured_bytes <= spec.size_bytes:
            raise Am3BbLive12MtdError(
                f"{spec.device} ({spec.canonical_name}) with oob_included=True must exceed "
                f"raw data size {spec.size_bytes}, got {captured_bytes}"
            )

        entries.append(
            Am3BbMtdBackupEntry(
                device=spec.device,
                index=spec.index,
                canonical_name=spec.canonical_name,
                observed_label=observed.name,
                offset_bytes=spec.offset_bytes,
                expected_bytes=spec.size_bytes,
                captured_bytes=captured_bytes,
                erasesize_bytes=spec.erasesize_bytes,
                sha256=digest,
                filename=filename,
                oob_included=oob_included,
            )
        )

    entries_tuple = tuple(entries)
    total_captured_bytes = sum(entry.captured_bytes for entry in entries_tuple)
    manifest_sha256 = _compute_backup_manifest_sha256(
        schema=AM3_BB_BACKUP_MANIFEST_SCHEMA,
        profile_key=verification.profile_key,
        board_target=verification.board_target,
        primary_safe_boot_rail=verification.primary_safe_boot_rail,
        proc_mtd_sha256=verification.proc_mtd_sha256,
        total_captured_bytes=total_captured_bytes,
        oob_included=oob_included,
        entries=entries_tuple,
    )
    return Am3Bb12MtdBackupManifest(
        schema=AM3_BB_BACKUP_MANIFEST_SCHEMA,
        profile_key=verification.profile_key,
        board_target=verification.board_target,
        primary_safe_boot_rail=verification.primary_safe_boot_rail,
        proc_mtd_sha256=verification.proc_mtd_sha256,
        total_captured_bytes=total_captured_bytes,
        oob_included=oob_included,
        entries=entries_tuple,
        manifest_sha256=manifest_sha256,
    )


def verify_am3_bb_12mtd_backup_manifest(
    manifest: Am3Bb12MtdBackupManifest,
    verification: LiveAm3Bb12MtdVerification,
) -> bool:
    """Fail-closed verifier binding a 12-MTD backup manifest to a live layout check."""

    if not isinstance(manifest, Am3Bb12MtdBackupManifest):
        raise Am3BbLive12MtdError("manifest must be an Am3Bb12MtdBackupManifest")
    if not isinstance(verification, LiveAm3Bb12MtdVerification):
        raise Am3BbLive12MtdError("verification must be a LiveAm3Bb12MtdVerification")
    if manifest.schema != AM3_BB_BACKUP_MANIFEST_SCHEMA:
        raise Am3BbLive12MtdError(f"unexpected backup manifest schema: {manifest.schema!r}")
    if manifest.profile_key != verification.profile_key:
        raise Am3BbLive12MtdError(
            f"backup manifest profile_key {manifest.profile_key!r} != {verification.profile_key!r}"
        )
    if manifest.board_target != AM3_BB_S19JPRO_BOARD_TARGET:
        raise Am3BbLive12MtdError(
            f"backup manifest board_target {manifest.board_target!r} != {AM3_BB_S19JPRO_BOARD_TARGET!r}"
        )
    if manifest.primary_safe_boot_rail != AM3_BB_PRIMARY_SAFE_BOOT_RAIL:
        raise Am3BbLive12MtdError(
            f"backup manifest must preserve primary safe boot rail {AM3_BB_PRIMARY_SAFE_BOOT_RAIL!r}"
        )
    if manifest.proc_mtd_sha256 != verification.proc_mtd_sha256:
        raise Am3BbLive12MtdError(
            "backup manifest proc_mtd_sha256 does not match the live /proc/mtd verification"
        )
    if manifest.nand_write_authorized is not False:
        raise Am3BbLive12MtdError("backup manifest must never authorize NAND writes")
    if len(manifest.entries) != len(AM3_BB_12MTD_SPECS):
        raise Am3BbLive12MtdError(
            f"backup manifest must contain exactly {len(AM3_BB_12MTD_SPECS)} entries"
        )

    for spec, observed, entry in zip(
        verification.expected_specs, verification.observed_rows, manifest.entries
    ):
        if (
            entry.device != spec.device
            or entry.index != spec.index
            or entry.canonical_name != spec.canonical_name
            or entry.observed_label != observed.name
            or entry.offset_bytes != spec.offset_bytes
            or entry.expected_bytes != spec.size_bytes
            or entry.erasesize_bytes != spec.erasesize_bytes
            or entry.oob_included != manifest.oob_included
        ):
            raise Am3BbLive12MtdError(
                f"backup manifest entry mismatch on {spec.device} ({spec.canonical_name})"
            )
        if not _SHA256_HEX_RE.match(entry.sha256):
            raise Am3BbLive12MtdError(f"{spec.device} has invalid sha256: {entry.sha256!r}")
        if not manifest.oob_included and entry.captured_bytes != spec.size_bytes:
            raise Am3BbLive12MtdError(
                f"{spec.device} captured_bytes {entry.captured_bytes} != expected {spec.size_bytes}"
            )
        if manifest.oob_included and entry.captured_bytes <= spec.size_bytes:
            raise Am3BbLive12MtdError(
                f"{spec.device} with oob_included must exceed raw size {spec.size_bytes}"
            )

    expected_total = sum(entry.captured_bytes for entry in manifest.entries)
    if manifest.total_captured_bytes != expected_total:
        raise Am3BbLive12MtdError(
            f"backup manifest total_captured_bytes {manifest.total_captured_bytes} != {expected_total}"
        )

    recomputed = _compute_backup_manifest_sha256(
        schema=manifest.schema,
        profile_key=manifest.profile_key,
        board_target=manifest.board_target,
        primary_safe_boot_rail=manifest.primary_safe_boot_rail,
        proc_mtd_sha256=manifest.proc_mtd_sha256,
        total_captured_bytes=manifest.total_captured_bytes,
        oob_included=manifest.oob_included,
        entries=manifest.entries,
    )
    if manifest.manifest_sha256 != recomputed:
        raise Am3BbLive12MtdError("backup manifest_sha256 integrity check failed")
    return True


__all__ = [
    "AM3_BB_12MTD_EXPECTED_ERASESIZE",
    "AM3_BB_12MTD_PROFILE_KEY",
    "AM3_BB_12MTD_RESERVE_GAP_BYTES",
    "AM3_BB_12MTD_RESERVE_GAP_END",
    "AM3_BB_12MTD_RESERVE_GAP_START",
    "AM3_BB_12MTD_SPECS",
    "AM3_BB_12MTD_TOTAL_BYTES",
    "AM3_BB_BACKUP_MANIFEST_SCHEMA",
    "AM3_BB_PRIMARY_SAFE_BOOT_RAIL",
    "AM3_BB_S19JPRO_BOARD_TARGET",
    "Am3Bb12MtdBackupManifest",
    "Am3BbLive12MtdError",
    "Am3BbMtdBackupEntry",
    "Am3BbMtdPartitionSpec",
    "DeclaredCellContext",
    "DeclaredNandAuthority",
    "DeclaredNandInventory",
    "DeclaredNandLayoutError",
    "DeclaredNandPartition",
    "LiveAm3Bb12MtdVerification",
    "ObservedProcMtdRow",
    "am3_bb_backup_read_commands",
    "build_am3_bb_12mtd_backup_manifest",
    "inventory_epic_umcos_bb_declaration",
    "parse_live_proc_mtd",
    "verify_am3_bb_12mtd_backup_manifest",
    "verify_am3_bb_live_12mtd_layout",
]
