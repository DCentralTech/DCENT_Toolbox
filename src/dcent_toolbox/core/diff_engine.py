# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Binary-tree firmware diff engine + fleet drift detection.

Structural diff between two local firmware artifacts, plus fleet-wide
tamper-detection against a pinned SHA256 baseline.

This module is **local + read-only** for the artifact-vs-artifact path
(``compute_firmware_diff``). The fleet path (``compute_fleet_drift``)
runs read-only SSH probes (``cat ... | sha256sum`` per declared file)
against each target. No writes, no daemon restarts, no reboots.

Engines layered on top of one another in the artifact path:

* **File tree SHA256 diff** for tar/tar.gz/cpio/zip archives. Each file
  inside an archive becomes a tree path; SHA256 hashes are compared
  between left and right, classifying each entry as ``added`` /
  ``removed`` / ``changed`` / ``unchanged``.
* **Raw-binary SHA256 diff** when either side is a single file (UBIFS
  dumps, raw mtd dumps, plain ELF, .bin). Treats the file as a single
  tree node and reports ``changed`` / ``unchanged`` (or the
  added/removed cases if one side is missing).
* **Partition diff** for BMU containers. When both sides are BMU,
  delegates to :func:`dcent_toolbox.bmu.parser.parse_bmu`. Each
  partition becomes a tree entry under ``bmu_partition/``.
* **Config text diff** when both files (or both archive entries) decode
  cleanly as text and look like config (heuristic: contain ``=`` or
  ``:`` on at least one non-comment line, < 64 KiB total). Produces a
  unified diff body.
* **ELF symbol-table diff** when both files (or both archive entries)
  start with the ``\\x7fELF`` magic. Parses the symbol table via pure
  stdlib (``struct`` over the ELF/section/symtab/strtab headers) and
  classifies symbols as added / removed / changed (different st_size
  or st_info) / unchanged.

Output:

* :class:`FirmwareDiff` for the artifact-vs-artifact case. Carries
  every tree-entry diff plus optional partition/config/symbol detail.
* :class:`FleetDrift` for the fleet path — one :class:`HostDrift`
  per target, summing into a fleet-wide verdict.
* Renderers: ``render_firmware_diff_json``, ``render_firmware_diff_md``,
  ``render_firmware_diff_tree``, plus the symmetric pair for fleet
  drift.
"""

from __future__ import annotations

import asyncio
import dataclasses
import difflib
import hashlib
import io
import json
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence


# === Constants =====================================================

CHANGE_ADDED = "added"
CHANGE_REMOVED = "removed"
CHANGE_CHANGED = "changed"
CHANGE_UNCHANGED = "unchanged"

ENGINE_FILE_TREE = "file_tree_sha256"
ENGINE_RAW_BINARY = "raw_binary_sha256"
ENGINE_PARTITION = "partition_sha256"
ENGINE_CONFIG = "config_text"
ENGINE_ELF_SYMBOLS = "elf_symbols"

# Magic bytes used during artifact classification.
_MAGIC_ELF = b"\x7fELF"
_MAGIC_GZIP = b"\x1f\x8b"
_MAGIC_BMU = struct.pack("<I", 0xABABABAB)

# Config-text heuristic ceiling — anything larger we treat as binary
# regardless of decodability.
_CONFIG_TEXT_MAX_BYTES = 64 * 1024


# === Data classes ==================================================

@dataclass(frozen=True)
class DiffEntry:
    """One node in the firmware diff tree.

    ``path`` is the canonical tree path (forward-slash separated).
    Hashes are hex strings; ``None`` means the side did not contain a
    file at that path.
    """

    path: str
    change: str
    engine: str
    left_sha256: str | None = None
    right_sha256: str | None = None
    left_size: int | None = None
    right_size: int | None = None
    note: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class ConfigTextDiff:
    """Per-file unified-diff record produced when both sides are config."""

    path: str
    left_lines: int
    right_lines: int
    added_lines: int
    removed_lines: int
    unified_diff: str

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class ElfSymbolDiff:
    """Per-file ELF symbol-table diff summary."""

    path: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    unchanged_count: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class FirmwareDiff:
    """Full diff between two firmware artifacts (local-only)."""

    left_path: str
    right_path: str
    left_engine: str
    right_engine: str
    entries: list[DiffEntry] = field(default_factory=list)
    config_diffs: list[ConfigTextDiff] = field(default_factory=list)
    symbol_diffs: list[ElfSymbolDiff] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # Header counts populated by :meth:`summarize`.
    added: int = 0
    removed: int = 0
    changed: int = 0
    unchanged: int = 0

    def summarize(self) -> None:
        self.added = sum(1 for e in self.entries if e.change == CHANGE_ADDED)
        self.removed = sum(1 for e in self.entries if e.change == CHANGE_REMOVED)
        self.changed = sum(1 for e in self.entries if e.change == CHANGE_CHANGED)
        self.unchanged = sum(1 for e in self.entries if e.change == CHANGE_UNCHANGED)

    def is_clean(self) -> bool:
        """True iff the right artifact matches the left byte-for-byte."""
        return self.added == 0 and self.removed == 0 and self.changed == 0

    def to_dict(self, *, include_unchanged: bool = False) -> dict:
        entries = self.entries if include_unchanged else [
            e for e in self.entries if e.change != CHANGE_UNCHANGED
        ]
        return {
            "left_path": self.left_path,
            "right_path": self.right_path,
            "left_engine": self.left_engine,
            "right_engine": self.right_engine,
            "summary": {
                "added": self.added,
                "removed": self.removed,
                "changed": self.changed,
                "unchanged": self.unchanged,
                "is_clean": self.is_clean(),
            },
            "entries": [e.to_dict() for e in entries],
            "config_diffs": [c.to_dict() for c in self.config_diffs],
            "symbol_diffs": [s.to_dict() for s in self.symbol_diffs],
            "warnings": list(self.warnings),
        }


@dataclass
class HostDrift:
    """Per-target drift result for the fleet path."""

    ip: str
    reachable: bool
    matched: int = 0
    drifted: int = 0
    missing: int = 0
    extra: int = 0
    entries: list[DiffEntry] = field(default_factory=list)
    error: str = ""

    def is_clean(self) -> bool:
        return self.reachable and self.drifted == 0 and self.missing == 0

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "reachable": self.reachable,
            "matched": self.matched,
            "drifted": self.drifted,
            "missing": self.missing,
            "extra": self.extra,
            "entries": [e.to_dict() for e in self.entries],
            "error": self.error,
            "is_clean": self.is_clean(),
        }


@dataclass
class FleetDrift:
    """Top-level fleet drift result."""

    baseline_path: str
    target_spec: str
    hosts: list[HostDrift] = field(default_factory=list)

    def reachable_count(self) -> int:
        return sum(1 for h in self.hosts if h.reachable)

    def clean_count(self) -> int:
        return sum(1 for h in self.hosts if h.is_clean())

    def drift_count(self) -> int:
        return sum(1 for h in self.hosts if h.reachable and not h.is_clean())

    def unreachable_count(self) -> int:
        return sum(1 for h in self.hosts if not h.reachable)

    def to_dict(self) -> dict:
        return {
            "baseline_path": self.baseline_path,
            "target_spec": self.target_spec,
            "summary": {
                "hosts": len(self.hosts),
                "reachable": self.reachable_count(),
                "unreachable": self.unreachable_count(),
                "clean": self.clean_count(),
                "drifted": self.drift_count(),
            },
            "hosts": [h.to_dict() for h in self.hosts],
        }


# === Hashing helpers ==============================================

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(chunk)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


# === Artifact classification ======================================

def _classify_artifact(path: Path, head: bytes) -> str:
    """Return the engine name appropriate for the given artifact head."""
    # BMU container — explicit magic precedes anything else.
    if head[:4] == _MAGIC_BMU:
        return ENGINE_PARTITION
    name = path.name.lower()
    # Tar / tar.gz / .tgz / .zip → file-tree extraction.
    if name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".zip")):
        return ENGINE_FILE_TREE
    # Sniff gzip — tar.gz with weird extension.
    if head[:2] == _MAGIC_GZIP:
        return ENGINE_FILE_TREE
    # Fall back to raw-binary classification (covers ELF, mtd dumps,
    # plain config text, etc).
    return ENGINE_RAW_BINARY


def _read_head(path: Path, n: int = 8) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


# === Archive extraction (in-memory hash maps) ====================

def _hash_tar_members(path: Path) -> dict[str, tuple[str, int, bytes]]:
    """Walk a tar(.gz/.bz2) archive once and return a dict of
    path -> (sha256, size, bytes-or-empty).

    The bytes payload is retained for files small enough to feed the
    config/symbol engines (currently anything ≤ 2 MiB). Larger files
    keep an empty ``b""`` placeholder to bound memory.
    """
    out: dict[str, tuple[str, int, bytes]] = {}
    with tarfile.open(str(path), "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            data = f.read()
            keep = data if len(data) <= 2 * 1024 * 1024 else b""
            out[member.name] = (sha256_hex(data), member.size, keep)
    return out


def _hash_zip_members(path: Path) -> dict[str, tuple[str, int, bytes]]:
    out: dict[str, tuple[str, int, bytes]] = {}
    with zipfile.ZipFile(str(path), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            data = zf.read(info.filename)
            keep = data if len(data) <= 2 * 1024 * 1024 else b""
            out[info.filename] = (sha256_hex(data), info.file_size, keep)
    return out


def _hash_archive(path: Path) -> dict[str, tuple[str, int, bytes]]:
    name = path.name.lower()
    if name.endswith(".zip"):
        return _hash_zip_members(path)
    # Defer to tar; tarfile auto-detects compression with mode "r:*".
    return _hash_tar_members(path)


# === Config text engine ===========================================

def _looks_like_config_text(data: bytes) -> bool:
    if not data or len(data) > _CONFIG_TEXT_MAX_BYTES:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Reject if there are NUL bytes (binary masquerading as text).
    if "\x00" in text:
        return False
    # Heuristic: at least one non-comment line carries `=` or `:`.
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped or ":" in stripped:
            return True
    return False


def _config_text_diff(path: str, left: bytes, right: bytes) -> ConfigTextDiff:
    left_text = left.decode("utf-8", errors="replace").splitlines(keepends=True)
    right_text = right.decode("utf-8", errors="replace").splitlines(keepends=True)
    udiff = list(difflib.unified_diff(
        left_text, right_text,
        fromfile=f"a/{path}", tofile=f"b/{path}",
        lineterm="",
    ))
    added = sum(1 for line in udiff if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in udiff if line.startswith("-") and not line.startswith("---"))
    return ConfigTextDiff(
        path=path,
        left_lines=len(left_text),
        right_lines=len(right_text),
        added_lines=added,
        removed_lines=removed,
        unified_diff="\n".join(udiff),
    )


# === ELF symbol-table engine (pure stdlib) =======================

@dataclass(frozen=True)
class _ElfSymbol:
    name: str
    value: int
    size: int
    info: int
    shndx: int

    def signature(self) -> tuple:
        # Used to detect "changed" symbols. We deliberately leave ``value``
        # out — addresses shift between builds without a real semantic
        # change. ``size`` + ``info`` (type+binding) is the meaningful
        # surface for tamper detection.
        return (self.size, self.info, self.shndx)


def _parse_elf_symbols(data: bytes) -> list[_ElfSymbol] | None:
    """Parse the ``.symtab`` of an ELF blob.

    Returns ``None`` if the blob is not ELF or the symbol table cannot
    be located (stripped binaries have no .symtab, only .dynsym; we
    fall back to .dynsym in that case).
    """
    if len(data) < 52 or data[:4] != _MAGIC_ELF:
        return None
    ei_class = data[4]   # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]    # 1 = LE, 2 = BE
    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2

    if is_64:
        # Elf64_Ehdr
        ehdr_fmt = endian + "16sHHIQQQIHHHHHH"
        ehdr_size = struct.calcsize(ehdr_fmt)
        if len(data) < ehdr_size:
            return None
        (_e_ident, _e_type, _e_machine, _e_version,
         _e_entry, _e_phoff, e_shoff, _e_flags,
         _e_ehsize, _e_phentsize, _e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = struct.unpack(ehdr_fmt, data[:ehdr_size])
        shdr_fmt = endian + "IIQQQQIIQQ"
    else:
        # Elf32_Ehdr
        ehdr_fmt = endian + "16sHHIIIIIHHHHHH"
        ehdr_size = struct.calcsize(ehdr_fmt)
        if len(data) < ehdr_size:
            return None
        (_e_ident, _e_type, _e_machine, _e_version,
         _e_entry, _e_phoff, e_shoff, _e_flags,
         _e_ehsize, _e_phentsize, _e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = struct.unpack(ehdr_fmt, data[:ehdr_size])
        shdr_fmt = endian + "IIIIIIIIII"

    shdr_size = struct.calcsize(shdr_fmt)
    if e_shoff + e_shnum * shdr_size > len(data):
        return None

    sections: list[tuple[int, int, int, int, int]] = []
    for i in range(e_shnum):
        base = e_shoff + i * shdr_size
        fields = struct.unpack(shdr_fmt, data[base:base + shdr_size])
        # 64-bit: (name, type, flags, addr, offset, size, link, info,
        # addralign, entsize). 32-bit: same shape but i32.
        name = fields[0]
        sh_type = fields[1]
        offset = fields[4]
        size = fields[5]
        link = fields[6]
        sections.append((name, sh_type, offset, size, link))

    # Section-header string table.
    if e_shstrndx >= e_shnum:
        return None
    shstr_off = sections[e_shstrndx][2]
    shstr_size = sections[e_shstrndx][3]
    shstr_blob = data[shstr_off:shstr_off + shstr_size]

    def section_name(name_off: int) -> str:
        end = shstr_blob.find(b"\x00", name_off)
        if end < 0:
            end = len(shstr_blob)
        return shstr_blob[name_off:end].decode("ascii", errors="replace")

    # Pick .symtab (preferred) then fall back to .dynsym.
    symtab_idx = None
    dynsym_idx = None
    for i, sec in enumerate(sections):
        nm = section_name(sec[0])
        if nm == ".symtab":
            symtab_idx = i
        elif nm == ".dynsym":
            dynsym_idx = i
    target_idx = symtab_idx if symtab_idx is not None else dynsym_idx
    if target_idx is None:
        return None

    _, _, sym_off, sym_size, str_link = sections[target_idx]
    if str_link >= e_shnum:
        return None
    str_off = sections[str_link][2]
    str_size = sections[str_link][3]
    str_blob = data[str_off:str_off + str_size]

    def sym_name(name_off: int) -> str:
        end = str_blob.find(b"\x00", name_off)
        if end < 0:
            end = len(str_blob)
        return str_blob[name_off:end].decode("ascii", errors="replace")

    if is_64:
        # Elf64_Sym: name(I) info(B) other(B) shndx(H) value(Q) size(Q)
        sym_fmt = endian + "IBBHQQ"
    else:
        # Elf32_Sym: name(I) value(I) size(I) info(B) other(B) shndx(H)
        sym_fmt = endian + "IIIBBH"
    entry_size = struct.calcsize(sym_fmt)
    if sym_size % entry_size != 0:
        return None

    symbols: list[_ElfSymbol] = []
    for i in range(sym_size // entry_size):
        base = sym_off + i * entry_size
        fields = struct.unpack(sym_fmt, data[base:base + entry_size])
        if is_64:
            name_off, info, _other, shndx, value, size = fields
        else:
            name_off, value, size, info, _other, shndx = fields
        nm = sym_name(name_off)
        if not nm:
            continue
        symbols.append(_ElfSymbol(name=nm, value=value, size=size, info=info, shndx=shndx))
    return symbols


def _elf_symbol_diff(path: str, left: bytes, right: bytes) -> ElfSymbolDiff | None:
    left_syms = _parse_elf_symbols(left)
    right_syms = _parse_elf_symbols(right)
    if left_syms is None and right_syms is None:
        return None
    diff = ElfSymbolDiff(path=path)
    left_by_name = {s.name: s for s in (left_syms or [])}
    right_by_name = {s.name: s for s in (right_syms or [])}
    for name, sym in left_by_name.items():
        if name not in right_by_name:
            diff.removed.append(name)
            continue
        if sym.signature() != right_by_name[name].signature():
            diff.changed.append(name)
        else:
            diff.unchanged_count += 1
    for name in right_by_name.keys():
        if name not in left_by_name:
            diff.added.append(name)
    diff.added.sort()
    diff.removed.sort()
    diff.changed.sort()
    return diff


# === BMU partition engine =========================================

def _hash_bmu_partitions(path: Path) -> dict[str, tuple[str, int]]:
    """Return ``bmu_partition/<variant_name>[.N] -> (sha256, size)``."""
    # Local import keeps the module standalone-importable when the
    # bmu subpackage's optional deps are missing (e.g. pure-stdlib unit
    # tests that never look at BMU).
    from dcent_toolbox.bmu.parser import parse_bmu

    container = parse_bmu(path)
    out: dict[str, tuple[str, int]] = {}
    used: dict[str, int] = {}
    with open(path, "rb") as f:
        for part in container.partitions:
            if part.bmu_offset == 0 or part.part_size == 0:
                continue
            base = part.variant_name or f"partition_{part.index:02d}"
            seq = used.get(base, 0)
            used[base] = seq + 1
            key = f"bmu_partition/{base}.{seq:02d}" if seq > 0 else f"bmu_partition/{base}"
            f.seek(part.bmu_offset)
            h = hashlib.sha256()
            remaining = part.part_size
            while remaining > 0:
                chunk = f.read(min(1 << 20, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
            out[key] = (h.hexdigest(), part.part_size)
    return out


# === Top-level diff =================================================

def compute_firmware_diff(
    left_path: str | Path,
    right_path: str | Path,
) -> FirmwareDiff:
    """Compute a structural diff between two firmware artifacts.

    Both arguments must exist on the local filesystem. The classifier
    picks an engine per side; mixed engines emit a warning but still
    run. For tar/zip archives the entries are unioned by tree path.
    """
    left = Path(left_path)
    right = Path(right_path)
    if not left.is_file():
        raise FileNotFoundError(f"Left artifact not found: {left}")
    if not right.is_file():
        raise FileNotFoundError(f"Right artifact not found: {right}")

    left_head = _read_head(left, n=8)
    right_head = _read_head(right, n=8)
    left_engine = _classify_artifact(left, left_head)
    right_engine = _classify_artifact(right, right_head)

    diff = FirmwareDiff(
        left_path=str(left),
        right_path=str(right),
        left_engine=left_engine,
        right_engine=right_engine,
    )

    if left_engine != right_engine:
        diff.warnings.append(
            f"engine mismatch: left={left_engine}, right={right_engine}; "
            "comparing at the lowest common shape"
        )

    # --- Archive vs archive ---------------------------------------
    if left_engine == ENGINE_FILE_TREE and right_engine == ENGINE_FILE_TREE:
        left_map = _hash_archive(left)
        right_map = _hash_archive(right)
        _diff_tree_maps(diff, left_map, right_map, engine=ENGINE_FILE_TREE)
        diff.summarize()
        return diff

    # --- BMU vs BMU ----------------------------------------------
    if left_engine == ENGINE_PARTITION and right_engine == ENGINE_PARTITION:
        left_parts = _hash_bmu_partitions(left)
        right_parts = _hash_bmu_partitions(right)
        # Flatten to the same (path, (sha256, size, bytes)) shape used
        # by archive maps; partition payloads are too large to retain
        # in memory, so we pass ``b""``.
        l = {k: (v[0], v[1], b"") for k, v in left_parts.items()}
        r = {k: (v[0], v[1], b"") for k, v in right_parts.items()}
        _diff_tree_maps(diff, l, r, engine=ENGINE_PARTITION)
        diff.summarize()
        return diff

    # --- Raw vs raw ----------------------------------------------
    # This covers (raw, raw) and any mixed pair we don't have a tree
    # walker for. We hash each file as a single tree node and let the
    # config/ELF engines kick in if both sides are small enough.
    left_data = left.read_bytes()
    right_data = right.read_bytes()
    left_sha = sha256_hex(left_data)
    right_sha = sha256_hex(right_data)
    name = left.name if left.name == right.name else f"{left.name} ↔ {right.name}"
    change = CHANGE_UNCHANGED if left_sha == right_sha else CHANGE_CHANGED
    diff.entries.append(DiffEntry(
        path=name,
        change=change,
        engine=ENGINE_RAW_BINARY,
        left_sha256=left_sha,
        right_sha256=right_sha,
        left_size=len(left_data),
        right_size=len(right_data),
    ))
    if change == CHANGE_CHANGED:
        _maybe_run_text_or_elf(diff, name, left_data, right_data)
    diff.summarize()
    return diff


def _diff_tree_maps(
    diff: FirmwareDiff,
    left_map: dict[str, tuple[str, int, bytes]],
    right_map: dict[str, tuple[str, int, bytes]],
    *,
    engine: str,
) -> None:
    """Union of left and right tree maps. Emits one DiffEntry per
    unioned path, then runs the config/ELF engines on changed entries
    where both sides retained their payload."""
    all_paths = sorted(set(left_map.keys()) | set(right_map.keys()))
    for path in all_paths:
        l = left_map.get(path)
        r = right_map.get(path)
        if l is None and r is not None:
            sha, size, _ = r
            diff.entries.append(DiffEntry(
                path=path, change=CHANGE_ADDED, engine=engine,
                left_sha256=None, right_sha256=sha,
                left_size=None, right_size=size,
            ))
            continue
        if r is None and l is not None:
            sha, size, _ = l
            diff.entries.append(DiffEntry(
                path=path, change=CHANGE_REMOVED, engine=engine,
                left_sha256=sha, right_sha256=None,
                left_size=size, right_size=None,
            ))
            continue
        # Both sides present — the None-branch continues above cover the other cases.
        if l is None or r is None:  # should not happen; guard against future refactor drift
            continue
        l_sha, l_size, l_data = l
        r_sha, r_size, r_data = r
        change = CHANGE_UNCHANGED if l_sha == r_sha else CHANGE_CHANGED
        diff.entries.append(DiffEntry(
            path=path, change=change, engine=engine,
            left_sha256=l_sha, right_sha256=r_sha,
            left_size=l_size, right_size=r_size,
        ))
        if change == CHANGE_CHANGED and l_data and r_data:
            _maybe_run_text_or_elf(diff, path, l_data, r_data)


def _maybe_run_text_or_elf(
    diff: FirmwareDiff,
    path: str,
    left_data: bytes,
    right_data: bytes,
) -> None:
    """Run the config-text and ELF-symbol engines where applicable."""
    if left_data[:4] == _MAGIC_ELF and right_data[:4] == _MAGIC_ELF:
        sym = _elf_symbol_diff(path, left_data, right_data)
        if sym is not None:
            diff.symbol_diffs.append(sym)
        return
    if _looks_like_config_text(left_data) and _looks_like_config_text(right_data):
        diff.config_diffs.append(_config_text_diff(path, left_data, right_data))


# === Renderers ====================================================

def render_firmware_diff_json(
    diff: FirmwareDiff,
    *,
    include_unchanged: bool = False,
    indent: int = 2,
) -> str:
    return json.dumps(diff.to_dict(include_unchanged=include_unchanged), indent=indent)


def render_firmware_diff_md(
    diff: FirmwareDiff,
    *,
    include_unchanged: bool = False,
) -> str:
    lines: list[str] = []
    lines.append("# Firmware Diff")
    lines.append("")
    lines.append(f"- **Left:** `{diff.left_path}` ({diff.left_engine})")
    lines.append(f"- **Right:** `{diff.right_path}` ({diff.right_engine})")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| change | count |")
    lines.append("| --- | ---: |")
    lines.append(f"| added | {diff.added} |")
    lines.append(f"| removed | {diff.removed} |")
    lines.append(f"| changed | {diff.changed} |")
    lines.append(f"| unchanged | {diff.unchanged} |")
    lines.append(f"| **clean** | {'yes' if diff.is_clean() else 'no'} |")
    if diff.warnings:
        lines.append("")
        lines.append("## Warnings")
        for w in diff.warnings:
            lines.append(f"- {w}")
    lines.append("")
    lines.append("## Entries")
    lines.append("")
    lines.append("| path | change | engine | left_sha256 | right_sha256 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for entry in diff.entries:
        if not include_unchanged and entry.change == CHANGE_UNCHANGED:
            continue
        l = (entry.left_sha256 or "—")[:16]
        r = (entry.right_sha256 or "—")[:16]
        lines.append(f"| `{entry.path}` | {entry.change} | {entry.engine} | `{l}` | `{r}` |")
    if diff.config_diffs:
        lines.append("")
        lines.append("## Config diffs")
        for c in diff.config_diffs:
            lines.append("")
            lines.append(f"### `{c.path}`")
            lines.append(f"+{c.added_lines} / -{c.removed_lines} lines")
            lines.append("")
            lines.append("```diff")
            lines.append(c.unified_diff)
            lines.append("```")
    if diff.symbol_diffs:
        lines.append("")
        lines.append("## ELF symbol diffs")
        for s in diff.symbol_diffs:
            lines.append("")
            lines.append(f"### `{s.path}`")
            lines.append(
                f"+{len(s.added)} / -{len(s.removed)} / "
                f"~{len(s.changed)} (unchanged: {s.unchanged_count})"
            )
            if s.added:
                lines.append("")
                lines.append("**Added:** " + ", ".join(f"`{n}`" for n in s.added[:25]))
            if s.removed:
                lines.append("")
                lines.append("**Removed:** " + ", ".join(f"`{n}`" for n in s.removed[:25]))
            if s.changed:
                lines.append("")
                lines.append("**Changed:** " + ", ".join(f"`{n}`" for n in s.changed[:25]))
    return "\n".join(lines)


def render_firmware_diff_tree(
    diff: FirmwareDiff,
    *,
    include_unchanged: bool = False,
) -> str:
    """ASCII tree view grouped by path prefix."""
    glyphs = {
        CHANGE_ADDED: "+",
        CHANGE_REMOVED: "-",
        CHANGE_CHANGED: "~",
        CHANGE_UNCHANGED: " ",
    }
    lines: list[str] = []
    lines.append(f"firmware-diff: {diff.left_path}  →  {diff.right_path}")
    lines.append(
        f"  summary: +{diff.added} -{diff.removed} ~{diff.changed} "
        f"={diff.unchanged}  ({'clean' if diff.is_clean() else 'drift'})"
    )
    if diff.warnings:
        for w in diff.warnings:
            lines.append(f"  ! {w}")
    last_prefix: list[str] = []
    for entry in sorted(diff.entries, key=lambda e: e.path):
        if not include_unchanged and entry.change == CHANGE_UNCHANGED:
            continue
        parts = entry.path.split("/")
        # Print intermediate dir lines for the first time we see each prefix.
        for depth in range(len(parts) - 1):
            prefix = parts[: depth + 1]
            if len(last_prefix) <= depth or last_prefix[depth] != prefix[depth]:
                indent = "  " * (depth + 1)
                lines.append(f"{indent}{parts[depth]}/")
        last_prefix = parts[:-1]
        indent = "  " * len(parts)
        glyph = glyphs.get(entry.change, "?")
        l = (entry.left_sha256 or "—")[:12]
        r = (entry.right_sha256 or "—")[:12]
        lines.append(f"{indent}{glyph} {parts[-1]}  {l} → {r}")
    return "\n".join(lines)


# === Baseline manifest schema ====================================

def build_baseline_manifest(
    *,
    name: str,
    description: str,
    targets: Iterable[dict],
) -> dict:
    """Construct a baseline manifest in the canonical schema.

    Schema (v1):

    ::

        {
            "schema": "dcent-fleet-baseline-v1",
            "name": "...",
            "description": "...",
            "targets": [
                {
                    "remote_path": "/etc/dcent/config.toml",
                    "sha256": "..."
                },
                ...
            ]
        }
    """
    return {
        "schema": "dcent-fleet-baseline-v1",
        "name": name,
        "description": description,
        "targets": list(targets),
    }


def load_baseline_manifest(path: str | Path) -> dict:
    """Load and validate a baseline manifest JSON file."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Baseline manifest not found: {p}")
    raw = json.loads(p.read_text(encoding="utf-8"))
    schema = raw.get("schema")
    if schema != "dcent-fleet-baseline-v1":
        raise ValueError(
            f"Unsupported baseline schema {schema!r}; expected dcent-fleet-baseline-v1"
        )
    targets = raw.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Baseline manifest has no `targets` array")
    for entry in targets:
        if not isinstance(entry, dict):
            raise ValueError("Baseline `targets` entries must be objects")
        if "remote_path" not in entry or "sha256" not in entry:
            raise ValueError(
                "Baseline target entries must include `remote_path` and `sha256`"
            )
    return raw


# === Fleet drift (SSH read-only) =================================

async def _probe_one_host(
    ip: str,
    baseline: dict,
    *,
    ssh_runner,
    credentials,
    timeout: float,
) -> HostDrift:
    """Probe a single host. ``ssh_runner`` is the awaitable used to
    execute a shell command and return stdout (``None`` on failure)."""
    host = HostDrift(ip=ip, reachable=False)
    # Walk credentials until one of them lets a `true` command through.
    user: str | None = None
    password: str | None = None
    for u, p in credentials:
        result = await ssh_runner(ip=ip, user=u, password=p, cmd="true", timeout=timeout)
        if result is not None:
            user = u
            password = p
            host.reachable = True
            break
    if not host.reachable:
        host.error = "ssh unreachable (no credential succeeded)"
        return host

    for entry in baseline["targets"]:
        remote = entry["remote_path"]
        expected = entry["sha256"].lower()
        # Quote the remote path defensively but stay POSIX-portable.
        safe = remote.replace("'", "'\\''")
        cmd = f"sha256sum '{safe}' 2>/dev/null | awk '{{print $1}}'"
        out = await ssh_runner(ip=ip, user=user, password=password, cmd=cmd, timeout=timeout)
        if out is None:
            host.missing += 1
            host.entries.append(DiffEntry(
                path=remote,
                change=CHANGE_REMOVED,
                engine=ENGINE_RAW_BINARY,
                left_sha256=expected,
                right_sha256=None,
                note="ssh command failed",
            ))
            continue
        actual = out.strip().lower()
        if not actual:
            host.missing += 1
            host.entries.append(DiffEntry(
                path=remote,
                change=CHANGE_REMOVED,
                engine=ENGINE_RAW_BINARY,
                left_sha256=expected,
                right_sha256=None,
                note="remote file missing or unreadable",
            ))
            continue
        if actual == expected:
            host.matched += 1
            host.entries.append(DiffEntry(
                path=remote,
                change=CHANGE_UNCHANGED,
                engine=ENGINE_RAW_BINARY,
                left_sha256=expected,
                right_sha256=actual,
            ))
        else:
            host.drifted += 1
            host.entries.append(DiffEntry(
                path=remote,
                change=CHANGE_CHANGED,
                engine=ENGINE_RAW_BINARY,
                left_sha256=expected,
                right_sha256=actual,
                note="sha256 drift vs baseline",
            ))
    return host


async def compute_fleet_drift(
    baseline_path: str | Path,
    target_spec: str,
    *,
    ssh_runner=None,
    credentials: Sequence[tuple[str, str]] | None = None,
    concurrency: int = 8,
    timeout: float = 10.0,
) -> FleetDrift:
    """Probe each host in ``target_spec`` against ``baseline_path``.

    ``target_spec`` is anything :func:`dcent_toolbox.utils.targets.resolve_targets`
    accepts (single IP, CIDR, range, or CSV path).

    ``ssh_runner`` defaults to :func:`dcent_toolbox.transport.ssh.ssh_command`;
    tests pass a stub.

    ``credentials`` defaults to :data:`dcent_toolbox.core.credentials.ALL_CREDENTIALS`.

    Read-only — runs ``sha256sum`` per declared remote path. Never
    writes, restarts, or reboots.
    """
    from dcent_toolbox.utils.targets import resolve_targets

    baseline = load_baseline_manifest(baseline_path)
    if ssh_runner is None:
        from dcent_toolbox.transport.ssh import ssh_command as _real_runner
        ssh_runner = _real_runner
    if credentials is None:
        from dcent_toolbox.core.credentials import ALL_CREDENTIALS
        credentials = ALL_CREDENTIALS

    # ``target_spec`` may be a single token (IP / CIDR / range / CSV
    # path) OR a comma-separated bundle of tokens. resolve_targets()
    # itself doesn't split on commas, so we do it here.
    raw_tokens = [t.strip() for t in target_spec.split(",") if t.strip()]
    miners = resolve_targets(raw_tokens) if raw_tokens else []
    sem = asyncio.Semaphore(concurrency)

    async def _bound(ip: str) -> HostDrift:
        async with sem:
            return await _probe_one_host(
                ip,
                baseline,
                ssh_runner=ssh_runner,
                credentials=credentials,
                timeout=timeout,
            )

    results = await asyncio.gather(*[_bound(m.ip) for m in miners])
    drift = FleetDrift(
        baseline_path=str(baseline_path),
        target_spec=target_spec,
        hosts=list(results),
    )
    return drift


def render_fleet_drift_json(drift: FleetDrift, *, indent: int = 2) -> str:
    return json.dumps(drift.to_dict(), indent=indent)


def render_fleet_drift_md(drift: FleetDrift) -> str:
    lines: list[str] = []
    lines.append("# Fleet Drift Report")
    lines.append("")
    lines.append(f"- **Baseline:** `{drift.baseline_path}`")
    lines.append(f"- **Target:** `{drift.target_spec}`")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| metric | count |")
    lines.append("| --- | ---: |")
    lines.append(f"| hosts | {len(drift.hosts)} |")
    lines.append(f"| reachable | {drift.reachable_count()} |")
    lines.append(f"| unreachable | {drift.unreachable_count()} |")
    lines.append(f"| clean | {drift.clean_count()} |")
    lines.append(f"| drifted | {drift.drift_count()} |")
    lines.append("")
    lines.append("## Hosts")
    lines.append("")
    lines.append("| ip | reachable | matched | drifted | missing | status |")
    lines.append("| --- | :-: | ---: | ---: | ---: | --- |")
    for h in drift.hosts:
        status = (
            "unreachable" if not h.reachable
            else "clean" if h.is_clean()
            else "DRIFT"
        )
        lines.append(
            f"| `{h.ip}` | {'yes' if h.reachable else 'no'} | "
            f"{h.matched} | {h.drifted} | {h.missing} | {status} |"
        )
    # Drift detail blocks.
    drift_hosts = [h for h in drift.hosts if h.reachable and not h.is_clean()]
    if drift_hosts:
        lines.append("")
        lines.append("## Drift detail")
        for h in drift_hosts:
            lines.append("")
            lines.append(f"### `{h.ip}`")
            lines.append("")
            lines.append("| path | change | expected | actual |")
            lines.append("| --- | --- | --- | --- |")
            for e in h.entries:
                if e.change == CHANGE_UNCHANGED:
                    continue
                exp = (e.left_sha256 or "—")[:16]
                act = (e.right_sha256 or "—")[:16]
                lines.append(f"| `{e.path}` | {e.change} | `{exp}` | `{act}` |")
    return "\n".join(lines)


def render_fleet_drift_tree(drift: FleetDrift) -> str:
    glyphs = {
        CHANGE_ADDED: "+",
        CHANGE_REMOVED: "-",
        CHANGE_CHANGED: "~",
        CHANGE_UNCHANGED: " ",
    }
    lines: list[str] = []
    lines.append(f"fleet-drift: baseline={drift.baseline_path}  target={drift.target_spec}")
    lines.append(
        f"  summary: hosts={len(drift.hosts)} reachable={drift.reachable_count()} "
        f"clean={drift.clean_count()} drift={drift.drift_count()} "
        f"unreachable={drift.unreachable_count()}"
    )
    for h in drift.hosts:
        status = (
            "unreachable" if not h.reachable
            else "clean" if h.is_clean()
            else "DRIFT"
        )
        lines.append(f"  {h.ip}: {status}  matched={h.matched} drift={h.drifted} missing={h.missing}")
        if h.error:
            lines.append(f"    ! {h.error}")
        for e in h.entries:
            if e.change == CHANGE_UNCHANGED:
                continue
            glyph = glyphs.get(e.change, "?")
            l = (e.left_sha256 or "—")[:12]
            r = (e.right_sha256 or "—")[:12]
            lines.append(f"    {glyph} {e.path}  {l} → {r}")
    return "\n".join(lines)
