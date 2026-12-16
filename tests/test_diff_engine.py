"""Tests for the firmware diff engine + fleet drift detector.

Killer feature #1 per the 2026-05-15 Supremacy Sweep. These tests build
synthetic fixtures (tar.gz, ELF, BMU-shaped, baseline manifest) so they
work fully offline.
"""

from __future__ import annotations

import asyncio
import io
import json
import struct
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.core import diff_engine as de
from dcent_toolbox.core.diff_engine import (
    CHANGE_ADDED,
    CHANGE_CHANGED,
    CHANGE_REMOVED,
    CHANGE_UNCHANGED,
    ENGINE_ELF_SYMBOLS,
    ENGINE_FILE_TREE,
    ENGINE_PARTITION,
    ENGINE_RAW_BINARY,
    FirmwareDiff,
    FleetDrift,
    HostDrift,
    build_baseline_manifest,
    compute_firmware_diff,
    compute_fleet_drift,
    load_baseline_manifest,
    render_firmware_diff_json,
    render_firmware_diff_md,
    render_firmware_diff_tree,
    render_fleet_drift_json,
    render_fleet_drift_md,
    render_fleet_drift_tree,
    sha256_hex,
)


# ====================================================================
# Synthetic fixtures
# ====================================================================


def _write_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    """Write a tar.gz at ``path`` containing the given ``name -> bytes`` map."""
    with tarfile.open(str(path), "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def _minimal_elf(
    symbols: list[tuple[str, int, int]],
    *,
    is_64: bool,
    little_endian: bool,
) -> bytes:
    """Build a minimal ELF with a ``.symtab`` for any class/endian combo.

    ``_parse_elf_symbols`` branches on ``e_ident[EI_CLASS]`` (1=ELF32,
    2=ELF64) and ``e_ident[EI_DATA]`` (1=LE, 2=BE), yielding **4** code
    paths with distinct ``ehdr_fmt`` / ``shdr_fmt`` / ``sym_fmt`` struct
    layouts. This builder packs each combination byte-exactly so a
    regression in any of the four ``struct`` format strings (notably the
    ELF64 ``shdr_fmt`` used by the real aarch64 ``dcentrald`` binary, or
    the big-endian ``>`` branch) makes the corresponding test FAIL rather
    than ship a silent "no symbol changes".

    Each ``(name, size, info)`` becomes a symbol. The layout:

        [Ehdr]
        [.shstrtab]
        [.strtab]
        [.symtab]
        [section headers]

    Sections array is: NULL, .shstrtab, .strtab, .symtab. The Ehdr's
    e_shstrndx points at index 1.
    """
    endian = "<" if little_endian else ">"
    ei_data = 1 if little_endian else 2
    ei_class = 2 if is_64 else 1

    # struct formats — mirror ``_parse_elf_symbols`` exactly.
    if is_64:
        ehdr_fmt = endian + "16sHHIQQQIHHHHHH"   # Elf64_Ehdr = 64 bytes
        shdr_fmt = endian + "IIQQQQIIQQ"          # Elf64_Shdr = 64 bytes
        sym_fmt = endian + "IBBHQQ"               # Elf64_Sym  = 24 bytes
    else:
        ehdr_fmt = endian + "16sHHIIIIIHHHHHH"    # Elf32_Ehdr = 52 bytes
        shdr_fmt = endian + "IIIIIIIIII"          # Elf32_Shdr = 40 bytes
        sym_fmt = endian + "IIIBBH"               # Elf32_Sym  = 16 bytes
    ehdr_size = struct.calcsize(ehdr_fmt)
    shdr_size = struct.calcsize(shdr_fmt)
    sym_entry_size = struct.calcsize(sym_fmt)

    # ----- string tables -----
    shstr = b"\x00.shstrtab\x00.strtab\x00.symtab\x00"
    strtab_chunks = [b"\x00"]
    name_offsets = []
    for name, _, _ in symbols:
        name_offsets.append(sum(len(c) for c in strtab_chunks))
        strtab_chunks.append(name.encode("ascii") + b"\x00")
    strtab = b"".join(strtab_chunks)

    # ----- .symtab -----
    def _pack_sym(name_off: int, value: int, size: int, info: int,
                  other: int, shndx: int) -> bytes:
        if is_64:
            # Elf64_Sym: name(I) info(B) other(B) shndx(H) value(Q) size(Q)
            return struct.pack(sym_fmt, name_off, info, other, shndx,
                               value, size)
        # Elf32_Sym: name(I) value(I) size(I) info(B) other(B) shndx(H)
        return struct.pack(sym_fmt, name_off, value, size, info, other,
                           shndx)

    sym_blob = _pack_sym(0, 0, 0, 0, 0, 0)  # mandatory NULL symbol
    for (name, size, info), name_off in zip(symbols, name_offsets):
        sym_blob += _pack_sym(name_off, 0, size, info, 0, 1)
    sym_count = len(symbols) + 1
    sym_size = sym_count * sym_entry_size

    # ----- layout -----
    sh_count = 4  # NULL, .shstrtab, .strtab, .symtab
    shstr_off = ehdr_size
    strtab_off = shstr_off + len(shstr)
    symtab_off = strtab_off + len(strtab)
    shdrs_off = symtab_off + sym_size

    # ----- section headers -----
    # _parse_elf_symbols reads fields[0]=name, [1]=type, [4]=offset,
    # [5]=size, [6]=link for both classes (the 64-bit shdr widens
    # flags/addr/offset/size/addralign/entsize to Q but keeps the index
    # mapping identical), so a single positional packer covers both.
    def _pack_shdr(name: int, sh_type: int, offset: int, size: int,
                   link: int, entsize: int) -> bytes:
        return struct.pack(shdr_fmt, name, sh_type, 0, 0, offset, size,
                           link, 0, 1, entsize)

    sh_null = _pack_shdr(0, 0, 0, 0, 0, 0)
    sh_shstr = _pack_shdr(shstr.index(b".shstrtab"), 3, shstr_off,
                          len(shstr), 0, 0)
    sh_strtab = _pack_shdr(shstr.index(b".strtab"), 3, strtab_off,
                           len(strtab), 0, 0)
    # .symtab (SYMTAB=2), sh_link → .strtab section (index 2).
    sh_symtab = _pack_shdr(shstr.index(b".symtab"), 2, symtab_off,
                           sym_size, 2, sym_entry_size)

    # ----- Ehdr -----
    e_ident = (b"\x7fELF" + bytes([ei_class, ei_data, 1, 0])
               + b"\x00" * 8)
    assert len(e_ident) == 16
    ehdr = struct.pack(
        ehdr_fmt,
        e_ident,
        2,         # e_type = ET_EXEC
        0x28,      # e_machine (arbitrary)
        1,         # e_version
        0,         # e_entry
        0,         # e_phoff
        shdrs_off, # e_shoff
        0,         # e_flags
        ehdr_size, # e_ehsize
        0,         # e_phentsize
        0,         # e_phnum
        shdr_size, # e_shentsize
        sh_count,  # e_shnum
        1,         # e_shstrndx → .shstrtab
    )
    assert len(ehdr) == ehdr_size
    return (ehdr + shstr + strtab + sym_blob
            + sh_null + sh_shstr + sh_strtab + sh_symtab)


def _minimal_elf32(symbols: list[tuple[str, int, int]]) -> bytes:
    """Minimal little-endian ELF32 with a ``.symtab`` (legacy helper).

    Preserved verbatim in behaviour for the existing ELF32-LE test;
    delegates to the generalized :func:`_minimal_elf` builder.
    """
    return _minimal_elf(symbols, is_64=False, little_endian=True)


def _minimal_elf64(symbols: list[tuple[str, int, int]]) -> bytes:
    """Minimal little-endian ELF64 — matches the real aarch64
    ``dcentrald`` binary's class/endian."""
    return _minimal_elf(symbols, is_64=True, little_endian=True)


def _minimal_elf32_be(symbols: list[tuple[str, int, int]]) -> bytes:
    """Minimal big-endian ELF32 (exercises the ``>`` struct branch)."""
    return _minimal_elf(symbols, is_64=False, little_endian=False)


def _minimal_elf64_be(symbols: list[tuple[str, int, int]]) -> bytes:
    """Minimal big-endian ELF64 (64-bit + ``>`` struct branches)."""
    return _minimal_elf(symbols, is_64=True, little_endian=False)


def _bmu_with_partitions(parts: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal BMU container with the given ``(variant, payload)``
    partitions. Each partition slot is 0xAC bytes per the live-sample
    layout. Payloads are placed sequentially after the partition table.
    """
    magic = 0xABABABAB
    part_count = len(parts)
    pt_offset = 0x80
    pt_size = part_count * 0xAC
    data_start = max(pt_offset + pt_size, 0x4000)

    # Header (64 bytes).
    header = bytearray(64)
    struct.pack_into("<I", header, 0, magic)
    struct.pack_into("<I", header, 4, 1)              # version
    struct.pack_into("<I", header, 8, 0x24)           # header_len
    struct.pack_into("<I", header, 12, part_count)    # part_count
    struct.pack_into("<I", header, 16, 0xAC)          # entry_stride (172 bytes)
    struct.pack_into("<I", header, 20, data_start)    # data_start
    struct.pack_into("<I", header, 24, 0)             # timestamp
    struct.pack_into("<I", header, 36, 0)             # body_flags

    # Partition table at 0x80.
    pt = bytearray(pt_size)
    payloads: list[bytes] = []
    offset_cursor = data_start
    for i, (variant, payload) in enumerate(parts):
        rec = bytearray(0xAC)
        # variant_name @ 0x08, length 32.
        name_bytes = variant.encode("ascii")[:32]
        rec[0x08:0x08 + len(name_bytes)] = name_bytes
        # bmu_offset @ 0x48, part_size @ 0x4C.
        struct.pack_into("<I", rec, 0x48, offset_cursor)
        struct.pack_into("<I", rec, 0x4C, len(payload))
        # filename @ 0x54.
        fname = f"{variant}.bin".encode("ascii")[:32]
        rec[0x54:0x54 + len(fname)] = fname
        pt[i * 0xAC:(i + 1) * 0xAC] = rec
        payloads.append(payload)
        offset_cursor += len(payload)

    # Assemble: header + pad up to 0x80 + partition table + pad to
    # data_start + payloads.
    blob = bytearray(header)
    if len(blob) < pt_offset:
        blob += b"\x00" * (pt_offset - len(blob))
    blob += pt
    if len(blob) < data_start:
        blob += b"\x00" * (data_start - len(blob))
    for p in payloads:
        blob += p
    return bytes(blob)


# ====================================================================
# Tree-map diff (tar.gz)
# ====================================================================


def test_compute_firmware_diff_targz_changed_file(tmp_path: Path):
    """Two tar.gz where one inner file differs — engine reports ``changed``."""
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {
        "etc/version": b"1.0.0\n",
        "etc/config.toml": b"pool = \"public-pool.io\"\n",
    })
    _write_tar_gz(right, {
        "etc/version": b"1.0.1\n",  # changed
        "etc/config.toml": b"pool = \"public-pool.io\"\n",
    })

    diff = compute_firmware_diff(left, right)
    assert diff.left_engine == ENGINE_FILE_TREE
    assert diff.right_engine == ENGINE_FILE_TREE
    by_path = {e.path: e for e in diff.entries}
    assert by_path["etc/version"].change == CHANGE_CHANGED
    assert by_path["etc/config.toml"].change == CHANGE_UNCHANGED
    assert diff.changed == 1
    assert diff.added == 0
    assert diff.removed == 0
    assert diff.unchanged == 1
    assert not diff.is_clean()


def test_compute_firmware_diff_targz_added_and_removed(tmp_path: Path):
    """One file added + one removed → both tagged correctly."""
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {
        "bin/old_tool": b"#!/bin/sh\necho old\n",
        "etc/keep": b"unchanged\n",
    })
    _write_tar_gz(right, {
        "bin/new_tool": b"#!/bin/sh\necho new\n",
        "etc/keep": b"unchanged\n",
    })

    diff = compute_firmware_diff(left, right)
    by_path = {e.path: e for e in diff.entries}
    assert by_path["bin/old_tool"].change == CHANGE_REMOVED
    assert by_path["bin/new_tool"].change == CHANGE_ADDED
    assert by_path["etc/keep"].change == CHANGE_UNCHANGED
    assert diff.added == 1
    assert diff.removed == 1
    assert diff.changed == 0
    assert diff.unchanged == 1


def test_compute_firmware_diff_identical_clean(tmp_path: Path):
    """Identical tarballs → ``is_clean()`` true, zero non-unchanged entries."""
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    payload = {"etc/version": b"1.0.0\n", "bin/dcentrald": b"\x7fELFstub"}
    _write_tar_gz(left, payload)
    _write_tar_gz(right, payload)

    diff = compute_firmware_diff(left, right)
    assert diff.is_clean()
    assert diff.changed == 0
    assert diff.added == 0
    assert diff.removed == 0


# ====================================================================
# Config text engine
# ====================================================================


def test_config_text_diff_emits_unified_diff(tmp_path: Path):
    """Changed config-like file produces a ConfigTextDiff entry."""
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {
        "etc/pool.toml": b"pool = \"a\"\nworker = \"x\"\n",
    })
    _write_tar_gz(right, {
        "etc/pool.toml": b"pool = \"b\"\nworker = \"x\"\n",
    })

    diff = compute_firmware_diff(left, right)
    assert len(diff.config_diffs) == 1
    c = diff.config_diffs[0]
    assert c.path == "etc/pool.toml"
    assert c.added_lines >= 1
    assert c.removed_lines >= 1
    assert "pool = \"b\"" in c.unified_diff


# ====================================================================
# ELF symbol engine
# ====================================================================


def test_elf_symbol_diff_added_removed_changed(tmp_path: Path):
    """ELF with one symbol added, one removed, one resized → all surface."""
    left_elf = _minimal_elf32([
        ("keep_me", 16, 0x12),
        ("removed_func", 32, 0x12),
        ("resize_func", 64, 0x12),
    ])
    right_elf = _minimal_elf32([
        ("keep_me", 16, 0x12),
        ("resize_func", 128, 0x12),  # size changed
        ("added_func", 24, 0x12),
    ])

    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {"bin/dcentrald": left_elf})
    _write_tar_gz(right, {"bin/dcentrald": right_elf})

    diff = compute_firmware_diff(left, right)
    assert len(diff.symbol_diffs) == 1
    sym = diff.symbol_diffs[0]
    assert sym.path == "bin/dcentrald"
    assert "added_func" in sym.added
    assert "removed_func" in sym.removed
    assert "resize_func" in sym.changed
    assert sym.unchanged_count >= 1


def test_elf_parser_handles_non_elf_gracefully():
    """Non-ELF input returns None instead of raising."""
    assert de._parse_elf_symbols(b"not an elf") is None
    assert de._parse_elf_symbols(b"") is None


# --- All 4 ELF class/endian code paths -------------------------------
#
# ``_parse_elf_symbols`` branches on EI_CLASS (32/64) and EI_DATA
# (LE/BE) → 4 distinct (ehdr_fmt, shdr_fmt, sym_fmt) struct triples.
# Pre-existing coverage only built ELF32-LE; the aarch64 ``dcentrald``
# binary is **ELF64-LE**, so a regression in the 64-bit ``shdr_fmt`` /
# ``sym_fmt`` (or the big-endian ``>`` branch) would parse a garbage
# symbol table and ship "no symbol changes" GREEN. These tests pin all
# four paths with a deterministic added/removed/changed delta.

_ELF_PATH_BUILDERS = {
    "elf32-le": (_minimal_elf32, False, "<"),
    "elf64-le": (_minimal_elf64, True, "<"),     # real aarch64 dcentrald
    "elf32-be": (_minimal_elf32_be, False, ">"),
    "elf64-be": (_minimal_elf64_be, True, ">"),
}


@pytest.mark.parametrize("variant", sorted(_ELF_PATH_BUILDERS))
def test_parse_elf_symbols_all_class_endian_paths(variant: str):
    """Direct parser check for every ELF class/endian combination.

    Asserts the parser extracts the exact symbol names + sizes the
    fixture encoded. A wrong ``shdr_fmt`` field width or a flipped
    endian prefix yields garbled name offsets / sizes and fails here.
    """
    builder, _is_64, _endian = _ELF_PATH_BUILDERS[variant]
    blob = builder([
        ("alpha", 16, 0x12),
        ("beta", 48, 0x12),
        ("gamma", 256, 0x21),
    ])
    syms = de._parse_elf_symbols(blob)
    assert syms is not None, f"{variant}: parser returned None"
    by_name = {s.name: s for s in syms}
    assert set(by_name) == {"alpha", "beta", "gamma"}, (
        f"{variant}: parsed names {sorted(by_name)} — struct format "
        "regression in this class/endian path"
    )
    assert by_name["alpha"].size == 16
    assert by_name["beta"].size == 48
    assert by_name["gamma"].size == 256
    assert by_name["gamma"].info == 0x21


@pytest.mark.parametrize("variant", sorted(_ELF_PATH_BUILDERS))
def test_elf_symbol_diff_added_removed_changed_all_paths(
    variant: str, tmp_path: Path
):
    """End-to-end diff (through ``compute_firmware_diff``) for each ELF
    class/endian path — added + removed + changed all detected.

    This is the path the firmware-diff killer feature actually exercises
    on a real aarch64 ``dcentrald`` (ELF64-LE). If the 64-bit or
    big-endian struct format regresses, the diff silently reports no
    symbol changes and these assertions fail.
    """
    builder, _is_64, _endian = _ELF_PATH_BUILDERS[variant]
    left_elf = builder([
        ("keep_me", 16, 0x12),
        ("removed_func", 32, 0x12),
        ("resize_func", 64, 0x12),
    ])
    right_elf = builder([
        ("keep_me", 16, 0x12),
        ("resize_func", 128, 0x12),  # size changed
        ("added_func", 24, 0x12),
    ])

    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {"bin/dcentrald": left_elf})
    _write_tar_gz(right, {"bin/dcentrald": right_elf})

    diff = compute_firmware_diff(left, right)
    assert len(diff.symbol_diffs) == 1, (
        f"{variant}: expected exactly one ELF symbol diff, got "
        f"{len(diff.symbol_diffs)} — likely a silent parse failure "
        "(struct-format regression in this class/endian path)"
    )
    sym = diff.symbol_diffs[0]
    assert sym.path == "bin/dcentrald"
    assert "added_func" in sym.added, f"{variant}: added not detected"
    assert "removed_func" in sym.removed, f"{variant}: removed not detected"
    assert "resize_func" in sym.changed, f"{variant}: resize not detected"
    assert "keep_me" not in sym.added
    assert "keep_me" not in sym.removed
    assert "keep_me" not in sym.changed
    assert sym.unchanged_count >= 1


def test_elf64_le_matches_real_aarch64_dcentrald_class_endian():
    """Regression pin: the ELF64-LE fixture has the byte-exact
    ``e_ident`` of a real aarch64 ``dcentrald`` (EI_CLASS=2, EI_DATA=1).

    Guards against the fixture itself silently degrading to ELF32 or BE
    and giving the ELF64-LE diff test false confidence.
    """
    blob = _minimal_elf64([("probe", 8, 0x12)])
    assert blob[:4] == b"\x7fELF"
    assert blob[4] == 2, "EI_CLASS must be ELFCLASS64 (2)"
    assert blob[5] == 1, "EI_DATA must be ELFDATA2LSB (1)"
    # Ehdr is 64 bytes for ELF64; e_shoff (offset 0x28, Q LE) must be
    # non-zero and within the blob.
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    assert 0 < e_shoff < len(blob)
    syms = de._parse_elf_symbols(blob)
    assert syms is not None and {s.name for s in syms} == {"probe"}


def test_elf32_be_is_actually_big_endian():
    """Regression pin: the BE fixture really packs big-endian so the
    ``>`` parser branch is genuinely exercised (not LE bytes that happen
    to parse)."""
    blob = _minimal_elf32_be([("be_probe", 8, 0x12)])
    assert blob[5] == 2, "EI_DATA must be ELFDATA2MSB (2) for big-endian"
    # e_type (ET_EXEC=2) lives right after the 16-byte e_ident. Big-endian
    # H of value 2 is bytes 00 02; little-endian would be 02 00.
    assert blob[16:18] == b"\x00\x02", "e_type not packed big-endian"
    syms = de._parse_elf_symbols(blob)
    assert syms is not None and {s.name for s in syms} == {"be_probe"}


# ====================================================================
# BMU partition engine
# ====================================================================


def test_compute_firmware_diff_bmu_partition_changed(tmp_path: Path):
    """Two BMU containers, one partition payload changed → partition tagged."""
    left_bmu = _bmu_with_partitions([
        ("zynq7007", b"payload-A"),
        ("AMLCtrl", b"common"),
    ])
    right_bmu = _bmu_with_partitions([
        ("zynq7007", b"payload-B"),  # changed
        ("AMLCtrl", b"common"),
    ])
    left = tmp_path / "left.bmu"
    right = tmp_path / "right.bmu"
    left.write_bytes(left_bmu)
    right.write_bytes(right_bmu)

    diff = compute_firmware_diff(left, right)
    assert diff.left_engine == ENGINE_PARTITION
    assert diff.right_engine == ENGINE_PARTITION
    by_path = {e.path: e for e in diff.entries}
    assert "bmu_partition/zynq7007" in by_path
    assert by_path["bmu_partition/zynq7007"].change == CHANGE_CHANGED
    assert by_path["bmu_partition/AMLCtrl"].change == CHANGE_UNCHANGED


# ====================================================================
# Raw-binary engine
# ====================================================================


def test_compute_firmware_diff_raw_binary_changed(tmp_path: Path):
    """Plain .bin files → raw-binary engine, single tree node."""
    left = tmp_path / "left.bin"
    right = tmp_path / "right.bin"
    left.write_bytes(b"\x00" * 1024)
    right.write_bytes(b"\x00" * 1023 + b"\x01")

    diff = compute_firmware_diff(left, right)
    assert diff.left_engine == ENGINE_RAW_BINARY
    assert diff.right_engine == ENGINE_RAW_BINARY
    assert len(diff.entries) == 1
    assert diff.entries[0].change == CHANGE_CHANGED


def test_compute_firmware_diff_raw_binary_identical(tmp_path: Path):
    left = tmp_path / "left.bin"
    right = tmp_path / "right.bin"
    payload = b"\x12\x34" * 100
    left.write_bytes(payload)
    right.write_bytes(payload)

    diff = compute_firmware_diff(left, right)
    assert diff.is_clean()


# ====================================================================
# Rendering — JSON + Markdown + tree
# ====================================================================


def test_render_firmware_diff_json_roundtrip(tmp_path: Path):
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {"a": b"1", "b": b"2"})
    _write_tar_gz(right, {"a": b"X", "b": b"2"})
    diff = compute_firmware_diff(left, right)

    rendered = render_firmware_diff_json(diff)
    parsed = json.loads(rendered)
    assert parsed["summary"]["changed"] == 1
    # Summary reflects full counts; the displayed `entries` list is the
    # piece that respects ``include_unchanged``.
    assert parsed["summary"]["unchanged"] == 1
    assert all(e["change"] != CHANGE_UNCHANGED for e in parsed["entries"])
    assert parsed["left_engine"] == ENGINE_FILE_TREE
    # `include_unchanged=True` should surface the b file too.
    rendered_all = render_firmware_diff_json(diff, include_unchanged=True)
    parsed_all = json.loads(rendered_all)
    assert any(e["path"] == "b" for e in parsed_all["entries"])


def test_render_firmware_diff_md_contains_summary(tmp_path: Path):
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {"x": b"a"})
    _write_tar_gz(right, {"y": b"a"})  # added + removed
    diff = compute_firmware_diff(left, right)
    md = render_firmware_diff_md(diff)
    assert "# Firmware Diff" in md
    assert "| added |" in md
    assert "| removed |" in md
    # Each non-unchanged path should appear in the entries table.
    assert "`x`" in md or "`y`" in md


def test_render_firmware_diff_tree_glyphs(tmp_path: Path):
    left = tmp_path / "left.tar.gz"
    right = tmp_path / "right.tar.gz"
    _write_tar_gz(left, {"old": b"1"})
    _write_tar_gz(right, {"new": b"1"})
    diff = compute_firmware_diff(left, right)
    tree = render_firmware_diff_tree(diff)
    # ``+`` for added, ``-`` for removed.
    assert "+ new" in tree
    assert "- old" in tree


# ====================================================================
# Baseline manifest schema
# ====================================================================


def test_build_baseline_manifest_shape():
    manifest = build_baseline_manifest(
        name="dcentos-am1-s9-v0.3.0",
        description="canonical S9 baseline",
        targets=[
            {"remote_path": "/etc/dcent/version", "sha256": "ab" * 32},
            {"remote_path": "/usr/bin/dcentrald", "sha256": "cd" * 32},
        ],
    )
    assert manifest["schema"] == "dcent-fleet-baseline-v1"
    assert manifest["name"] == "dcentos-am1-s9-v0.3.0"
    assert len(manifest["targets"]) == 2


def test_load_baseline_manifest_rejects_bad_schema(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        load_baseline_manifest(bad)


def test_load_baseline_manifest_rejects_missing_targets(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "dcent-fleet-baseline-v1"}))
    with pytest.raises(ValueError):
        load_baseline_manifest(bad)


def test_load_baseline_manifest_rejects_missing_fields(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({
        "schema": "dcent-fleet-baseline-v1",
        "targets": [{"remote_path": "/etc/x"}],  # missing sha256
    }))
    with pytest.raises(ValueError):
        load_baseline_manifest(bad)


def test_load_baseline_manifest_missing_file(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_baseline_manifest(tmp_path / "does-not-exist.json")


# ====================================================================
# Fleet drift — synthetic ssh_runner
# ====================================================================


def _write_baseline(tmp_path: Path, entries: list[tuple[str, str]]) -> Path:
    manifest_path = tmp_path / "baseline.json"
    manifest_path.write_text(json.dumps(build_baseline_manifest(
        name="synthetic",
        description="test fixture",
        targets=[{"remote_path": p, "sha256": h} for p, h in entries],
    )))
    return manifest_path


def _make_runner(host_responses: dict[str, dict[str, str | None]]):
    """Build a synthetic ssh_runner that returns hash strings per (ip, cmd).

    ``host_responses`` maps ``ip -> {cmd_substring: stdout_or_None}``.
    Returning ``None`` simulates an unreachable host or missing file.
    A special key ``"true"`` controls the credential-probe response.
    """

    async def _runner(*, ip: str, user: str, password: str, cmd: str, timeout: float):
        responses = host_responses.get(ip)
        if responses is None:
            return None
        if cmd == "true":
            return responses.get("true")
        # Match by remote_path substring inside the sha256sum command.
        for key, val in responses.items():
            if key == "true":
                continue
            if key in cmd:
                return val
        return None

    return _runner


def test_compute_fleet_drift_clean_host(tmp_path: Path, monkeypatch):
    """Single-host fleet, all hashes match → fleet clean."""
    expected = sha256_hex(b"DCENT")
    baseline = _write_baseline(tmp_path, [("/etc/dcent/version", expected)])
    runner = _make_runner({
        "192.168.50.1": {
            "true": "",
            "/etc/dcent/version": expected,
        },
    })

    drift = asyncio.run(compute_fleet_drift(
        baseline, "192.168.50.1",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    assert len(drift.hosts) == 1
    h = drift.hosts[0]
    assert h.reachable
    assert h.matched == 1
    assert h.drifted == 0
    assert h.is_clean()
    assert drift.clean_count() == 1
    assert drift.drift_count() == 0


def test_compute_fleet_drift_drifted_host(tmp_path: Path):
    expected = sha256_hex(b"DCENT")
    actual = sha256_hex(b"NOT-DCENT")
    baseline = _write_baseline(tmp_path, [("/etc/dcent/version", expected)])
    runner = _make_runner({
        "10.0.0.1": {
            "true": "",
            "/etc/dcent/version": actual,
        },
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "10.0.0.1",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    h = drift.hosts[0]
    assert h.reachable
    assert h.drifted == 1
    assert not h.is_clean()
    assert drift.drift_count() == 1


def test_compute_fleet_drift_unreachable_host(tmp_path: Path):
    baseline = _write_baseline(tmp_path, [("/etc/v", sha256_hex(b""))])
    runner = _make_runner({})  # no responses → all ssh probes fail.
    drift = asyncio.run(compute_fleet_drift(
        baseline, "10.0.0.99",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    h = drift.hosts[0]
    assert not h.reachable
    assert "unreachable" in h.error
    assert drift.unreachable_count() == 1


def test_compute_fleet_drift_missing_file(tmp_path: Path):
    expected = sha256_hex(b"x")
    baseline = _write_baseline(tmp_path, [("/etc/v", expected)])
    runner = _make_runner({
        "10.0.0.2": {
            "true": "",
            "/etc/v": "",   # remote sha256sum produced no output → missing.
        },
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "10.0.0.2",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    h = drift.hosts[0]
    assert h.reachable
    assert h.missing == 1
    assert not h.is_clean()


def test_compute_fleet_drift_multi_host_mixed(tmp_path: Path):
    expected = sha256_hex(b"abc")
    drifted = sha256_hex(b"tampered")
    baseline = _write_baseline(tmp_path, [("/etc/dcent/version", expected)])
    runner = _make_runner({
        "10.10.0.1": {"true": "", "/etc/dcent/version": expected},
        "10.10.0.2": {"true": "", "/etc/dcent/version": drifted},
        # 10.10.0.3 unreachable.
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "10.10.0.1,10.10.0.2,10.10.0.3",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    assert len(drift.hosts) == 3
    assert drift.clean_count() == 1
    assert drift.drift_count() == 1
    assert drift.unreachable_count() == 1


# ====================================================================
# Fleet rendering
# ====================================================================


def test_render_fleet_drift_json_summary(tmp_path: Path):
    expected = sha256_hex(b"x")
    baseline = _write_baseline(tmp_path, [("/etc/x", expected)])
    runner = _make_runner({
        "1.2.3.4": {"true": "", "/etc/x": expected},
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "1.2.3.4",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    js = render_fleet_drift_json(drift)
    parsed = json.loads(js)
    assert parsed["summary"]["hosts"] == 1
    assert parsed["summary"]["clean"] == 1


def test_render_fleet_drift_md_table_present(tmp_path: Path):
    expected = sha256_hex(b"x")
    baseline = _write_baseline(tmp_path, [("/etc/x", expected)])
    runner = _make_runner({
        "1.2.3.4": {"true": "", "/etc/x": "deadbeef"},
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "1.2.3.4",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    md = render_fleet_drift_md(drift)
    assert "# Fleet Drift Report" in md
    assert "DRIFT" in md  # one drifted host


def test_render_fleet_drift_tree_lines(tmp_path: Path):
    expected = sha256_hex(b"x")
    baseline = _write_baseline(tmp_path, [("/etc/x", expected)])
    runner = _make_runner({
        "1.2.3.4": {"true": "", "/etc/x": expected},
    })
    drift = asyncio.run(compute_fleet_drift(
        baseline, "1.2.3.4",
        ssh_runner=runner, credentials=[("root", "x")],
    ))
    tree = render_fleet_drift_tree(drift)
    assert "fleet-drift" in tree
    assert "1.2.3.4" in tree
    assert "clean" in tree


# ====================================================================
# Error paths
# ====================================================================


def test_compute_firmware_diff_missing_left(tmp_path: Path):
    right = tmp_path / "right.bin"
    right.write_bytes(b"x")
    with pytest.raises(FileNotFoundError):
        compute_firmware_diff(tmp_path / "missing.bin", right)


def test_compute_firmware_diff_missing_right(tmp_path: Path):
    left = tmp_path / "left.bin"
    left.write_bytes(b"x")
    with pytest.raises(FileNotFoundError):
        compute_firmware_diff(left, tmp_path / "missing.bin")
