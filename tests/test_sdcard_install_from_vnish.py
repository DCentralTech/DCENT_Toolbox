"""Tests for ``dcent sdcard install --from-vnish <sku>``.

Phase 2H (DCENT_OS Preparedness Sweep v2, 2026-05-15).

The strategy:

* No live miner contact, no real block-device writes, no physical SD.
* The xil-class build path is exercised by synthesising a *minimal*
  VNish-shaped 50 MiB raw disk image fixture in pytest's tmp_path, then
  monkey-patching ``repo_root_from_here`` so the builder finds it.
* The bb-class delegation path is exercised by asserting the planner
  returns the documented Phase 2G script path and a ``DELEGATED``
  outcome — we never actually run the bash script.
* aml-class and cv1835-class are asserted as ``REFUSED_STRUCTURAL``
  with actionable alternate-route messages.

Pre-existing W10-era ``test_install.py`` / ``test_cli.py`` failures are
unrelated.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path
from contextlib import redirect_stdout

import pytest

from dcent_toolbox.cli.commands import sdcard as sdcard_cmd
from dcent_toolbox.core import vnish_sd_builder as vsb
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    PHASE_2G_SCRIPT_REL,
    UBOOT_LEGACY_MAGIC,
    VNISH_DETACHED_SIG_LEN,
    VNISH_P1_LABEL,
    VNISH_PAYLOAD_FILENAME,
    VNISH_SD_IMAGE_SIZE_BYTES,
    VNISH_SOURCE_INVENTORY,
    VNISH_UPDATE_IMAGE_MAGIC,
    VnishFamily,
    build_from_vnish,
    is_uboot_payload_container,
    list_skus,
    normalize_sku,
    resolve_source,
    validate_detached_sig_len,
)


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def test_t21_vnish_inventory_is_pinned_to_bm1368() -> None:
    assert VNISH_SOURCE_INVENTORY["t21-xil"].chip == "BM1368"
    assert VNISH_SOURCE_INVENTORY["t21-aml"].chip == "BM1368"


def _build_full_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dcent-test")
    sub = p.add_subparsers(dest="command")
    sdcard_cmd.register(sub)
    return p


def _synth_vnish_xil_image(
    out_path: Path,
    payload_filename: str = VNISH_PAYLOAD_FILENAME,
    payload_initial_size: int = 0x4000,  # 16 KiB slot
) -> Path:
    """Synthesize a *minimal* VNish-shaped 50 MiB raw disk for tests.

    The image is NOT a valid SD card — it's just enough for our FAT16
    walker to find a single root-directory file at a known offset. We
    write:

    * an empty MBR with a partition entry pointing at LBA 1
    * a FAT16 VBR at the partition offset
    * an allocated FAT chain for the payload
    * a root directory with one 8.3 entry for ``UPDATE.GZ`` (which is
      what the audit's ``update.image.gz`` resolves to under strict
      8.3 truncation), pointing at cluster 2
    * a data region with ``payload_initial_size`` bytes of filler at
      cluster 2 — the area the builder will splice over.
    """
    size = VNISH_SD_IMAGE_SIZE_BYTES
    img = bytearray(size)

    # --- MBR @ 0 --------------------------------------------------------
    img[510:512] = b"\x55\xaa"
    # 3 partitions per VNish layout (P1 FAT16 @ LBA 1, P2 zero @ LBA 65537,
    # P3 zero @ LBA 69633). We only need P1 for the walker.
    # Partition entry @ 0x1BE: bootable=0, type=0x0E (FAT16 LBA), start=1.
    struct.pack_into(
        "<BBBBBBBBII", img, 0x1BE,
        0x00,                # boot indicator
        0, 0, 0,             # CHS first
        0x0E,                # type FAT16 LBA
        0, 0, 0,             # CHS last
        1,                   # LBA start
        65536,               # LBA size (32 MiB)
    )

    # --- FAT16 P1 VBR @ LBA 1 ------------------------------------------
    part_off = 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xeb\x3c\x90"           # jmp short
    vbr[3:11] = b"MSDOS5.0"             # OEM
    struct.pack_into("<H", vbr, 11, 512)  # bytes per sector
    vbr[13] = 8                         # sec per clus (4 KiB clusters)
    struct.pack_into("<H", vbr, 14, 4)  # reserved sectors
    vbr[16] = 1                         # num FATs (only 1 for simplicity)
    struct.pack_into("<H", vbr, 17, 512)  # root entries
    struct.pack_into("<H", vbr, 19, 0)  # total sec 16 (0 -> use 32)
    vbr[21] = 0xF8                      # media descriptor
    struct.pack_into("<H", vbr, 22, 32)  # FAT size 16 (sectors)
    struct.pack_into("<H", vbr, 24, 32)  # sec per track
    struct.pack_into("<H", vbr, 26, 64)  # num heads
    struct.pack_into("<I", vbr, 28, 1)  # hidden sectors
    struct.pack_into("<I", vbr, 32, 65536)  # total sec 32
    vbr[510:512] = b"\x55\xaa"
    img[part_off:part_off + 512] = vbr

    # Compute layout the way the walker will.
    reserved = 4
    num_fats = 1
    fat_size_16 = 32
    bytes_per_sec = 512
    sec_per_clus = 8
    root_entries = 512
    root_dir_sec = reserved + num_fats * fat_size_16  # 36
    root_dir_off = part_off + root_dir_sec * bytes_per_sec
    root_dir_bytes = root_entries * 32
    root_dir_sectors = (root_dir_bytes + bytes_per_sec - 1) // bytes_per_sec
    data_region_sec = root_dir_sec + root_dir_sectors
    data_region_off = part_off + data_region_sec * bytes_per_sec
    clus_bytes = sec_per_clus * bytes_per_sec
    fat_off = part_off + reserved * bytes_per_sec
    struct.pack_into("<HH", img, fat_off, 0xFFF8, 0xFFFF)
    clusters = (payload_initial_size + clus_bytes - 1) // clus_bytes
    for i in range(clusters):
        struct.pack_into("<H", img, fat_off + (2 + i) * 2,
                         3 + i if i + 1 < clusters else 0xFFFF)

    # --- Root directory entry for "UPDATE  GZ " -----------------------
    # NOTE: the production module's strict 8.3 generator produces
    # ``UPDATE  GZ `` from ``update.image.gz``; we mirror that so the
    # walker hits it.
    stem = payload_filename.split(".")[0].upper()[:8].ljust(8)
    ext = payload_filename.rsplit(".", 1)[-1].upper()[:3].ljust(3)
    name83 = (stem + ext).encode("ascii")
    assert len(name83) == 11

    entry = bytearray(32)
    entry[0:11] = name83
    entry[11] = 0x20                    # archive attr
    struct.pack_into("<H", entry, 26, 2)  # first cluster = 2
    struct.pack_into("<I", entry, 28, payload_initial_size)
    img[root_dir_off:root_dir_off + 32] = entry

    # Fill cluster-2 data region with a recognisable pattern so we can
    # test "did the splice happen".
    img[data_region_off:data_region_off + payload_initial_size] = (
        b"\xAA" * payload_initial_size
    )

    out_path.write_bytes(bytes(img))
    return out_path


def _lfn_checksum(name83: bytes) -> int:
    """DOS short-name checksum used in LFN entries (RFC-equiv algorithm)."""
    s = 0
    for b in name83:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _synth_vnish_xil_image_lfn(
    out_path: Path,
    long_name: str = VNISH_PAYLOAD_FILENAME,
    short_alias: bytes = b"UPDATE~1GZ ",
    payload_initial_size: int = 0x4000,
) -> Path:
    """Synthesize a VNish-shaped donor whose payload uses LFN entries.

    SE-F5: ``mkfs.fat`` writes ``update.image.gz`` as a run of
    long-file-name entries (attr 0x0F) followed by a generated 8.3 alias
    (``UPDATE~1GZ``-class). The strict-8.3-only walker could never match
    this; this fixture proves the LFN fallback now does. The short
    alias' 8.3 form is deliberately a generated name that does NOT equal
    ``_to_8_3(long_name)`` so a pass can only come from the LFN path.
    """
    size = VNISH_SD_IMAGE_SIZE_BYTES
    img = bytearray(size)

    img[510:512] = b"\x55\xaa"
    struct.pack_into(
        "<BBBBBBBBII", img, 0x1BE,
        0x00, 0, 0, 0, 0x0E, 0, 0, 0, 1, 65536,
    )

    part_off = 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xeb\x3c\x90"
    vbr[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", vbr, 11, 512)
    vbr[13] = 8
    struct.pack_into("<H", vbr, 14, 4)
    vbr[16] = 1
    struct.pack_into("<H", vbr, 17, 512)
    struct.pack_into("<H", vbr, 19, 0)
    vbr[21] = 0xF8
    struct.pack_into("<H", vbr, 22, 32)
    struct.pack_into("<H", vbr, 24, 32)
    struct.pack_into("<H", vbr, 26, 64)
    struct.pack_into("<I", vbr, 28, 1)
    struct.pack_into("<I", vbr, 32, 65536)
    vbr[510:512] = b"\x55\xaa"
    img[part_off:part_off + 512] = vbr

    reserved, num_fats, fat_size_16 = 4, 1, 32
    bytes_per_sec, sec_per_clus, root_entries = 512, 8, 512
    root_dir_sec = reserved + num_fats * fat_size_16
    root_dir_off = part_off + root_dir_sec * bytes_per_sec
    root_dir_bytes = root_entries * 32
    root_dir_sectors = (root_dir_bytes + bytes_per_sec - 1) // bytes_per_sec
    data_region_sec = root_dir_sec + root_dir_sectors
    data_region_off = part_off + data_region_sec * bytes_per_sec
    clus_bytes = sec_per_clus * bytes_per_sec

    assert len(short_alias) == 11
    cksum = _lfn_checksum(short_alias)

    # Build the UTF-16LE name, NUL-terminated, 0xFFFF-padded to 13-unit
    # chunks (one chunk per LFN entry).
    name_u16 = long_name.encode("utf-16-le") + b"\x00\x00"
    units = [name_u16[i:i + 2] for i in range(0, len(name_u16), 2)]
    chunks: list[list[bytes]] = []
    for i in range(0, len(units), 13):
        chunk = units[i:i + 13]
        while len(chunk) < 13:
            chunk.append(b"\xff\xff")
        chunks.append(chunk)
    n = len(chunks)

    def _lfn_entry(seq: int, chunk: list[bytes], last: bool) -> bytes:
        e = bytearray(32)
        e[0] = (seq | 0x40) if last else seq
        e[11] = 0x0F  # LFN attr
        e[12] = 0x00
        e[13] = cksum
        e[26:28] = b"\x00\x00"
        body = b"".join(chunk)
        e[1:11] = body[0:10]
        e[14:26] = body[10:22]
        e[28:32] = body[22:26]
        return bytes(e)

    # LFN entries are stored highest-sequence-first (reverse order).
    off = root_dir_off
    for idx in range(n - 1, -1, -1):
        seq = idx + 1
        img[off:off + 32] = _lfn_entry(seq, chunks[idx], last=(idx == n - 1))
        off += 32

    short = bytearray(32)
    short[0:11] = short_alias
    short[11] = 0x20  # archive
    struct.pack_into("<H", short, 26, 2)  # first cluster
    struct.pack_into("<I", short, 28, payload_initial_size)
    img[off:off + 32] = short
    fat_off = part_off + 4 * 512
    struct.pack_into("<HH", img, fat_off, 0xFFF8, 0xFFFF)
    clusters = (payload_initial_size + 4095) // 4096
    for i in range(clusters):
        struct.pack_into("<H", img, fat_off + (2 + i) * 2,
                         3 + i if i + 1 < clusters else 0xFFFF)

    img[data_region_off:data_region_off + payload_initial_size] = (
        b"\xAA" * payload_initial_size
    )
    out_path.write_bytes(bytes(img))
    return out_path


def _stage_donor_for_sku(
    tmp_path: Path, sku: str, payload_filename: str = VNISH_PAYLOAD_FILENAME,
    slot_size: int = 0x4000,
) -> Path:
    """Stage a synthesised donor for an xil-class SKU under tmp_path."""
    src = VNISH_SOURCE_INVENTORY[sku]
    donor = tmp_path / "research/extractions/vnish-firmware-2026-05-14-batch" / src.rel_path
    donor.parent.mkdir(parents=True, exist_ok=True)
    _synth_vnish_xil_image(donor, payload_filename, slot_size)
    return donor


def _stage_lfn_donor_for_sku(
    tmp_path: Path, sku: str, slot_size: int = 0x4000,
) -> Path:
    """Stage an LFN-bearing synthesised donor for an xil-class SKU."""
    src = VNISH_SOURCE_INVENTORY[sku]
    donor = tmp_path / "research/extractions/vnish-firmware-2026-05-14-batch" / src.rel_path
    donor.parent.mkdir(parents=True, exist_ok=True)
    _synth_vnish_xil_image_lfn(
        donor, VNISH_PAYLOAD_FILENAME, payload_initial_size=slot_size,
    )
    return donor


def _patch_repo_root(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        vsb, "repo_root_from_here", lambda: tmp_path,
    )


def _patch_pin_for_donor(monkeypatch, sku: str, donor: Path) -> str:
    """Patch the inventory SHA256 pin to match the synthesised donor."""
    import hashlib
    h = hashlib.sha256(donor.read_bytes()).hexdigest()
    src = VNISH_SOURCE_INVENTORY[sku]
    replacement = vsb.VnishSourceImage(
        sku=src.sku,
        family=src.family,
        chip=src.chip,
        rel_path=src.rel_path,
        sha256=h,
        bootbin_sha256=src.bootbin_sha256,
        note=src.note,
    )
    monkeypatch.setitem(VNISH_SOURCE_INVENTORY, sku, replacement)
    return h


# ----------------------------------------------------------------------
# CLI arg parsing
# ----------------------------------------------------------------------


def test_install_subparser_help_exits_zero(capsys):
    parser = _build_full_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["sdcard", "install", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--from-vnish" in out
    assert "--list" in out
    assert "--payload" in out
    assert "--output" in out
    assert "--skip-payload-magic-check" in out
    assert "analysis" in out.lower()
    assert "refuse" in out.lower()


def test_install_no_args_prints_hint(capsys):
    parser = _build_full_parser()
    args = parser.parse_args(["sdcard", "install"])
    args.output_format = "json"
    sdcard_cmd.run_install(args)
    out = capsys.readouterr().out
    blob = json.loads(out)
    assert blob["result"]["outcome"] == "no_sku_specified"
    assert "--board-target TARGET" in blob["result"]["message"]
    assert "sdcard install --list" in blob["result"]["message"]


def test_install_list_emits_json_inventory(capsys):
    parser = _build_full_parser()
    args = parser.parse_args(["sdcard", "install", "--list"])
    args.output_format = "json"
    sdcard_cmd.run_install(args)
    out = capsys.readouterr().out
    blob = json.loads(out)
    assert blob["result"]["kind"] == "vnish_inventory"
    rows = blob["result"]["rows"]
    skus = {r["sku"] for r in rows}
    # Spot-check coverage across every family.
    assert "s19jpro-bb" in skus
    assert "s19j-xil" in skus
    assert "s21-aml" in skus
    assert "s19jpro-cv" in skus
    # Each row carries the canonical sd-image-batch.md pin.
    for r in rows:
        assert len(r["sha256"]) == 64
        assert r["supported"] is False
        assert r["artifact_mode"] in {
            "local_analysis_only",
            "delegated_evidence_gap",
            "structural_refusal",
        }

    local_routes = blob["result"]["local_input_routes"]
    targets = [route["board_target"] for route in local_routes]
    assert targets == sorted(set(targets))
    assert set(targets) >= {
        "am1-s9", "am1-s9k", "am2-t17e", "am2-s19pro", "am3-s19jpro-aml",
        "am3-bb-s19jpro", "am3-s21", "bcb100-s19jpro", "am2-s23e-u2h",
    }
    for target in targets:
        args = parser.parse_args(["sdcard", "install", "--board-target", target, "--dry-run"])
        args.output_format = "json"
        assert sdcard_cmd.run_install(args) == 1
        result = json.loads(capsys.readouterr().out)["result"]
        assert result["board_target"] == target
        assert result["sd_first_state"] == "payload_required"
        assert result["device_contact"] == "none"


def test_install_list_table_and_legacy_csv(capsys):
    parser = _build_full_parser()
    args = parser.parse_args(["sdcard", "install", "--list"])
    args.output_format = "table"
    sdcard_cmd.run_install(args)
    table = capsys.readouterr().out
    assert "Exact SD install command inputs" in table
    assert "bcb100-s19jpro" in table
    assert "am2-s23e-u2h" in table
    assert "dcent sdcard matrix" in table
    assert "VNish SD donor inventory" in table

    args.output_format = "csv"
    sdcard_cmd.run_install(args)
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "sku,family,chip,supported,artifact_mode,sha256,bootbin_sha256,note"
    assert any(line.startswith("s19j-xil,") for line in lines[1:])


# ----------------------------------------------------------------------
# Inventory + helpers
# ----------------------------------------------------------------------


def test_inventory_pins_are_64_hex_chars():
    for sku, row in VNISH_SOURCE_INVENTORY.items():
        assert len(row.sha256) == 64
        int(row.sha256, 16)  # raises if not hex
        if row.bootbin_sha256:
            assert len(row.bootbin_sha256) == 64
            int(row.bootbin_sha256, 16)


def test_inventory_covers_every_family():
    fams = {r.family for r in list_skus()}
    assert VnishFamily.XIL in fams
    assert VnishFamily.BB in fams
    assert VnishFamily.AML in fams
    assert VnishFamily.CV1835 in fams
    assert VnishFamily.LEGACY in fams


def test_normalize_sku_resolves_aliases():
    assert normalize_sku("am3-bb-s19jpro") == "s19jpro-bb"
    assert normalize_sku("S19jPro-BB") == "s19jpro-bb"
    assert normalize_sku("am2-xil-s19j") == "s19j-xil"
    assert normalize_sku("cv1835-s19jpro") == "s19jpro-cv"
    assert normalize_sku("unknown-thing") == "unknown-thing"


def test_resolve_source_returns_none_for_unknown():
    assert resolve_source("garbage") is None
    assert resolve_source("s19jpro-bb") is not None


def test_is_uboot_payload_container_accepts_both_magics():
    real = struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\x00" * 60
    vnish = struct.pack(">I", VNISH_UPDATE_IMAGE_MAGIC) + b"\x00" * 60
    assert is_uboot_payload_container(real)
    assert is_uboot_payload_container(vnish)
    assert not is_uboot_payload_container(b"\x00" * 64)
    assert not is_uboot_payload_container(b"")


def test_validate_detached_sig_len_matches_bmu():
    # Reuse-not-reinvent contract from bmu.vnish_keys.
    assert VNISH_DETACHED_SIG_LEN == 256
    assert validate_detached_sig_len(b"\x00" * 256)
    assert not validate_detached_sig_len(b"\x00" * 128)
    assert not validate_detached_sig_len(b"\x00" * 257)


# ----------------------------------------------------------------------
# bb-class: delegation
# ----------------------------------------------------------------------


def test_bb_class_delegates_to_phase_2g():
    plan = build_from_vnish(
        sku="s19jpro-bb", payload_path=None, output_path=None,
    )
    assert plan.outcome == BuildOutcome.DELEGATED.value
    assert plan.supported is True
    assert plan.family == VnishFamily.BB.value
    assert plan.device_contact == "none"
    # Must reference the exact Phase 2G script path (do NOT duplicate logic).
    assert PHASE_2G_SCRIPT_REL.endswith(
        "build_am3_bb_sd_vnish_bootbin_image.sh"
    )
    assert any(
        "build_am3_bb_sd_vnish_bootbin_image.sh" in arg
        for arg in plan.delegate_command
    )
    # Carries the canonical donor boot.bin SHA256 (S19j Pro priority).
    assert plan.bootbin_sha256_expected == (
        "394bd5271f25dd2a2d9939f2b5b7dd52f763a184a4ca18b9131f2544d9d846ba"
    )


def test_bb_class_alias_am3_bb_s19jpro_normalizes():
    plan = build_from_vnish(
        sku="am3-bb-s19jpro", payload_path=None, output_path=None,
    )
    assert plan.outcome == BuildOutcome.DELEGATED.value
    assert plan.resolved_sku == "s19jpro-bb"


def test_bb_class_delegate_command_forwards_payload(tmp_path):
    payload = tmp_path / "dcentos-am3-bb-s19jpro-sdcard.tar"
    payload.write_bytes(b"fake")
    plan = build_from_vnish(
        sku="s19jpro-bb", payload_path=payload, output_path=None,
    )
    assert plan.outcome == BuildOutcome.DELEGATED.value
    assert "--payload-tar" in plan.delegate_command
    idx = plan.delegate_command.index("--payload-tar")
    assert plan.delegate_command[idx + 1] == str(payload)


def test_nonpro_bb_cannot_inherit_s19jpro_boot_contract():
    plan = build_from_vnish(
        sku="s19j-bb", payload_path=None, output_path=None,
    )
    assert plan.outcome == BuildOutcome.REFUSED_STRUCTURAL.value
    assert plan.supported is False
    assert "exact to S19j Pro" in plan.message


# ----------------------------------------------------------------------
# aml-class: structural refusal
# ----------------------------------------------------------------------


@pytest.mark.parametrize("sku", [
    "s19jpro-aml", "s19j-plus-aml", "s21-aml", "t21-aml",
    "am3-aml-s19jpro", "am3-aml-s21",
])
def test_aml_class_refuses_with_actionable_message(sku):
    plan = build_from_vnish(sku=sku, payload_path=None, output_path=None)
    assert plan.outcome == BuildOutcome.REFUSED_STRUCTURAL.value
    assert plan.supported is False
    assert plan.family == VnishFamily.AML.value
    assert plan.device_contact == "none"
    assert plan.block_device_write == "none"
    # Preserve the custom-image refusal while exposing exact host preparation.
    msg = (plan.message + " " + plan.alternate_route).lower()
    assert "unqualified" in msg and "pointer" in msg
    assert "dcent recovery amlogic-vendor" in plan.alternate_route
    assert "--vendor-source" in plan.alternate_route
    assert "per-soC".lower() not in msg and "impossible" not in msg
    assert "permanent" not in plan.detail.lower()


# ----------------------------------------------------------------------
# cv1835-class: structural refusal
# ----------------------------------------------------------------------


@pytest.mark.parametrize("sku", [
    "s19jpro-cv", "s21plus-hydro-cv", "cv1835-s19jpro",
])
def test_cv1835_class_refuses_with_emmc_route(sku):
    plan = build_from_vnish(sku=sku, payload_path=None, output_path=None)
    assert plan.outcome == BuildOutcome.REFUSED_STRUCTURAL.value
    assert plan.supported is False
    assert plan.family == VnishFamily.CV1835.value
    assert plan.device_contact == "none"
    assert plan.block_device_write == "none"
    msg = (plan.message + " " + plan.alternate_route).lower()
    assert "emmc" in msg
    assert "rootfs" in msg or "overlay" in msg
    # QA-F004: pin the load-bearing structural cause (no boot.bin
    # first-stage to reuse), mirroring the AML test's aes+otp discipline.
    assert (
        "boot.bin" in plan.message.lower()
        or "first-stage" in plan.message.lower()
    )
    # Points at the cv1835 stock rootfs-window route.
    assert "cv1835" in plan.alternate_route.lower()


# ----------------------------------------------------------------------
# unknown / legacy
# ----------------------------------------------------------------------


def test_unknown_sku_returns_unknown_outcome():
    plan = build_from_vnish(sku="nope", payload_path=None, output_path=None)
    assert plan.outcome == BuildOutcome.UNKNOWN_SKU.value
    assert plan.supported is False
    assert "--list" in plan.message


def test_legacy_skus_refused():
    for sku in ("s9", "s17"):
        plan = build_from_vnish(sku=sku, payload_path=None, output_path=None)
        assert plan.outcome == BuildOutcome.REFUSED_STRUCTURAL.value
        assert plan.family == VnishFamily.LEGACY.value


# ----------------------------------------------------------------------
# xil-class: build
# ----------------------------------------------------------------------


def test_xil_class_source_missing_when_no_donor(tmp_path, monkeypatch):
    _patch_repo_root(monkeypatch, tmp_path)
    plan = build_from_vnish(
        sku="s19j-xil", payload_path=None, output_path=None,
    )
    assert plan.outcome == BuildOutcome.SOURCE_MISSING.value
    assert plan.supported is True
    assert plan.device_contact == "none"
    # Operator should see the canonical pin so they know what to stage.
    assert plan.source_sha256_expected == (
        VNISH_SOURCE_INVENTORY["s19j-xil"].sha256
    )
    assert "research/extractions" in plan.source_rel_path.replace("\\", "/")


def test_xil_class_hash_mismatch_fails_closed(tmp_path, monkeypatch):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku)
    # The synthesised donor's hash will NOT match the canonical pin — by
    # construction. We want the SOURCE_HASH_MISMATCH path.
    plan = build_from_vnish(
        sku=sku, payload_path=None, output_path=None,
    )
    assert plan.outcome == BuildOutcome.SOURCE_HASH_MISMATCH.value
    assert plan.source_sha256_expected != plan.source_sha256_actual
    assert plan.device_contact == "none"
    # Ensure we did NOT splice anything.
    assert plan.output_image_path == ""


def test_xil_class_plan_only_when_donor_matches_but_no_payload(
    tmp_path, monkeypatch,
):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    plan = build_from_vnish(
        sku=sku, payload_path=None, output_path=None,
    )
    # Donor verified but no payload provided -> plan, not build.
    assert plan.outcome == BuildOutcome.SOURCE_MISSING.value  # plan classifier
    assert plan.supported is False
    assert plan.source_sha256_actual == plan.source_sha256_expected
    assert "PLAN" in plan.message or "Plan" in plan.message or "plan" in plan.message
    assert plan.output_image_path == ""


def test_xil_class_rejects_payload_without_uboot_magic(tmp_path, monkeypatch):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload = tmp_path / "bad-payload.gz"
    payload.write_bytes(b"\xde\xad\xbe\xef" + b"\x00" * 60)
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.PAYLOAD_INVALID.value
    assert "magic" in plan.message.lower()
    assert not output.exists()  # never wrote a half-baked image


def test_xil_class_builds_with_valid_payload(tmp_path, monkeypatch):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x4000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    # Payload starts with a real U-Boot magic.
    payload_bytes = (
        struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\xCC" * 0x100
    )
    payload = tmp_path / "dcentos-payload.img.gz"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.BUILT.value, plan.message
    assert plan.supported is False
    assert plan.device_contact == "none"
    assert output.is_file()
    sidecar = Path(f"{output}.analysis.json")
    policy = json.loads(sidecar.read_text(encoding="utf-8"))
    assert policy["write_authorized"] is False
    assert policy["boot_proven"] is False
    assert policy["image_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    # The output should be byte-different from the donor at the FAT
    # cluster region where update.image.gz lived.
    donor_bytes = donor.read_bytes()
    out_bytes = output.read_bytes()
    assert len(donor_bytes) == len(out_bytes)
    assert donor_bytes != out_bytes


def test_find_fat16_region_locates_lfn_bearing_file():
    """SE-F5 unit: the walker resolves an LFN-bearing donor.

    The short alias is a generated 8.3 name (``UPDATE~1GZ``) that does
    NOT equal ``_to_8_3('update.image.gz')`` (``UPDATE  GZ``), so a hit
    can only come from the LFN reconstruction path.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        donor = Path(td) / "lfn.img"
        _synth_vnish_xil_image_lfn(donor, payload_initial_size=0x4000)
        img = bytearray(donor.read_bytes())
        # Sanity: the strict 8.3 form of the alias differs from the
        # long-name's 8.3 form — proves the match is LFN-driven.
        assert vsb._to_8_3("update.image.gz") != b"UPDATE~1GZ "
        region = vsb._find_fat16_file_region(
            img, 512, VNISH_PAYLOAD_FILENAME
        )
        assert region is not None, "LFN fallback failed to locate file"
        data_off, _dir_off, size = region
        assert size == 0x4000
        assert img[data_off:data_off + 4] == b"\xAA\xAA\xAA\xAA"


def test_xil_class_builds_with_lfn_bearing_donor(tmp_path, monkeypatch):
    """SE-F5 e2e: a real-shaped (LFN) donor splices successfully.

    Pre-fix the strict-8.3-only walker returned None on this donor and
    the build reported a misleading SPLICE REFUSED 'donor layout
    unexpected'. The LFN fallback must locate ``update.image.gz`` and
    splice the DCENT_OS payload.
    """
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_lfn_donor_for_sku(tmp_path, sku, slot_size=0x4000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload_bytes = struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\xCC" * 0x100
    payload = tmp_path / "dcentos-payload.img.gz"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.BUILT.value, plan.message
    assert output.is_file()
    out_bytes = output.read_bytes()
    assert len(out_bytes) == len(donor.read_bytes())
    # The spliced region must now carry the DCENT_OS payload, not 0xAA.
    region = vsb._find_fat16_file_region(
        bytearray(out_bytes), 512, VNISH_PAYLOAD_FILENAME
    )
    assert region is not None
    data_off, _d, _s = region
    assert out_bytes[data_off:data_off + 4] == struct.pack(
        ">I", UBOOT_LEGACY_MAGIC
    )


def test_fragmented_splice_reads_exact_payload_and_preserves_other_file(tmp_path, monkeypatch):
    """A real FAT reader must observe the new length across disjoint clusters."""
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku)
    original = bytearray(donor.read_bytes())
    fat = 512 + 4 * 512
    root = 512 + 36 * 512
    data = 512 + 68 * 512
    chain = (2, 7, 4, 9)
    for cluster in range(2, 10):
        struct.pack_into("<H", original, fat + cluster * 2, 0)
    for cluster, successor in zip(chain, (*chain[1:], 0xFFFF)):
        struct.pack_into("<H", original, fat + cluster * 2, successor)
        off = data + (cluster - 2) * 4096
        original[off:off + 4096] = b"\xAA" * 4096
    # This independent file is immediately after the payload's first extent.
    # A contiguous overwrite would corrupt it even though the payload fits.
    struct.pack_into("<H", original, fat + 3 * 2, 0xFFFF)
    other = bytearray(32)
    other[:11] = b"OTHER   BIN"
    other[11] = 0x20
    struct.pack_into("<H", other, 26, 3)
    struct.pack_into("<I", other, 28, 4096)
    original[root + 32:root + 64] = other
    original[data + 4096:data + 8192] = b"\x99" * 4096
    donor.write_bytes(original)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload_bytes = struct.pack(">I", UBOOT_LEGACY_MAGIC) + bytes(range(250)) * 20
    payload = tmp_path / "payload.bin"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "fragmented.img"
    plan = build_from_vnish(sku, payload, output)
    assert plan.outcome == BuildOutcome.BUILT.value, plan.message
    result = output.read_bytes()
    assert len(result) == len(original)
    assert struct.unpack_from("<I", result, root + 28)[0] == len(payload_bytes)
    assert struct.unpack_from("<H", result, fat + 2 * 2)[0] == 7
    assert struct.unpack_from("<H", result, fat + 7 * 2)[0] == 0xFFFF
    for cluster in (4, 9):
        assert struct.unpack_from("<H", result, fat + cluster * 2)[0] == 0
        off = data + (cluster - 2) * 4096
        assert result[off:off + 4096] == bytes(4096)
    assert result[data + 4096:data + 8192] == b"\x99" * 4096
    assert result[root + 32:root + 64] == other
    if shutil.which("mtype"):
        readback = subprocess.run(
            ["mtype", "-i", f"{output}@@512", "::update.gz"],
            check=True, capture_output=True,
        )
        assert readback.stdout == payload_bytes
        readback = subprocess.run(
            ["mtype", "-i", f"{output}@@512", "::other.bin"],
            check=True, capture_output=True,
        )
        assert readback.stdout == b"\x99" * 4096
    policy = json.loads(Path(f"{output}.analysis.json").read_text())
    assert policy["write_authorized"] is False
    assert policy["boot_proven"] is False


@pytest.mark.parametrize("bad_successor", [0, 1, 2, 0xFFF0, 0xFFF7, 0xFFFF, 0x9000])
def test_splice_refuses_malformed_chain_before_any_output(tmp_path, monkeypatch, bad_successor):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku)
    img = bytearray(donor.read_bytes())
    struct.pack_into("<H", img, 512 + 4 * 512 + 2 * 2, bad_successor)
    donor.write_bytes(img)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"p" * 5000)
    output = tmp_path / "bad-chain.img"
    plan = build_from_vnish(sku, payload, output)
    assert plan.outcome == BuildOutcome.PAYLOAD_INVALID.value
    assert not output.exists()
    assert not Path(f"{output}.analysis.json").exists()
    assert donor.read_bytes() == img


def test_splice_updates_both_fats_and_refuses_disagreement(tmp_path):
    donor = _synth_vnish_xil_image(tmp_path / "dual.img")
    img = bytearray(donor.read_bytes())
    # Move root+data by one FAT, then introduce a matching second copy.
    old_root = 512 + 36 * 512
    img[old_root + 32 * 512:] = img[old_root:-32 * 512]
    img[512 + 16] = 2
    fat = 512 + 4 * 512
    img[fat + 32 * 512:fat + 64 * 512] = img[fat:fat + 32 * 512]
    region = vsb._find_fat16_file_region(img, 512, VNISH_PAYLOAD_FILENAME)
    assert region is not None
    payload = b"p" * 5000
    assert vsb._splice_fat16_file(img, 512, region, payload)
    assert img[fat:fat + 32 * 512] == img[fat + 32 * 512:fat + 64 * 512]
    struct.pack_into("<H", img, fat + 32 * 512 + 2 * 2, 4)
    before = bytes(img)
    assert not vsb._splice_fat16_file(img, 512, region, payload)
    assert img == before


@pytest.mark.parametrize("crosslink", ["shared-start", "shared-tail", "directory"])
def test_splice_refuses_other_file_allocation_before_mutation(tmp_path, crosslink):
    donor = _synth_vnish_xil_image(tmp_path / "crosslink.img")
    img = bytearray(donor.read_bytes())
    fat, root = 512 + 4 * 512, 512 + 36 * 512
    other = bytearray(32)
    other[:11] = b"OTHER   BIN"
    other[11] = 0x10 if crosslink == "directory" else 0x20
    struct.pack_into("<H", other, 26, 2 if crosslink == "shared-start" else 8)
    struct.pack_into("<I", other, 28, 8192)
    img[root + 32:root + 64] = other
    if crosslink == "shared-tail":
        struct.pack_into("<H", img, fat + 8 * 2, 4)
    region = vsb._find_fat16_file_region(img, 512, VNISH_PAYLOAD_FILENAME)
    assert region is not None
    before = bytes(img)
    assert not vsb._splice_fat16_file(img, 512, region, b"p" * 5000)
    assert img == before


def test_xil_class_refuses_payload_larger_than_slot(tmp_path, monkeypatch):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x1000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload_bytes = (
        struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\xCC" * 0x4000
    )
    payload = tmp_path / "dcentos-payload.img.gz"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.PAYLOAD_INVALID.value
    assert (
        "larger" in plan.message.lower()
        or "splice" in plan.message.lower()
        or "slot" in plan.message.lower()
    )
    # SE-F4: the message claims the partial output is removed — it must
    # actually NOT exist. Pre-fix this path left a verbatim ~50 MiB
    # VNish copy on disk.
    assert not output.exists(), (
        "SPLICE REFUSED must leave no file at output_path "
        "(message claims removal)"
    )


def test_xil_class_existing_output_is_refused_without_deleting_it(tmp_path, monkeypatch):
    """An existing output is operator data and must never be removed."""
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x1000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload_bytes = (
        struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\xCC" * 0x8000
    )
    payload = tmp_path / "too-big.img.gz"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "dcentos.img"
    # Pre-seed operator data. The builder must refuse without deleting it.
    original = b"operator-data-survives"
    output.write_bytes(original)
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.FAILED.value
    assert "both be new paths" in plan.message
    assert output.read_bytes() == original
    assert plan.output_image_path == ""
    assert plan.device_contact == "none"


def test_xil_class_output_cannot_alias_donor_or_payload(tmp_path, monkeypatch):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x4000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload = tmp_path / "payload.img.gz"
    payload.write_bytes(struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"payload")
    donor_original = donor.read_bytes()
    payload_original = payload.read_bytes()

    for output in (donor, payload):
        plan = build_from_vnish(
            sku=sku,
            payload_path=payload,
            output_path=output,
        )
        assert plan.outcome == BuildOutcome.FAILED.value
        assert plan.supported is False

    assert donor.read_bytes() == donor_original
    assert payload.read_bytes() == payload_original


def test_xil_class_skip_magic_check_allows_arbitrary_payload(
    tmp_path, monkeypatch,
):
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x4000)
    _patch_pin_for_donor(monkeypatch, sku, donor)
    payload = tmp_path / "raw-blob.bin"
    payload.write_bytes(b"\xab\xcd" * 0x80)  # no U-Boot magic
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
        skip_payload_magic_check=True,
    )
    assert plan.outcome == BuildOutcome.BUILT.value, plan.message
    assert output.is_file()


def test_xil_class_donor_swap_after_verify_cannot_taint_output(
    tmp_path, monkeypatch,
):
    """Security-F3 (TOCTOU): a donor swapped AFTER verify must not leak.

    We wrap ``_sha256_and_read_via_one_fd`` so the on-disk donor is
    overwritten with hostile bytes the instant after it has been hashed
    + slurped. Because the splice now works exclusively on the bytes
    returned by that single-fd read (no path re-open), the produced
    image must derive from the *verified* donor, never the swapped one.
    """
    sku = "s19j-xil"
    _patch_repo_root(monkeypatch, tmp_path)
    donor = _stage_donor_for_sku(tmp_path, sku, slot_size=0x4000)
    expected_hash = _patch_pin_for_donor(monkeypatch, sku, donor)

    real = vsb._sha256_and_read_via_one_fd

    def _swapping(path, *a, **kw):
        digest, buf = real(path, *a, **kw)
        # Hostile FS swap lands here — AFTER the fd was read.
        Path(path).write_bytes(b"\xDE" * VNISH_SD_IMAGE_SIZE_BYTES)
        return digest, buf

    monkeypatch.setattr(vsb, "_sha256_and_read_via_one_fd", _swapping)

    payload_bytes = struct.pack(">I", UBOOT_LEGACY_MAGIC) + b"\xCC" * 0x100
    payload = tmp_path / "dcentos-payload.img.gz"
    payload.write_bytes(payload_bytes)
    output = tmp_path / "out.img"
    plan = build_from_vnish(
        sku=sku, payload_path=payload, output_path=output,
    )
    assert plan.outcome == BuildOutcome.BUILT.value, plan.message
    assert plan.source_sha256_actual == expected_hash
    out_bytes = output.read_bytes()
    # The output must NOT be a copy of the hostile-swapped donor.
    assert out_bytes != b"\xDE" * VNISH_SD_IMAGE_SIZE_BYTES
    # And the donor on disk really was swapped (proves the window).
    assert donor.read_bytes() == b"\xDE" * VNISH_SD_IMAGE_SIZE_BYTES


def test_xil_class_no_device_contact_under_any_outcome(tmp_path, monkeypatch):
    """Sanity guard — every xil-class outcome must report device_contact=none."""
    _patch_repo_root(monkeypatch, tmp_path)
    # source missing
    p1 = build_from_vnish("s19j-xil", None, None)
    # source hash mismatch (synth donor)
    _stage_donor_for_sku(tmp_path, "s19j-xil")
    p2 = build_from_vnish("s19j-xil", None, None)
    for plan in (p1, p2):
        assert plan.device_contact == "none"
        assert plan.block_device_write == "none"


# ----------------------------------------------------------------------
# Cross-family envelope
# ----------------------------------------------------------------------


def test_envelope_json_round_trip_for_each_branch(tmp_path, monkeypatch, capsys):
    """The CLI envelope must JSON-serialise for every family branch."""
    _patch_repo_root(monkeypatch, tmp_path)
    parser = _build_full_parser()

    for sku in ("s19jpro-bb", "s19j-xil", "s21-aml", "s19jpro-cv", "garbage"):
        args = parser.parse_args(["sdcard", "install", "--from-vnish", sku])
        args.output_format = "json"
        sdcard_cmd.run_install(args)
        out = capsys.readouterr().out
        blob = json.loads(out)
        result = blob["result"]
        # All envelopes carry these fields.
        for field in ("sku", "outcome", "family", "supported", "device_contact"):
            assert field in result, (sku, field, result)
        if result["family"] in {VnishFamily.XIL.value, VnishFamily.BB.value}:
            assert result["supported"] is False
            assert result["proof_scope"] in {
                "local_artifact_only",
                "delegated_evidence_gap",
            }
        # Never any block-device write claim.
        if "block_device_write" in result:
            assert result["block_device_write"] in (False, "none", "")
