"""Hardening tests for the bootable SD-card image builder (UNLOCK-5).

The SD-card boot path is the ~100%-reliable locked-Zynq install vector
(BootROM loads an unsigned FSBL from FAT32 on RSA_EN-unburned parts), so the
builder gained:

  * tool detection + robust-backend selection (mtools > pyfatfs > hand-rolled,
    with a no-dependency fallback that is always available);
  * an image-layout validator (MBR table + FAT32 VBR signatures);
  * a readback/verify pass that re-opens the produced .img and confirms every
    boot file landed in the FAT32 root directory.

These tests mock every external tool (mkfs.vfat / mcopy / fsck.fat) and never
touch a block device, a loopback mount, or root — they operate purely on
in-tree .img files written to ``tmp_path``. No miner is contacted.

LIVE-EXECUTION BOUNDARY (asserted-by-absence): the builder only ever produces
and reads back a local file; nothing here proves a card boots real hardware —
that remains an operator-driven live bring-up step outside this module.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from dcent_toolbox.exploits import sd_card_builder as b
from dcent_toolbox.exploits.sd_card_builder import (
    BACKEND_HANDROLLED,
    BACKEND_MTOOLS,
    BACKEND_PYFATFS,
    FAT32_PARTITION_TYPE,
    PARTITION_START_SECTOR,
    SECTOR_SIZE,
    SDImageVerifyError,
    build_sd_image,
    detect_sd_tools,
    select_builder_backend,
    validate_image_layout,
    verify_sd_image,
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _allow_synthetic_s9_chain(monkeypatch):
    boot_bin = bytearray(b"\xAA" * 9000)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    monkeypatch.setattr(
        b,
        "S9_BOOT_CHAIN_SHA256",
        b.S9_BOOT_CHAIN_SHA256
        | {hashlib.sha256(bytes(boot_bin)).hexdigest()},
    )


def _boot_dir(tmp_path: Path, *, with_kernel: bool = True) -> Path:
    boot = tmp_path / "boot"
    boot.mkdir(parents=True)
    # Sizes that span >1 cluster so multi-cluster FAT chains are exercised.
    boot_bin = bytearray(b"\xAA" * 9000)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    (boot / "BOOT.bin").write_bytes(boot_bin)
    if with_kernel:
        (boot / "image.ub").write_bytes(b"\xd0\x0d\xfe\xed" + b"\xBB" * 12996)
    return boot


def test_boot_validation_refuses_directory_empty_and_missing_kernel(tmp_path):
    directory_bundle = tmp_path / "directory"
    directory_bundle.mkdir()
    (directory_bundle / "BOOT.bin").mkdir()
    (directory_bundle / "image.ub").write_bytes(b"\xd0\x0d\xfe\xedpayload")
    assert b.validate_boot_files(directory_bundle)[0] is False

    empty_bundle = tmp_path / "empty"
    empty_bundle.mkdir()
    (empty_bundle / "BOOT.bin").write_bytes(b"")
    (empty_bundle / "image.ub").write_bytes(b"\xd0\x0d\xfe\xedpayload")
    assert b.validate_boot_files(empty_bundle)[0] is False

    no_kernel = _boot_dir(tmp_path / "no-kernel", with_kernel=False)
    valid, _, missing = b.validate_boot_files(no_kernel)
    assert valid is False
    assert any("complete" in item for item in missing)


def test_boot_validation_refuses_invalid_headers_and_incomplete_alt_layout(tmp_path):
    invalid = tmp_path / "invalid"
    invalid.mkdir()
    (invalid / "BOOT.bin").write_bytes(b"not a zynq boot image")
    (invalid / "image.ub").write_bytes(b"not a fit")
    assert b.validate_boot_files(invalid)[0] is False

    incomplete = _boot_dir(tmp_path / "incomplete", with_kernel=False)
    (incomplete / "uImage").write_bytes(b"\x27\x05\x19\x56payload")
    (incomplete / "devicetree.dtb").write_bytes(b"\xd0\x0d\xfe\xedpayload")
    assert b.validate_boot_files(incomplete)[0] is False


def test_boot_control_artifacts_are_validated_and_preserved(tmp_path):
    boot = _boot_dir(tmp_path)
    (boot / "uEnv.txt").write_text("bootargs=console=ttyPS0,115200\n", encoding="ascii")
    (boot / "system.bit").write_bytes(b"model-bound-fpga-bitstream")

    valid, found, missing = b.validate_boot_files(boot)

    assert valid is True
    assert missing == []
    assert set(found) == {"BOOT.bin", "image.ub", "uEnv.txt", "system.bit"}


def test_present_unsafe_boot_control_artifact_is_refused(tmp_path):
    boot = _boot_dir(tmp_path)
    (boot / "uEnv.txt").mkdir()

    valid, _, missing = b.validate_boot_files(boot)

    assert valid is False
    assert any("uEnv.txt" in item for item in missing)


@pytest.mark.parametrize("target", ["S9D", "T9+", "am1-s9i", "am1-t9plus"])
def test_am1_sibling_target_names_cannot_bypass_boot_hash_gate(tmp_path, target):
    boot = _boot_dir(tmp_path)
    changed = bytearray((boot / "BOOT.bin").read_bytes())
    changed[-1] ^= 0x01
    (boot / "BOOT.bin").write_bytes(changed)

    with pytest.raises(ValueError, match="boot-chain identity refused"):
        build_sd_image(
            boot,
            tmp_path / "should-not-exist.img",
            target_model=target,
            backend=BACKEND_HANDROLLED,
        )


def _format_standalone_fat(part_path: Path) -> None:
    """Format ``part_path`` in place as a standalone FAT32 partition.

    Stand-in for what real ``mkfs.vfat`` does: lay a FAT32 VBR + FATs at
    offset 0 of the file. Re-uses the module's own hand-rolled primitives so
    the geometry is genuinely parseable by the readback verifier.
    """
    size = part_path.stat().st_size
    img = bytearray(part_path.read_bytes())
    part_sectors = size // SECTOR_SIZE
    b._build_fat32(img, 0, part_sectors, SECTOR_SIZE)
    part_path.write_bytes(bytes(img))


def _mcopy_into_fat(part_path: Path, src_path: Path, dest_name: str) -> None:
    """Stand-in for ``mcopy``: write a file into the standalone FAT root."""
    img = bytearray(part_path.read_bytes())
    b._write_fat32_file(img, 0, SECTOR_SIZE, dest_name, src_path.read_bytes())
    part_path.write_bytes(bytes(img))


class _FakeMtools:
    """Mock the mkfs.vfat + mcopy subprocess invocations realistically.

    Wire it up by monkeypatching ``_which`` (to advertise the tools) and
    ``subprocess.run`` (to dispatch to this object). It performs the real
    formatting/copy into the scratch partition file so the resulting image
    is a genuine, verifiable FAT32 — without needing mtools installed.
    """

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, argv, *args, **kwargs):
        self.calls.append(list(argv))
        prog = Path(argv[0]).name
        if prog in ("mkfs.vfat", "mkfs.fat"):
            part = Path(argv[-1])
            _format_standalone_fat(part)
        elif prog == "mcopy":
            # argv: [mcopy, -i, <part>, -o, <src>, ::<name>]
            part = Path(argv[2])
            src = Path(argv[4])
            dest = argv[5].lstrip(":")
            _mcopy_into_fat(part, src, dest)
        else:  # pragma: no cover - defensive
            raise AssertionError(f"unexpected tool {prog}")

        class _Proc:
            returncode = 0
            stdout = ""
            stderr = ""

        return _Proc()


def _install_fake_mtools(monkeypatch, fake: _FakeMtools, *, with_fsck: bool = False) -> None:
    available = {"mkfs.vfat", "mcopy", "mmd"}
    if with_fsck:
        available.add("fsck.fat")

    monkeypatch.setattr(
        b, "_which", lambda name: f"/usr/bin/{name}" if name in available else None
    )
    monkeypatch.setattr(b.subprocess, "run", fake.run)
    # pyfatfs must not be picked ahead of mtools in selection.
    monkeypatch.setattr(b, "_pyfatfs_available", lambda: False)


# ---------------------------------------------------------------------------
# Tool detection + backend selection
# ---------------------------------------------------------------------------


def test_detect_sd_tools_reports_mtools_only_when_all_three_present(monkeypatch):
    monkeypatch.setattr(b, "_pyfatfs_available", lambda: False)
    present = {"mkfs.vfat", "mcopy", "mmd"}
    monkeypatch.setattr(b, "_which", lambda n: "/usr/bin/x" if n in present else None)
    tools = detect_sd_tools()
    assert tools["mtools"] is True
    assert tools["mkfs_vfat"] is True
    assert tools["pyfatfs"] is False


def test_detect_sd_tools_mtools_false_when_mcopy_missing(monkeypatch):
    monkeypatch.setattr(b, "_pyfatfs_available", lambda: False)
    present = {"mkfs.vfat", "mmd"}  # no mcopy
    monkeypatch.setattr(b, "_which", lambda n: "/usr/bin/x" if n in present else None)
    tools = detect_sd_tools()
    assert tools["mtools"] is False
    assert tools["mkfs_vfat"] is True


def test_detect_sd_tools_accepts_mkfs_fat_alias(monkeypatch):
    monkeypatch.setattr(b, "_pyfatfs_available", lambda: False)
    present = {"mkfs.fat", "mcopy", "mmd"}  # mkfs.fat alias, not mkfs.vfat
    monkeypatch.setattr(b, "_which", lambda n: "/usr/bin/x" if n in present else None)
    tools = detect_sd_tools()
    assert tools["mkfs_vfat"] is True
    assert tools["mtools"] is True


def test_select_prefers_mtools_then_pyfatfs_then_handrolled():
    assert select_builder_backend({"mtools": True, "pyfatfs": True}) == BACKEND_MTOOLS
    assert select_builder_backend({"mtools": False, "pyfatfs": True}) == BACKEND_PYFATFS
    assert select_builder_backend({"mtools": False, "pyfatfs": False}) == BACKEND_HANDROLLED


def test_select_falls_back_to_handrolled_when_no_tools():
    # Empty capabilities dict ⇒ always the no-dependency fallback.
    assert select_builder_backend({}) == BACKEND_HANDROLLED


def test_force_backend_ignored_when_unavailable():
    # Forcing mtools without mtools available must NOT claim mtools — we
    # never advertise a tool we don't have. Selection proceeds normally.
    assert (
        select_builder_backend({"mtools": False, "pyfatfs": False}, force=BACKEND_MTOOLS)
        == BACKEND_HANDROLLED
    )
    assert (
        select_builder_backend({"mtools": False, "pyfatfs": True}, force=BACKEND_MTOOLS)
        == BACKEND_PYFATFS
    )


def test_force_backend_honoured_when_available():
    assert (
        select_builder_backend({"mtools": True, "pyfatfs": True}, force=BACKEND_PYFATFS)
        == BACKEND_PYFATFS
    )
    # handrolled is always forceable (always available).
    assert (
        select_builder_backend({"mtools": True}, force=BACKEND_HANDROLLED)
        == BACKEND_HANDROLLED
    )


def test_force_backend_env_var(monkeypatch):
    monkeypatch.setenv(b._FORCE_BACKEND_ENV, "handrolled")
    assert select_builder_backend({"mtools": True}) == BACKEND_HANDROLLED


# ---------------------------------------------------------------------------
# Image-layout validation
# ---------------------------------------------------------------------------


def test_validate_image_layout_ok_on_handrolled_build(tmp_path):
    out = tmp_path / "ok.img"
    build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32, backend=BACKEND_HANDROLLED)
    layout = validate_image_layout(out)
    assert layout.ok is True
    assert layout.partition_start_sector == PARTITION_START_SECTOR
    assert layout.partition_type == FAT32_PARTITION_TYPE
    assert layout.fat_label  # non-empty volume label


def test_validate_image_layout_rejects_missing_mbr_signature(tmp_path):
    out = tmp_path / "bad.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    data = bytearray(out.read_bytes())
    data[510] = 0x00  # nuke MBR boot signature
    out.write_bytes(bytes(data))
    layout = validate_image_layout(out)
    assert layout.ok is False
    assert "MBR boot signature" in layout.detail


def test_validate_image_layout_rejects_wrong_partition_type(tmp_path):
    out = tmp_path / "wrongtype.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    data = bytearray(out.read_bytes())
    data[446 + 4] = 0x83  # Linux partition type instead of FAT32-LBA 0x0C
    out.write_bytes(bytes(data))
    layout = validate_image_layout(out)
    assert layout.ok is False
    assert "FAT32-LBA" in layout.detail


def test_validate_image_layout_rejects_missing_vbr_signature(tmp_path):
    out = tmp_path / "novbr.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    data = bytearray(out.read_bytes())
    vbr_off = PARTITION_START_SECTOR * SECTOR_SIZE
    data[vbr_off + 510] = 0x00  # nuke FAT32 VBR signature
    out.write_bytes(bytes(data))
    layout = validate_image_layout(out)
    assert layout.ok is False
    assert "VBR signature" in layout.detail


def test_validate_image_layout_handles_truncated_image(tmp_path):
    out = tmp_path / "tiny.img"
    out.write_bytes(b"\x00" * 100)  # shorter than one sector
    layout = validate_image_layout(out)
    assert layout.ok is False
    assert "shorter than one sector" in layout.detail


def test_validate_image_layout_handles_missing_file(tmp_path):
    layout = validate_image_layout(tmp_path / "does-not-exist.img")
    assert layout.ok is False
    assert "cannot read image" in layout.detail


# ---------------------------------------------------------------------------
# Readback / verify pass (hand-rolled, backend-agnostic FAT parse)
# ---------------------------------------------------------------------------


def test_verify_sd_image_passes_for_good_handrolled_image(tmp_path):
    out = tmp_path / "good.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    result = verify_sd_image(out, ["BOOT.bin", "image.ub"])
    assert result.ok is True
    assert result.layout_ok is True
    assert set(result.files_found) == {"BOOT.bin", "image.ub"}
    assert result.files_missing == []


def test_verify_sd_image_reports_missing_boot_file(tmp_path):
    out = tmp_path / "good.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    # Expect a file we never wrote ⇒ it is reported missing, not crash.
    result = verify_sd_image(out, ["BOOT.bin", "image.ub", "missing.bin"])
    assert result.ok is False
    assert result.files_found == ["BOOT.bin", "image.ub"]
    assert result.files_missing == ["missing.bin"]


def test_verify_sd_image_fails_closed_on_bad_layout(tmp_path):
    out = tmp_path / "broken.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    data = bytearray(out.read_bytes())
    data[510] = 0x00
    out.write_bytes(bytes(data))
    result = verify_sd_image(out, ["BOOT.bin"])
    assert result.ok is False
    assert "layout invalid" in result.detail


def test_build_runs_verify_by_default_and_records_result(tmp_path):
    out = tmp_path / "verified.img"
    img = build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32, backend=BACKEND_HANDROLLED)
    assert img.verified is True
    assert img.verify_method in {BACKEND_HANDROLLED, "fsck.fat"}
    assert "boot file" in img.verify_detail
    assert img.backend == BACKEND_HANDROLLED
    # The metadata round-trips through to_dict for the CLI/JSON layer.
    d = img.to_dict()
    assert d["verified"] is True
    assert d["backend"] == BACKEND_HANDROLLED


def test_build_with_verify_false_skips_verification(tmp_path):
    out = tmp_path / "noverify.img"
    img = build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    assert img.verified is None
    assert img.verify_method == ""


def test_build_raises_when_verify_fails(tmp_path, monkeypatch):
    """If the produced image fails readback, build_sd_image must raise so the
    operator never receives an image that did not read back — fail-closed.
    """
    out = tmp_path / "willfail.img"

    real_handrolled = b._build_image_handrolled

    def corrupting_handrolled(output_path, image_size, file_payloads):
        real_handrolled(output_path, image_size, file_payloads)
        data = bytearray(output_path.read_bytes())
        data[510] = 0x00  # corrupt MBR after writing
        output_path.write_bytes(bytes(data))

    monkeypatch.setattr(b, "_build_image_handrolled", corrupting_handrolled)

    with pytest.raises(SDImageVerifyError) as exc:
        build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32, backend=BACKEND_HANDROLLED)
    assert "verify FAILED" in str(exc.value)


# ---------------------------------------------------------------------------
# mtools backend (mocked external tools)
# ---------------------------------------------------------------------------


def test_build_uses_mtools_backend_when_available(tmp_path, monkeypatch):
    fake = _FakeMtools()
    _install_fake_mtools(monkeypatch, fake)

    out = tmp_path / "mtools.img"
    img = build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32)

    assert img.backend == BACKEND_MTOOLS
    assert img.verified is True
    # mkfs.vfat + one mcopy per boot file were invoked.
    progs = [Path(c[0]).name for c in fake.calls]
    assert "mkfs.vfat" in progs
    assert progs.count("mcopy") == 2
    # The produced image is a real, layout-valid, file-bearing FAT image.
    layout = validate_image_layout(out)
    assert layout.ok is True
    result = verify_sd_image(out, ["BOOT.bin", "image.ub"])
    assert result.ok is True


def test_mtools_build_falls_back_to_handrolled_on_tool_failure(tmp_path, monkeypatch):
    """If mkfs.vfat/mcopy fail at invoke time (tool vanished / errored), the
    build must transparently fall back to the no-dependency writer rather
    than fail — and the recorded backend must honestly say handrolled.
    """
    monkeypatch.setattr(
        b, "_which",
        lambda name: f"/usr/bin/{name}" if name in {"mkfs.vfat", "mcopy", "mmd"} else None,
    )
    monkeypatch.setattr(b, "_pyfatfs_available", lambda: False)

    def boom(argv, *a, **k):
        raise OSError("mkfs.vfat: command vanished")

    monkeypatch.setattr(b.subprocess, "run", boom)

    out = tmp_path / "fallback.img"
    img = build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32)

    # Selection picked mtools, invoke failed, builder fell back honestly.
    assert img.backend == BACKEND_HANDROLLED
    assert img.verified is True
    assert verify_sd_image(out, ["BOOT.bin", "image.ub"]).ok is True


def test_mtools_build_carries_mbr_partition_table(tmp_path, monkeypatch):
    """mtools manages only the FAT partition; the builder must still wrap it
    in our standard 1-MiB-aligned MBR so the Zynq BootROM sees a partition.
    """
    fake = _FakeMtools()
    _install_fake_mtools(monkeypatch, fake)

    out = tmp_path / "mtools_mbr.img"
    build_sd_image(_boot_dir(tmp_path), out, image_size_mb=32)

    data = out.read_bytes()
    assert data[510] == 0x55 and data[511] == 0xAA
    part_type = data[446 + 4]
    start = struct.unpack_from("<I", data, 446 + 8)[0]
    assert part_type == FAT32_PARTITION_TYPE
    assert start == PARTITION_START_SECTOR


# ---------------------------------------------------------------------------
# fsck.fat structural pass (mocked)
# ---------------------------------------------------------------------------


def test_verify_uses_fsck_when_available_and_clean(tmp_path, monkeypatch):
    out = tmp_path / "fsck_ok.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )

    monkeypatch.setattr(
        b, "_which", lambda name: "/usr/bin/fsck.fat" if name == "fsck.fat" else None
    )

    seen = {}

    def fake_run(argv, *a, **k):
        seen["argv"] = list(argv)

        class _P:
            returncode = 0
            stdout = "0 files, 2/1000 clusters\n"
            stderr = ""

        return _P()

    monkeypatch.setattr(b.subprocess, "run", fake_run)

    result = verify_sd_image(out, ["BOOT.bin", "image.ub"])
    assert result.ok is True
    assert result.method == "fsck.fat"
    assert "fsck.fat clean" in result.detail
    # fsck was run read-only (-n).
    assert "-n" in seen["argv"]


def test_verify_fails_closed_when_fsck_reports_problem(tmp_path, monkeypatch):
    out = tmp_path / "fsck_bad.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )

    monkeypatch.setattr(
        b, "_which", lambda name: "/usr/bin/fsck.fat" if name == "fsck.fat" else None
    )

    def fake_run(argv, *a, **k):
        class _P:
            returncode = 2  # fsck error / uncorrected
            stdout = "Dirty bit is set. Fs was not properly unmounted.\n"
            stderr = ""

        return _P()

    monkeypatch.setattr(b.subprocess, "run", fake_run)

    result = verify_sd_image(out, ["BOOT.bin"])
    assert result.ok is False
    assert result.method == "fsck.fat"
    assert "reported a problem" in result.detail


def test_verify_skips_fsck_when_unavailable(tmp_path, monkeypatch):
    out = tmp_path / "no_fsck.img"
    build_sd_image(
        _boot_dir(tmp_path), out, image_size_mb=32,
        backend=BACKEND_HANDROLLED, verify=False,
    )
    monkeypatch.setattr(b, "_which", lambda name: None)  # no fsck

    result = verify_sd_image(out, ["BOOT.bin", "image.ub"])
    assert result.ok is True
    assert result.method == BACKEND_HANDROLLED  # fell back to the FAT parser


# ---------------------------------------------------------------------------
# Backend equivalence + size flooring
# ---------------------------------------------------------------------------


def test_handrolled_and_mtools_produce_equivalent_verifiable_layout(tmp_path, monkeypatch):
    boot = _boot_dir(tmp_path)

    hr = tmp_path / "hr.img"
    build_sd_image(boot, hr, image_size_mb=32, backend=BACKEND_HANDROLLED)

    fake = _FakeMtools()
    _install_fake_mtools(monkeypatch, fake)
    mt = tmp_path / "mt.img"
    build_sd_image(boot, mt, image_size_mb=32)

    # Same total size + identical MBR partition geometry, both verify clean.
    assert hr.stat().st_size == mt.stat().st_size
    lhr = validate_image_layout(hr)
    lmt = validate_image_layout(mt)
    assert lhr.partition_start_sector == lmt.partition_start_sector
    assert lhr.partition_type == lmt.partition_type
    assert verify_sd_image(hr, ["BOOT.bin", "image.ub"]).ok
    assert verify_sd_image(mt, ["BOOT.bin", "image.ub"]).ok


def test_build_floors_image_size_to_minimum(tmp_path):
    out = tmp_path / "small.img"
    img = build_sd_image(
        _boot_dir(tmp_path),
        out,
        target_model="am1-t9plus",
        image_size_mb=1,
        backend=BACKEND_HANDROLLED,
    )
    assert img.size_bytes == b.MIN_IMAGE_MB * 1024 * 1024
    assert out.stat().st_size == b.MIN_IMAGE_MB * 1024 * 1024
    assert any("Physical boot selector is not pinned" in note for note in img.notes)
    assert not any("JP4" in note for note in img.notes)


def test_build_refuses_output_alias_to_boot_input_without_data_loss(tmp_path):
    boot = _boot_dir(tmp_path)
    source = boot / "BOOT.bin"
    original = source.read_bytes()

    with pytest.raises(ValueError, match="aliases boot input"):
        build_sd_image(boot, source, backend=BACKEND_HANDROLLED)

    assert source.read_bytes() == original


def test_build_refuses_multiply_linked_output_even_when_not_an_input(tmp_path):
    boot = _boot_dir(tmp_path)
    operator_data = tmp_path / "operator-data.bin"
    output = tmp_path / "output.img"
    original = b"operator data survives"
    operator_data.write_bytes(original)
    try:
        output.hardlink_to(operator_data)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"host cannot create hard links: {exc}")

    with pytest.raises(ValueError, match="multiply-linked"):
        build_sd_image(boot, output, backend=BACKEND_HANDROLLED)

    assert operator_data.read_bytes() == original
    assert output.read_bytes() == original


def test_build_refuses_symlink_output_without_target_change(tmp_path):
    boot = _boot_dir(tmp_path)
    target = tmp_path / "operator-data.bin"
    output = tmp_path / "output.img"
    target.write_bytes(b"operator data survives")
    try:
        output.symlink_to(target)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"host cannot create symlinks: {exc}")

    with pytest.raises(ValueError, match="symlink"):
        build_sd_image(boot, output, backend=BACKEND_HANDROLLED)

    assert target.read_bytes() == b"operator data survives"


def test_build_refuses_unbounded_image_size_before_output_creation(tmp_path):
    output = tmp_path / "oversized.img"
    with pytest.raises(ValueError, match="safety limit"):
        build_sd_image(
            _boot_dir(tmp_path),
            output,
            image_size_mb=b.MAX_IMAGE_MB + 1,
            backend=BACKEND_HANDROLLED,
        )
    assert not output.exists()
