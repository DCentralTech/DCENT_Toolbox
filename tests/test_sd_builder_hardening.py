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

from dcent_toolbox.unlocks import sd_card_builder as b
from dcent_toolbox.unlocks.sd_card_builder import (
    BACKEND_HANDROLLED,
    BACKEND_MTOOLS,
    BACKEND_PYFATFS,
    FAT16_PARTITION_TYPE,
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
    boot_bin = bytearray(b"\xaa" * 9000)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    monkeypatch.setattr(
        b,
        "S9_BOOT_CHAIN_SHA256",
        b.S9_BOOT_CHAIN_SHA256 | {hashlib.sha256(bytes(boot_bin)).hexdigest()},
    )


def _boot_dir(tmp_path: Path, *, with_kernel: bool = True) -> Path:
    boot = tmp_path / "boot"
    boot.mkdir(parents=True)
    # Sizes that span >1 cluster so multi-cluster FAT chains are exercised.
    boot_bin = bytearray(b"\xaa" * 9000)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    (boot / "BOOT.bin").write_bytes(boot_bin)
    if with_kernel:
        (boot / "image.ub").write_bytes(b"\xd0\x0d\xfe\xed" + b"\xbb" * 12996)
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


@pytest.mark.parametrize("target", ["S19j Pro", "S19", "C71", "ZebraMineX"])
def test_unpinned_targets_refuse_any_zynq_header_boot_chain(tmp_path, target):
    """SD-ADV-H3: outside the pinned S9 boot set, a Zynq-header BOOT.bin must
    be refused at the door — a green build plus green FAT readback previously
    proved nothing about whether the chain could boot that board."""
    boot = _boot_dir(tmp_path)
    out = tmp_path / "unpinned.img"

    with pytest.raises(ValueError, match="unpinned boot chain refused at the door"):
        build_sd_image(boot, out, target_model=target, backend=BACKEND_HANDROLLED)
    assert not out.exists()


def test_unpinned_target_requires_the_exact_boot_file_name(tmp_path):
    boot = _boot_dir(tmp_path)
    out = tmp_path / "wrong-name.img"
    with pytest.raises(ValueError, match="unpinned boot chain refused at the door"):
        build_sd_image(boot, out, target_model="S19j Pro", backend=BACKEND_HANDROLLED,
                       allow_unpinned_boot="BOOT.BIN")
    assert not out.exists()


def test_named_unpinned_boot_override_builds_lab_image(tmp_path):
    boot = _boot_dir(tmp_path)
    out = tmp_path / "lab.img"
    image = build_sd_image(boot, out, target_model="S19j Pro",
                           backend=BACKEND_HANDROLLED,
                           allow_unpinned_boot="BOOT.bin")
    assert image.verified is True
    assert out.is_file()


def test_override_cannot_bypass_the_pinned_s9_identity_gate(tmp_path, monkeypatch):
    """The named override admits unpinned chains only OUTSIDE the pinned set;
    S9-family targets still demand the evidenced private-beta chain."""
    # Drop the autouse synthetic-hash admission: this BOOT.bin is unpinned.
    monkeypatch.setattr(b, "S9_BOOT_CHAIN_SHA256", frozenset({"0" * 64}))
    boot = _boot_dir(tmp_path)
    out = tmp_path / "still-refused.img"
    with pytest.raises(ValueError, match="S9 boot-chain identity refused"):
        build_sd_image(boot, out, target_model="S9", backend=BACKEND_HANDROLLED,
                       allow_unpinned_boot="BOOT.bin")
    assert not out.exists()


def _format_standalone_fat(part_path: Path, fat_bits: int = 32) -> None:
    """Format ``part_path`` in place as a standalone FAT32 partition.

    Stand-in for what real ``mkfs.vfat`` does: lay a FAT32 VBR + FATs at
    offset 0 of the file. Re-uses the module's own hand-rolled primitives so
    the geometry is genuinely parseable by the readback verifier.
    """
    size = part_path.stat().st_size
    img = bytearray(part_path.read_bytes())
    part_sectors = size // SECTOR_SIZE
    if fat_bits == 16:
        b._build_fat16(img, 0, part_sectors)
    else:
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
            _format_standalone_fat(part, int(argv[argv.index("-F") + 1]))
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

    monkeypatch.setattr(b, "_which", lambda name: f"/usr/bin/{name}" if name in available else None)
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
    assert select_builder_backend({"mtools": True}, force=BACKEND_HANDROLLED) == BACKEND_HANDROLLED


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
    assert layout.partition_type == FAT16_PARTITION_TYPE
    assert layout.fat_label  # non-empty volume label


def test_validate_image_layout_rejects_missing_mbr_signature(tmp_path):
    out = tmp_path / "bad.img"
    build_sd_image(
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
    )
    result = verify_sd_image(out, ["BOOT.bin", "image.ub"])
    assert result.ok is True
    assert result.layout_ok is True
    assert set(result.files_found) == {"BOOT.bin", "image.ub"}
    assert result.files_missing == []


def test_verify_sd_image_reports_missing_boot_file(tmp_path):
    out = tmp_path / "good.img"
    build_sd_image(
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
    )
    # Expect a file we never wrote ⇒ it is reported missing, not crash.
    result = verify_sd_image(out, ["BOOT.bin", "image.ub", "missing.bin"])
    assert result.ok is False
    assert result.files_found == ["BOOT.bin", "image.ub"]
    assert result.files_missing == ["missing.bin"]


def test_verify_sd_image_fails_closed_on_bad_layout(tmp_path):
    out = tmp_path / "broken.img"
    build_sd_image(
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        b,
        "_which",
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
    assert part_type == FAT16_PARTITION_TYPE
    assert start == PARTITION_START_SECTOR


# ---------------------------------------------------------------------------
# fsck.fat structural pass (mocked)
# ---------------------------------------------------------------------------


def test_verify_uses_fsck_when_available_and_clean(tmp_path, monkeypatch):
    out = tmp_path / "fsck_ok.img"
    build_sd_image(
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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
        _boot_dir(tmp_path),
        out,
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
        verify=False,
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


# ---------------------------------------------------------------------------
# F-05 (adversarial campaign 2026-11-03): local staging preflight — the
# builder materializes the FULL image on the host before any backend can
# write it; refuse with exact numbers when the output fs cannot hold it.
# ---------------------------------------------------------------------------


def test_f05_build_refuses_when_output_fs_cannot_hold_image(tmp_path, monkeypatch):
    import dcent_toolbox.core.staging_preflight as preflight

    output = tmp_path / "tiny-fs.img"

    def tiny_free(directory, *, statvfs=None):
        # Fake filesystem with 4 MiB free — smaller than the 32 MiB
        # minimum image the builder would materialize.
        return 4 * 1024 * 1024

    monkeypatch.setattr(preflight, "local_staging_free_bytes", tiny_free)
    with pytest.raises(ValueError) as excinfo:
        build_sd_image(
            _boot_dir(tmp_path),
            output,
            image_size_mb=32,
            backend=BACKEND_HANDROLLED,
        )

    message = str(excinfo.value)
    assert "staging preflight refused at" in message
    assert "need 32.0 MiB (33554432 bytes)" in message
    assert "have 4.0 MiB (4194304 bytes) free" in message
    # Refused BEFORE the image file was created.
    assert not output.exists()


def test_f05_build_staging_preflight_passes_on_normal_fs(tmp_path):
    # The real (huge) host tmp_path filesystem passes the preflight for
    # a small image — build proceeds exactly as before.
    image = build_sd_image(
        _boot_dir(tmp_path),
        tmp_path / "ok.img",
        image_size_mb=32,
        backend=BACKEND_HANDROLLED,
    )
    assert image.size_bytes == 32 * 1024 * 1024
    assert (tmp_path / "ok.img").stat().st_size == 32 * 1024 * 1024


# ---------------------------------------------------------------------------
# SD-VALIDATE (2026-11-03): VFAT long-file-name parity + LFN-aware readback
#
# Regression class: the alt-kernel layout (uImage + devicetree.dtb +
# uramdisk.image.gz) stores two names that do not fit DOS 8.3. Before the
# fix, the mtools / pyfatfs backends wrote them as VFAT LFN + generated
# alias (exactly like every proven-booting vendor card), while the readback
# verifier matched ONLY 8.3 short names — so the preferred robust backend
# could not build the documented layout at all, and the hand-rolled backend
# silently stored lossy truncated names (DEVICETDTB) that no uEnv could
# ever load. Both directions are pinned here.
# ---------------------------------------------------------------------------

_ALT_KERNEL_FILES = {
    "uImage": b"\x27\x05\x19\x56" + b"K" * 6000,
    "devicetree.dtb": b"\xd0\x0d\xfe\xed" + b"D" * 300,
    "uramdisk.image.gz": b"\x27\x05\x19\x56" + b"R" * 9000,
}


def _alt_kernel_boot_dir(tmp_path: Path) -> Path:
    boot = _boot_dir(tmp_path / "alt", with_kernel=False)
    for name, payload in _ALT_KERNEL_FILES.items():
        (boot / name).write_bytes(payload)
    return boot


def test_fits_short_name_classification():
    assert b._fits_short_name("BOOT.bin")
    assert b._fits_short_name("image.ub")
    assert b._fits_short_name("uEnv.txt")
    assert b._fits_short_name("system.bit")
    assert b._fits_short_name("uImage")  # single token, 6 chars
    assert b._fits_short_name("u-boot.img")  # hyphen is SFN-legal, base 6
    assert not b._fits_short_name("devicetree.dtb")  # base > 8
    assert not b._fits_short_name("uramdisk.image.gz")  # base + ext > 8.3
    assert not b._fits_short_name("boot_script.scr")  # underscore base > 8


def test_lfn_alias_generation_is_unique_and_numeric_tailed():
    taken: set[str] = set()
    first = b._lfn_alias_for("devicetree.dtb", taken)
    assert first == "DEVICE~1.DTB"
    taken.add(b._fat_short_name(first))
    second = b._lfn_alias_for("devicetree-old.dtb", taken)
    assert second == "DEVICE~2.DTB"
    # Same-prefix collision grows the tail rather than reusing an alias.
    taken.add(b._fat_short_name(second))
    third = b._lfn_alias_for("devicetree-new.dtb", taken)
    assert third == "DEVICE~3.DTB"


def test_handrolled_writer_stores_long_names_as_lfn_plus_alias(tmp_path):
    image = build_sd_image(
        _alt_kernel_boot_dir(tmp_path),
        tmp_path / "handrolled.img",
        backend=BACKEND_HANDROLLED,
    )
    assert image.verified is True
    names = b._list_fat_root_names(tmp_path / "handrolled.img", PARTITION_START_SECTOR)
    shorts = {short for short, _ in names}
    longs = {long for _, long in names if long}
    # The BootROM-critical file keeps its plain 8.3 entry (no LFN emitted
    # for a name that already round-trips through 8.3).
    assert b._fat_short_name("BOOT.bin") in shorts
    assert b._fat_short_name("uImage") in shorts
    assert not {"BOOT.bin", "uImage"} & longs
    # Long names are present as reconstructed LFNs bound to numeric-tail
    # aliases — the same on-disk shape mkfs.vfat / mtools produce.
    mapping = {long: short for short, long in names if long}
    assert mapping["devicetree.dtb"] == b._fat_short_name("DEVICE~1.DTB")
    assert mapping["uramdisk.image.gz"] == b._fat_short_name("URAMDI~1.GZ")


def test_lfn_round_trip_matches_payload_bytes(tmp_path):
    boot = _alt_kernel_boot_dir(tmp_path)
    img_path = tmp_path / "roundtrip.img"
    build_sd_image(boot, img_path, backend=BACKEND_HANDROLLED)
    # mtools is the independent reference FAT reader: it must see the true
    # long names on the hand-rolled image.
    import shutil as _shutil
    import subprocess as _subprocess

    if _shutil.which("mdir") is None:
        pytest.skip("mtools not installed on this host")
    listing = _subprocess.run(
        ["mdir", "-i", f"{img_path}@@1M", "::"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    # Only the names that do NOT fit 8.3 carry an LFN entry; uImage is a
    # plain short entry (UIMAGE) exactly like every backend produces.
    for name in ("devicetree.dtb", "uramdisk.image.gz"):
        assert name in listing, f"mtools cannot see {name} on the image"


@pytest.mark.skipif(
    not b.detect_sd_tools().get("mtools"),
    reason="real mtools backend not installed on this host",
)
def test_real_mtools_backend_builds_and_verifies_alt_kernel_layout(tmp_path):
    """The true regression catch: the REAL mtools backend + the alt layout.

    Before SD-VALIDATE this combination always failed readback verification
    ("missing boot file(s): devicetree.dtb, uramdisk.image.gz") because the
    verifier could not read VFAT LFN entries.
    """
    image = build_sd_image(
        _alt_kernel_boot_dir(tmp_path),
        tmp_path / "mtools.img",
        backend=BACKEND_MTOOLS,
    )
    assert image.backend == BACKEND_MTOOLS
    assert image.verified is True
    longs = {
        long.lower()
        for _, long in b._list_fat_root_names(tmp_path / "mtools.img", PARTITION_START_SECTOR)
        if long
    }
    assert {"uimage", "devicetree.dtb", "uramdisk.image.gz"} <= longs


def test_lfn_reader_rejects_mismatched_checksum(tmp_path):
    # A corrupted LFN checksum must NOT produce a phantom long name.
    part = tmp_path / "part.fat"
    part.write_bytes(b"\x00" * (4 * 1024 * 1024))
    _format_standalone_fat(part)
    img = bytearray(part.read_bytes())
    b._write_fat32_file(img, 0, SECTOR_SIZE, "devicetree.dtb", b"\xd0\x0d\xfe\xeddata")
    # Corrupt the checksum byte (offset 13) of every LFN entry. Scan from
    # the root-directory offset (derived from the on-disk BPB) — a naive
    # whole-image scan hits false 0x0F bytes inside the FAT tables.
    reserved = struct.unpack_from("<H", img, 14)[0]
    num_fats = img[16]
    fat_size = struct.unpack_from("<I", img, 36)[0]
    root_off = (reserved + num_fats * fat_size) * SECTOR_SIZE
    lfn_off = None
    for off in range(root_off, root_off + 8 * SECTOR_SIZE, 32):
        if img[off + 11] == 0x0F:
            lfn_off = off
            break
    assert lfn_off is not None, "hand-rolled writer emitted no LFN entry"
    # Corrupt the checksum of EVERY LFN entry (each carries the same
    # checksum; the reader validates the accumulated set against it).
    off = lfn_off
    while off + 32 <= len(img) and img[off + 11] == 0x0F:
        img[off + 13] ^= 0xFF
        off += 32
    part.write_bytes(bytes(img))
    names = b._list_fat_root_names(part, 0)
    # Short alias survives; the checksum-mismatched LFN is dropped.
    assert any(short.startswith("DEVICE~1") for short, _ in names)
    assert all(long != "devicetree.dtb" for _, long in names)


def test_handrolled_fat32_directory_extends_without_overwriting(tmp_path):
    # A full FAT32 root cluster must extend its chain rather than
    # overwriting entries or rejecting files that fit the filesystem.
    part = tmp_path / "full.fat"
    part.write_bytes(b"\x00" * (512 * 1024))
    _format_standalone_fat(part)
    img = bytearray(part.read_bytes())
    b._write_fat32_file(img, 0, SECTOR_SIZE, "BOOT.bin", b"\x66\x55\x99\xaaXNLXpad")
    part.write_bytes(bytes(img))
    # Locate the root directory from the on-disk BPB (offset 0 partition),
    # then fill the remainder of the root cluster with used entries so no
    # contiguous run remains for an LFN (2-entry) write.
    sectors_per_cluster = img[13]
    reserved = struct.unpack_from("<H", img, 14)[0]
    num_fats = img[16]
    fat_size = struct.unpack_from("<I", img, 36)[0]
    cluster_size = sectors_per_cluster * SECTOR_SIZE
    data_start = (reserved + num_fats * fat_size) * SECTOR_SIZE
    entry_off = data_start + 32  # after the volume-label entry
    while entry_off + 32 <= data_start + cluster_size:
        img[entry_off : entry_off + 32] = b"\x41" * 11 + b"\x20" + b"\x00" * 20
        entry_off += 32
    part.write_bytes(bytes(img))
    original_root = bytes(img[data_start : data_start + cluster_size])
    b._write_fat32_file(img, 0, SECTOR_SIZE, "uramdisk.image.gz", b"\x27\x05\x19\x56data")
    assert bytes(img[data_start : data_start + cluster_size]) == original_root
    part.write_bytes(bytes(img))
    assert any(long == "uramdisk.image.gz" for _, long in b._list_fat_root_names(part, 0))


# ---------------------------------------------------------------------------
# SD-ADV-M2: no backend may bind the host wall clock into image bytes.
# pyfatfs is not installed on every host, so the normalization pass the
# pyfatfs path now runs is proven directly: take a deterministic
# hand-rolled image, inject exactly the defects a raw pyfatfs volume
# exhibits (time-derived VBR serial + wall-clock directory timestamps),
# and require the pass to restore the pinned law.
# ---------------------------------------------------------------------------


def test_m2_backend_determinism_pass_restores_pinned_serial_and_timestamps(tmp_path):
    image = build_sd_image(
        _boot_dir(tmp_path), tmp_path / "m2.img",
        target_model="S9", backend=BACKEND_HANDROLLED,
    )
    raw = bytearray((tmp_path / "m2.img").read_bytes())
    part_offset = PARTITION_START_SECTOR * SECTOR_SIZE
    fat16 = raw[part_offset + 54 : part_offset + 62] == b"FAT16   "
    serial_slot = part_offset + (39 if fat16 else 67)
    entry = raw.find(b"BOOT    BIN")
    assert entry > part_offset, "boot file directory entry not found"
    # Inject pyfatfs-shaped wall-clock non-determinism.
    struct.pack_into("<I", raw, serial_slot, 0xDEADBEEF)
    for field, value in ((14, 0xB7AA), (16, 0x5F3D), (18, 0x5F3D), (22, 0xB7AA), (24, 0x5F3D)):
        struct.pack_into("<H", raw, entry + field, value)
    b._normalize_fat_backend_determinism(raw, part_offset)
    assert struct.unpack_from("<I", raw, serial_slot)[0] == b._FAT_VOLUME_ID
    fat_time, fat_date = b._fat_datetime()
    for field, expected in ((14, fat_time), (16, fat_date), (18, fat_date), (22, fat_time), (24, fat_date)):
        assert struct.unpack_from("<H", raw, entry + field)[0] == expected
    # Idempotent: a second pass over its own output changes nothing.
    again = bytearray(raw)
    b._normalize_fat_backend_determinism(again, part_offset)
    assert bytes(again) == bytes(raw)
    # The volume stays structurally valid for the builder's own readback law.
    (tmp_path / "m2.img").write_bytes(bytes(raw))
    assert validate_image_layout(tmp_path / "m2.img")


def test_m2_backend_determinism_pass_refuses_non_fat_and_bad_offset(tmp_path):
    junk = bytearray(1024 * 1024)
    with pytest.raises(ValueError, match="not a FAT16/FAT32"):
        b._normalize_fat_backend_determinism(junk, 0)
    with pytest.raises(ValueError, match="outside the image"):
        b._normalize_fat_backend_determinism(junk, len(junk))
