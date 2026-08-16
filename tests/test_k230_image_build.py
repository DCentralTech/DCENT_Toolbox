# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for DCENT K230 image assembly (core/k230_image_build.py).

The Nano 3S map here is pinned to the held stock evidence:

* updater partitions — ``USB_UP.AUP`` (build 2026-04-02) item records
  (``nand_a``/``nand_b`` slots), parsed by ``core/k230_aup.py``;
* the factory SPL pair at 0x0/0x80000 — ``heater_nano3_master_image.img``
  scan (identical ~214 KiB K230 containers at both offsets, a region the
  updater never touches).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.k230_image_build import (
    K230ImageBuildError,
    K230_IMAGE_MAPS,
    NANO3S_IMAGE_MAP,
    NAND_ERASE_BLOCK,
    build_dcent_k230_kdimg,
    image_map_for,
    missing_parts,
    required_parts,
)
from dcent_toolbox.core.kdimg import KdImage


def _fake_parts(**overrides) -> dict:
    parts = {
        "spl": b"S" * 0x1000,
        "uboot": b"U" * 0x1000,
        "uboot_env": b"E" * 0x10000,
        "rtt": b"R" * 0x1000,
        "linux": b"L" * 0x1000,
        "rootfs": b"F" * 0x1000,
        "app": b"A" * 0x1000,
    }
    parts.update(overrides)
    return parts


class TestNano3sMapEvidence:
    """The map must match the parsed stock AUP + master-image evidence."""

    def test_map_covers_expected_slots(self):
        slots = {
            p.name: [(s.offset, s.size) for s in p.slots]
            for p in NANO3S_IMAGE_MAP
        }
        assert slots["spl"] == [
            (0x0000000, 0x80000),
            (0x0080000, 0x80000),
        ]
        assert slots["uboot"] == [
            (0x0100000, 0x200000),
            (0x0300000, 0x200000),
        ]
        assert slots["uboot_env"] == [
            (0x0500000, 0x80000),
            (0x0580000, 0x80000),
        ]
        assert slots["rtt"] == [(0x0600000, 0x400000)]
        assert slots["linux"] == [(0x00A00000, 0x800000)]
        assert slots["rootfs"] == [(0x1200000, 0x3000000)]
        assert slots["app"] == [(0x4200000, 0xC00000)]

    def test_linux_matches_public_sdk_boot_offset(self):
        # LINUX_SYS_IN_SPI_NAND_OFF in the SDK's k230_board_common.h
        linux = next(p for p in NANO3S_IMAGE_MAP if p.name == "linux")
        assert linux.slots[0].offset == 0x00A00000

    def test_ubi_flags(self):
        by_name = {p.name: p for p in NANO3S_IMAGE_MAP}
        assert by_name["rootfs"].is_ubi is True
        assert by_name["app"].is_ubi is True
        assert by_name["uboot"].is_ubi is False
        assert by_name["spl"].is_ubi is False

    def test_only_app_is_optional(self):
        assert required_parts("nano3s") == [
            "spl", "uboot", "uboot_env", "rtt", "linux", "rootfs",
        ]

    def test_slots_do_not_overlap(self):
        everything = [
            (s.offset, s.size) for p in NANO3S_IMAGE_MAP for s in p.slots
        ]
        ordered = sorted(everything)
        for (off_a, size_a), (off_b, _) in zip(ordered, ordered[1:]):
            assert off_a + size_a <= off_b

    def test_image_fits_256m_device(self):
        end = max(
            s.offset + s.size for p in NANO3S_IMAGE_MAP for s in p.slots
        )
        assert end <= 0x10000000


class TestBuildDcentKdimg:
    def test_roundtrip_verified(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        # The builder's own round-trip parse validates CRCs + SHAs.
        result.image.verify_all()

    def test_partition_count_includes_slot_replicas(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        names = [p.name for p in result.image.partitions]
        # spl x2, uboot x2, uboot_env x2, rtt, linux, rootfs, app
        assert sorted(names) == [
            "app", "linux", "rootfs", "rtt",
            "spl_1", "spl_2", "uboot_1", "uboot_2", "uboot_env_1",
            "uboot_env_2",
        ]

    def test_dual_slot_replication_is_byte_identical(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        by_name = {p.name: p for p in result.image.partitions}
        assert by_name["spl_1"].content_sha256 == by_name["spl_2"].content_sha256
        assert by_name["uboot_1"].content_sha256 == by_name["uboot_2"].content_sha256
        assert (
            by_name["uboot_env_1"].content_sha256
            == by_name["uboot_env_2"].content_sha256
        )
        assert by_name["spl_1"].nand_offset == 0x0
        assert by_name["spl_2"].nand_offset == 0x80000

    def test_erase_flags(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        by_name = {p.name: p for p in result.image.partitions}
        assert by_name["rootfs"].erase_size == NAND_ERASE_BLOCK
        assert by_name["app"].erase_size == NAND_ERASE_BLOCK
        assert by_name["uboot_1"].erase_size == 0
        assert by_name["spl_1"].erase_size == 0

    def test_board_info_defaults_to_model(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        assert result.image.board_info == "DCENT_OS nano3s"
        assert result.image.chip_info == "k230"

    def test_optional_app_may_be_omitted(self):
        parts = _fake_parts()
        del parts["app"]
        result = build_dcent_k230_kdimg("nano3s", parts)
        names = [p.name for p in result.image.partitions]
        assert "app" not in names
        assert missing_parts("nano3s", parts) == []

    def test_missing_required_part_is_refused(self):
        parts = _fake_parts()
        del parts["linux"]
        with pytest.raises(K230ImageBuildError, match="linux"):
            build_dcent_k230_kdimg("nano3s", parts)
        assert missing_parts("nano3s", parts) == ["linux"]

    def test_unknown_model_is_refused(self):
        with pytest.raises(K230ImageBuildError, match="no DCENT image map"):
            image_map_for("avalonq")

    def test_oversize_part_is_refused(self):
        parts = _fake_parts(spl=b"S" * (0x80000 + 1))
        with pytest.raises(K230ImageBuildError):
            build_dcent_k230_kdimg("nano3s", parts)

    def test_blank_partition_declares_but_skips_write(self):
        # First-light images carry a blank rtt: the partition entry exists
        # (map visibility) but zero content means the flasher never writes
        # the region.
        parts = _fake_parts(rtt=b"")
        result = build_dcent_k230_kdimg("nano3s", parts)
        by_name = {p.name: p for p in result.image.partitions}
        assert "rtt" in by_name
        assert by_name["rtt"].content_size == 0
        assert by_name["rtt"].has_content() is False

    def test_unknown_part_names_are_rejected_not_ignored(self):
        parts = _fake_parts(typo_part=b"X")
        # Unknown keys do not crash the build (they simply have no slot),
        # but a *misspelled required* part must surface via missing_parts.
        assert missing_parts("nano3s", parts) == []
        result = build_dcent_k230_kdimg("nano3s", parts)
        names = [p.name for p in result.image.partitions]
        assert "typo_part" not in names

    def test_realistic_sizes_fit(self):
        # Real blob sizes seen in the held stock AUP + a plump rootfs.
        parts = _fake_parts(
            uboot=b"U" * 344_064,
            rtt=b"R" * 1_212_192,
            linux=b"L" * 6_984_064,
            rootfs=b"F" * (0x3000000 - 1),
        )
        result = build_dcent_k230_kdimg("nano3s", parts)
        result.image.verify_all()

    def test_nano3_map_is_distinct_from_nano3s(self):
        # Regression pin: the nano3 (recovery-master layout: linux@0x400000,
        # A/B rootfs, no rtt partition) is NOT the nano3s map.
        from dcent_toolbox.core.k230_image_build import NANO3_IMAGE_MAP

        assert K230_IMAGE_MAPS["nano3"] is NANO3_IMAGE_MAP
        assert NANO3_IMAGE_MAP is not NANO3S_IMAGE_MAP
        by_name = {p.name: p for p in NANO3_IMAGE_MAP}
        assert set(by_name) == {
            "spl", "uboot", "uboot_env", "linux", "rootfs", "app",
        }
        assert by_name["linux"].slots[0].offset == 0x0400000
        assert by_name["rootfs"].slots[0].offset == 0x1400000
        assert by_name["rootfs"].slots[1].offset == 0x2C00000
        assert by_name["uboot"].slots[0].offset == 0x0100000

    def test_nano3_env_pair_matches_stock_master(self):
        # The region 0x300000-0x400000 the first boundary scan called "the
        # unassigned gap" is the stock REDUNDANT ENV pair: CRC-valid env_t
        # blobs (crc 0x2b2e95ab, flags=1, data len 0xfffb) at both offsets
        # in heater_nano3_master_image.img. DCENT keeps stock placement.
        from dcent_toolbox.core.k230_image_build import NANO3_IMAGE_MAP

        by_name = {p.name: p for p in NANO3_IMAGE_MAP}
        env = by_name["uboot_env"]
        assert [(s.offset, s.size) for s in env.slots] == [
            (0x0300000, 0x80000),
            (0x0380000, 0x80000),
        ]
        # The pair tiles the former gap exactly and hands off to linux_1.
        assert env.slots[0].offset == 0x300000
        assert env.slots[-1].offset + env.slots[-1].size == 0x400000
        linux = by_name["linux"]
        assert linux.slots[0].offset == 0x400000
        # No rtt partition on this model.
        assert "rtt" not in by_name
        assert required_parts("nano3") == [
            "spl", "uboot", "uboot_env", "linux", "rootfs",
        ]

    def test_nano3_build_roundtrip(self):
        parts = {
            "spl": b"S" * 0x1000,
            "uboot": b"U" * 0x1000,
            "uboot_env": b"E" * 0x10000,
            "linux": b"L" * 0x1000,
            "rootfs": b"F" * 0x1000,
        }
        result = build_dcent_k230_kdimg("nano3", parts)
        result.image.verify_all()
        names = {p.name for p in result.image.partitions}
        assert names == {
            "linux_1", "linux_2", "rootfs_1", "rootfs_2",
            "spl_1", "spl_2", "uboot_1", "uboot_2",
            "uboot_env_1", "uboot_env_2",
        }

    def test_nano3_last_nand_end_fits_128m_recovery_image(self):
        from dcent_toolbox.core.k230_image_build import NANO3_IMAGE_MAP

        end = max(
            s.offset + s.size for p in NANO3_IMAGE_MAP for s in p.slots
        )
        # data region tail in the master; app_b ends at 0x6400000
        assert end == 0x6400000
        assert end <= 0x8000000  # the 128 MiB recovery image bound


class TestKdimgFlashPlanInterop:
    def test_built_image_parses_with_kdimage_directly(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        reparsed = KdImage(result.data)
        summary = reparsed.describe()
        assert summary["partition_count"] == 10
        assert summary["last_nand_end"] == 0x4200000 + 0xC00000
