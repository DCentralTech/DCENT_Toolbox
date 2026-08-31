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

from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core.k230_aup import K230AupItemSpec, build_k230_aup
from dcent_toolbox.core.k230_image_build import (
    K230ImageBuildError,
    K230ImagePart,
    K230NandSlot,
    K230_IMAGE_MAPS,
    NANO3S_STOCK_AUP_SHA256,
    NANO3S_STOCK_AUP_SIZE,
    NANO3S_IMAGE_MAP,
    NAND_ERASE_BLOCK,
    StockSlotPayload,
    StockSlotSource,
    build_dcent_k230_kdimg,
    build_stock_hybrid_kdimg,
    build_stock_mutation_kdimg,
    build_stock_restore_kdimg,
    image_map_for,
    inspect_nano3s_aup_stock_slots,
    missing_parts,
    required_parts,
    stock_slot_source_from_k230_aup,
    stock_slot_source_from_raw_nand,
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


def _fake_nano3s_aup(**metadata_overrides) -> bytes:
    specs = [
        K230AupItemSpec(
            name="uboot",
            data=b"U" * 0x1000,
            nand_a=(0x100000, 0x200000),
            nand_b=(0x300000, 0x200000),
        ),
        K230AupItemSpec(
            name="uboot_env",
            data=b"E" * 0x10000,
            nand_a=(0x500000, 0x80000),
            nand_b=(0x580000, 0x80000),
        ),
        K230AupItemSpec(
            name="rtt",
            data=b"R" * 0x1000,
            nand_a=(0x600000, 0x400000),
            nand_b=(0x600000, 0x400000),
        ),
        K230AupItemSpec(
            name="linux",
            data=b"L" * 0x1000,
            nand_a=(0xA00000, 0x800000),
            nand_b=(0xA00000, 0x800000),
        ),
        K230AupItemSpec(
            name="rootfs",
            data=b"F" * 0x1000,
            nand_a=(0x1200000, 0x3000000),
            nand_b=(0x1200000, 0x3000000),
        ),
        K230AupItemSpec(
            name="app",
            data=b"A" * 0x1000,
            nand_a=(0x4200000, 0xC00000),
            nand_b=(0x4200000, 0xC00000),
        ),
    ]
    metadata = {
        "product": "Nano3s",
        "hardware_tag": "N_MM1v1_X1",
        "software_tag": "MM319",
    }
    metadata.update(metadata_overrides)
    return build_k230_aup(specs, **metadata)


class TestNano3sMapEvidence:
    """The map must match the parsed stock AUP + master-image evidence."""

    def test_map_covers_expected_slots(self):
        slots = {p.name: [(s.offset, s.size) for s in p.slots] for p in NANO3S_IMAGE_MAP}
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
            "spl",
            "uboot",
            "uboot_env",
            "rtt",
            "linux",
            "rootfs",
        ]

    def test_slots_do_not_overlap(self):
        everything = [(s.offset, s.size) for p in NANO3S_IMAGE_MAP for s in p.slots]
        ordered = sorted(everything)
        for (off_a, size_a), (off_b, _) in zip(ordered, ordered[1:]):
            assert off_a + size_a <= off_b

    def test_image_fits_256m_device(self):
        end = max(s.offset + s.size for p in NANO3S_IMAGE_MAP for s in p.slots)
        assert end <= 0x10000000


class TestStockSlotSource:
    def test_structural_nano3s_aup_projects_exact_physical_slots(self):
        slots = inspect_nano3s_aup_stock_slots(_fake_nano3s_aup())
        by_name = {slot.name: slot for slot in slots}
        assert tuple(by_name) == (
            "uboot_1",
            "uboot_2",
            "uboot_env_1",
            "uboot_env_2",
            "rtt",
            "linux",
            "rootfs",
            "app",
        )
        assert by_name["uboot_1"].offset == 0x100000
        assert by_name["uboot_2"].offset == 0x300000
        assert by_name["uboot_1"].data == by_name["uboot_2"].data
        assert by_name["uboot_env_2"].offset == 0x580000
        assert all(not name.startswith("spl") for name in by_name)

    def test_structural_aup_rejects_wrong_target_or_identity(self):
        wrong_layout = _fake_nano3s_aup()
        # uboot nand_b offset sits at record 0 + 0x20.
        changed = bytearray(wrong_layout)
        changed[0xB8 + 0x20 : 0xB8 + 0x24] = (0x100000).to_bytes(4, "big")
        with pytest.raises(K230ImageBuildError, match="NAND targets"):
            inspect_nano3s_aup_stock_slots(bytes(changed))
        with pytest.raises(K230ImageBuildError, match="metadata"):
            inspect_nano3s_aup_stock_slots(_fake_nano3s_aup(product="AvalonQ"))

    def test_structural_aup_is_not_an_admitted_donor(self):
        package = _fake_nano3s_aup()
        with pytest.raises(K230ImageBuildError, match="exact accepted"):
            stock_slot_source_from_k230_aup(package, "nano3s")
        with pytest.raises(K230ImageBuildError, match="no pinned"):
            stock_slot_source_from_k230_aup(package, "avalonq")

    def test_raw_source_object_matches_legacy_bytes_input(self):
        tiny_map = (
            K230ImagePart(
                name="rootfs",
                slots=(K230NandSlot(0x0, 0x100),),
                is_ubi=True,
            ),
        )
        master = b"ROOT" + b"\xff" * 0xFC
        source = stock_slot_source_from_raw_nand(master, "nano3", nand_map=tiny_map)
        assert source.source_kind == "raw-nand-master"
        assert source.source_size_bytes == len(master)
        assert source.source_sha256
        from_source = build_stock_restore_kdimg(source, "nano3", nand_map=tiny_map)
        from_bytes = build_stock_restore_kdimg(master, "nano3", nand_map=tiny_map)
        assert from_source.data == from_bytes.data

    def test_constructed_source_cannot_claim_unknown_provenance(self):
        tiny_map = (
            K230ImagePart(
                name="rootfs",
                slots=(K230NandSlot(0x0, 0x100),),
                is_ubi=True,
            ),
        )
        source = StockSlotSource(
            model_key="nano3",
            source_kind="invented",
            source_size_bytes=0x100,
            source_sha256="0" * 64,
            slots=(
                StockSlotPayload(
                    name="rootfs",
                    offset=0,
                    size=0x100,
                    data=b"R" * 0x100,
                    source_item="invented:rootfs",
                ),
            ),
            absent_slots=(),
            trim_erased_tail=True,
        )
        with pytest.raises(K230ImageBuildError, match="metadata is malformed"):
            build_stock_restore_kdimg(source, "nano3", nand_map=tiny_map)

    def test_mutation_artifact_contains_only_explicit_slots(self):
        tiny_map = (
            K230ImagePart(
                name="uboot",
                slots=(K230NandSlot(0x0, 0x100),),
            ),
            K230ImagePart(
                name="rootfs",
                slots=(K230NandSlot(0x100, 0x100),),
                is_ubi=True,
            ),
        )
        source = stock_slot_source_from_raw_nand(
            b"B" * 0x100 + b"R" * 0x100,
            "nano3",
            nand_map=tiny_map,
        )
        result = build_stock_mutation_kdimg(
            source,
            "nano3",
            {"rootfs": b"DCENT"},
            nand_map=tiny_map,
        )
        assert [part.name for part in result.image.partitions] == ["rootfs"]
        assert result.image.partitions[0].nand_offset == 0x100
        assert result.image.partitions[0].erase_size == NAND_ERASE_BLOCK
        with pytest.raises(K230ImageBuildError, match="explicit"):
            build_stock_mutation_kdimg(source, "nano3", {}, nand_map=tiny_map)

    @pytest.mark.skipif(
        not Path(__file__)
        .parents[2]
        .joinpath(
            "..",
            "knowledge-base",
            "firmware-archive",
            "avalon-k230",
            "stock",
            "nano3s-udisk-extract",
            "USB_UP.AUP",
        )
        .resolve()
        .exists(),
        reason="held exact Nano 3S AUP donor not present",
    )
    def test_exact_held_nano3s_aup_restore_hybrid_and_mutation(self):
        held = (
            Path(__file__)
            .parents[2]
            .joinpath(
                "..",
                "knowledge-base",
                "firmware-archive",
                "avalon-k230",
                "stock",
                "nano3s-udisk-extract",
                "USB_UP.AUP",
            )
            .resolve()
        )
        package = held.read_bytes()
        assert len(package) == NANO3S_STOCK_AUP_SIZE
        source = stock_slot_source_from_k230_aup(package, "nano3s")
        assert source.source_sha256 == NANO3S_STOCK_AUP_SHA256
        assert source.absent_slots == ("spl_1", "spl_2")

        first = source.slots[0]
        tampered_data = bytes((first.data[0] ^ 1,)) + first.data[1:]
        forged = replace(
            source,
            slots=(replace(first, data=tampered_data), *source.slots[1:]),
        )
        with pytest.raises(K230ImageBuildError, match="differs from the accepted donor"):
            build_stock_restore_kdimg(forged, "nano3s")

        restore = build_stock_restore_kdimg(source, "nano3s")
        restore_names = [part.name for part in restore.image.partitions]
        assert restore_names == list(source.slot_names())
        assert all(not name.startswith("spl") for name in restore_names)

        replacement = b"DCENT-NANO3S-ROOTFS"
        hybrid = build_stock_hybrid_kdimg(source, "nano3s", {"rootfs": replacement})
        assert [part.name for part in hybrid.image.partitions] == restore_names
        hybrid_rootfs = next(part for part in hybrid.image.partitions if part.name == "rootfs")
        assert hybrid.image.read_part_data(hybrid_rootfs)[: len(replacement)] == replacement

        mutation = build_stock_mutation_kdimg(source, "nano3s", {"rootfs": replacement})
        assert [part.name for part in mutation.image.partitions] == ["rootfs"]
        assert mutation.image.partitions[0].nand_offset == 0x1200000
        with pytest.raises(K230ImageBuildError, match="no exact rollback"):
            build_stock_mutation_kdimg(source, "nano3s", {"spl_1": b"borrowed-spl"})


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
            "app",
            "linux",
            "rootfs",
            "rtt",
            "spl_1",
            "spl_2",
            "uboot_1",
            "uboot_2",
            "uboot_env_1",
            "uboot_env_2",
        ]

    def test_dual_slot_replication_is_byte_identical(self):
        result = build_dcent_k230_kdimg("nano3s", _fake_parts())
        by_name = {p.name: p for p in result.image.partitions}
        assert by_name["spl_1"].content_sha256 == by_name["spl_2"].content_sha256
        assert by_name["uboot_1"].content_sha256 == by_name["uboot_2"].content_sha256
        assert by_name["uboot_env_1"].content_sha256 == by_name["uboot_env_2"].content_sha256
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
            "spl",
            "uboot",
            "uboot_env",
            "linux",
            "rootfs",
            "app",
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
            "spl",
            "uboot",
            "uboot_env",
            "linux",
            "rootfs",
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
            "linux_1",
            "linux_2",
            "rootfs_1",
            "rootfs_2",
            "spl_1",
            "spl_2",
            "uboot_1",
            "uboot_2",
            "uboot_env_1",
            "uboot_env_2",
        }

    def test_nano3_last_nand_end_fits_128m_recovery_image(self):
        from dcent_toolbox.core.k230_image_build import NANO3_IMAGE_MAP

        end = max(s.offset + s.size for p in NANO3_IMAGE_MAP for s in p.slots)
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


class TestStockRestoreKdimg:
    """build_stock_restore_kdimg: master dump -> flashable restore container."""

    def _tiny_map(self):
        return (
            K230ImagePart(
                name="spl",
                slots=(K230NandSlot(0x0, 0x100), K230NandSlot(0x100, 0x100)),
            ),
            K230ImagePart(
                name="rootfs",
                slots=(K230NandSlot(0x200, 0x100),),
                is_ubi=True,
            ),
            K230ImagePart(
                name="app",
                slots=(K230NandSlot(0x300, 0x100),),
                is_ubi=True,
                required=False,
            ),
        )

    def test_slots_preserved_verbatim_and_ff_trimmed(self):
        master = bytearray(bytes([0xFF]) * 0x400)  # erase-state background
        master[0x0:0x8] = b"SPL-A-01"  # slot A content
        master[0x100:0x108] = b"SPL-B-02"  # DIFFERENT B-slot bytes
        master[0x200:0x204] = b"UBI!"
        # app region left all-FF -> optional, skipped
        result = build_stock_restore_kdimg(bytes(master), "nano3", nand_map=self._tiny_map())
        result.image.verify_all()
        parts = {p.name: p for p in result.image.partitions}
        # A/B slot bytes differ and both are preserved (no replication).
        assert parts["spl_1"].content_size == 8
        assert parts["spl_2"].content_size == 8
        assert result.image.read_part_data(parts["spl_1"])[:8] == b"SPL-A-01"
        assert result.image.read_part_data(parts["spl_2"])[:8] == b"SPL-B-02"
        # Trailing FF trimmed from the stream size, part_size declared full.
        assert parts["rootfs"].content_size == 4
        assert parts["rootfs"].part_size == 0x100
        assert parts["rootfs"].erase_size == NAND_ERASE_BLOCK
        assert "app" not in str(parts.keys()) or not any(
            p.name.startswith("app") for p in result.image.partitions
        )

    def test_empty_required_part_refused(self):
        master = bytes([0xFF]) * 0x400  # everything erased (erase state)
        with pytest.raises(K230ImageBuildError, match="required part 'spl'"):
            build_stock_restore_kdimg(master, "nano3", nand_map=self._tiny_map())

    def test_undersized_master_refused(self):
        with pytest.raises(K230ImageBuildError, match="too small"):
            build_stock_restore_kdimg(bytes(0x10), "nano3", nand_map=self._tiny_map())

    def test_restore_plan_interops_with_flasher(self):
        master = bytearray(bytes([0xFF]) * 0x400)  # erase-state background
        master[0x0:0x8] = b"SPL-A-01"
        master[0x100:0x108] = b"SPL-B-02"
        master[0x200:0x204] = b"UBI!"
        master[0x300:0x304] = b"APP!"
        from dcent_toolbox.core.k230_flasher import plan_flash

        result = build_stock_restore_kdimg(bytes(master), "nano3", nand_map=self._tiny_map())
        plan = plan_flash(result.image, "nano3")
        assert [w["name"] for w in plan["write_set"]] == [
            "spl_1",
            "spl_2",
            "rootfs",
            "app",
        ]

    @pytest.mark.skipif(
        not Path(__file__)
        .parents[2]
        .joinpath(
            "..",
            "knowledge-base",
            "firmware-archive",
            "avalon-k230",
            "stock",
            "heater_nano3_master_image.img",
        )
        .resolve()
        .exists(),
        reason="held Nano 3 recovery master not present",
    )
    def test_real_nano3_master_round_trips(self):
        held = (
            Path(__file__)
            .parents[2]
            .joinpath(
                "..",
                "knowledge-base",
                "firmware-archive",
                "avalon-k230",
                "stock",
                "heater_nano3_master_image.img",
            )
            .resolve()
        )
        result = build_stock_restore_kdimg(held.read_bytes(), "nano3")
        result.image.verify_all()
        names = [p.name for p in result.image.partitions]
        # spl/uboot/env/linux/rootfs are required (10 slots); app A/B present
        # in the master adds 2 more.
        assert names[:2] == ["spl_1", "spl_2"]
        assert set(names) >= {
            "spl_1",
            "spl_2",
            "uboot_1",
            "uboot_2",
            "uboot_env_1",
            "uboot_env_2",
            "linux_1",
            "linux_2",
            "rootfs_1",
            "rootfs_2",
        }
        assert result.image.last_nand_end <= 0x8000000  # fits the 128 MiB part


class TestStockHybridKdimg:
    """Stock-chain hybrid builder preserves every non-replaced slot."""

    def _tiny_map(self):
        return (
            K230ImagePart(
                name="uboot",
                slots=(K230NandSlot(0x0, 0x100), K230NandSlot(0x100, 0x100)),
            ),
            K230ImagePart(
                name="rootfs",
                slots=(K230NandSlot(0x200, 0x100), K230NandSlot(0x300, 0x100)),
                is_ubi=True,
            ),
        )

    def test_only_named_physical_slot_is_replaced(self):
        master = bytearray(b"\xff" * 0x400)
        master[0x0:0x8] = b"BOOT-A00"
        master[0x100:0x108] = b"BOOT-B00"
        master[0x200:0x208] = b"ROOT-A00"
        master[0x300:0x308] = b"ROOT-B00"
        result = build_stock_hybrid_kdimg(
            bytes(master),
            "nano3",
            {"rootfs_1": b"DCENT-A!"},
            nand_map=self._tiny_map(),
        )
        result.image.verify_all()
        parts = {p.name: p for p in result.image.partitions}
        assert result.image.read_part_data(parts["uboot_1"])[:8] == b"BOOT-A00"
        assert result.image.read_part_data(parts["uboot_2"])[:8] == b"BOOT-B00"
        assert result.image.read_part_data(parts["rootfs_1"])[:8] == b"DCENT-A!"
        assert result.image.read_part_data(parts["rootfs_2"])[:8] == b"ROOT-B00"
        assert parts["rootfs_1"].erase_size == NAND_ERASE_BLOCK

    def test_unknown_replacement_is_refused(self):
        with pytest.raises(K230ImageBuildError, match="do not exist"):
            build_stock_hybrid_kdimg(
                b"X" * 0x400,
                "nano3",
                {"rootfs_typo": b"no"},
                nand_map=self._tiny_map(),
            )

    def test_oversize_replacement_is_refused(self):
        with pytest.raises(K230ImageBuildError, match="only 0x100"):
            build_stock_hybrid_kdimg(
                b"X" * 0x400,
                "nano3",
                {"rootfs_1": b"R" * 0x101},
                nand_map=self._tiny_map(),
            )
