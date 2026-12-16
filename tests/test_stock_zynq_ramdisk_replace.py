"""Era-A ramdisk-replace route tests (the corrected N2-GATE law)."""

from __future__ import annotations

import gzip
import hashlib

import pytest

from dcent_toolbox.core.stock_zynq_ramdisk_replace import (
    MTD1_WINDOW_BYTES,
    EraARamdiskReplaceError,
    build_uimage_ramdisk_wrapper,
    plan_ramdisk_replace,
    rehearse_ramdisk_replace,
    restore_plan,
    verify_uimage_wrapper,
)


def _ramdisk() -> bytes:
    return gzip.compress(b"mock-cpio-rootfs-contents" * 64)


def _stock_window(image: bytes) -> bytearray:
    window = bytearray(MTD1_WINDOW_BYTES)
    window[: len(image)] = image
    return window


def test_wrapper_is_the_64_byte_legacy_uimage_and_verifies():
    image = build_uimage_ramdisk_wrapper(_ramdisk())
    assert image[:4] == b"\x27\x05\x19\x56"
    assert len(image) == 64 + len(_ramdisk())
    verified = verify_uimage_wrapper(image)
    assert verified["verified"] is True
    assert verified["size"] == len(_ramdisk())
    assert verified["load_address"] == 0x2800000


def test_tampered_payload_fails_the_stock_checks():
    image = bytearray(build_uimage_ramdisk_wrapper(_ramdisk()))
    image[-1] ^= 0xFF
    with pytest.raises(EraARamdiskReplaceError, match="data CRC"):
        verify_uimage_wrapper(bytes(image))


def test_tampered_header_fails_the_header_crc():
    image = bytearray(build_uimage_ramdisk_wrapper(_ramdisk()))
    image[8] ^= 0x01  # timestamp byte — header CRC must catch it
    with pytest.raises(EraARamdiskReplaceError, match="header CRC"):
        verify_uimage_wrapper(bytes(image))


def test_non_gzip_payload_refused():
    with pytest.raises(EraARamdiskReplaceError, match="gzip"):
        build_uimage_ramdisk_wrapper(b"not gzip")


def test_unknown_target_refuses():
    with pytest.raises(EraARamdiskReplaceError, match="unknown era-A"):
        plan_ramdisk_replace("am3-s21", _ramdisk())


def test_plan_is_denied_and_names_the_corrected_law():
    image = build_uimage_ramdisk_wrapper(_ramdisk())
    plan = plan_ramdisk_replace("am2-s19jpro", _ramdisk(),
                                existing_mtd1=bytes(_stock_window(image)))
    assert plan.manifest["authorizes_execution"] is False
    assert "corrected N2-GATE law" in plan.manifest["route_law"]
    assert plan.manifest["never_write"] == ["mtd0", "mtd3"]
    assert plan.manifest["mtd1_load_address"] == "0x02800000"
    # Backup-before-write ordering is load-bearing.
    kinds = [s.kind for s in plan.steps]
    assert kinds.index("verify_sha256") < kinds.index("backup") < kinds.index("write") < kinds.index("readback")


def test_restore_requires_a_capture():
    plan = plan_ramdisk_replace("am2-s19", _ramdisk())
    with pytest.raises(EraARamdiskReplaceError, match="backup-first"):
        restore_plan(plan)


def test_rehearsal_proves_write_readback_and_restore():
    image = build_uimage_ramdisk_wrapper(_ramdisk())
    window = _stock_window(image)
    plan = plan_ramdisk_replace("am2-s19j", _ramdisk(), existing_mtd1=bytes(window))
    result = rehearse_ramdisk_replace(plan, bytearray(window), image)
    assert result["install_completed"] is True
    assert result["restore_completed"] is True
    assert result["span_discipline_held"] is True
    assert result["authorizes_execution"] is False


def test_rehearsal_corrupt_write_trips_the_wrapper_checks():
    image = build_uimage_ramdisk_wrapper(_ramdisk())
    window = _stock_window(image)
    plan = plan_ramdisk_replace("am2-s19", _ramdisk(), existing_mtd1=bytes(window))
    result = rehearse_ramdisk_replace(plan, bytearray(window), image, corrupt_write=True)
    assert result["install_completed"] is False
    assert result["guards_tripped_as_intended"] is True


def test_rehearsal_device_must_carry_the_planning_capture():
    image = build_uimage_ramdisk_wrapper(_ramdisk())
    window = _stock_window(image)
    plan = plan_ramdisk_replace("am2-s19", _ramdisk(), existing_mtd1=bytes(window))
    other = bytearray(MTD1_WINDOW_BYTES)
    other[: len(b"someone else's bootloader window")] = b"someone else's bootloader window"
    with pytest.raises(EraARamdiskReplaceError, match="planning existing-mtd1"):
        rehearse_ramdisk_replace(plan, other, image)
