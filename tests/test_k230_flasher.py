# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the K230 flash orchestrator (core/k230_flasher.py).

End-to-end against :class:`KBurnMockDevice` (no hardware, no libusb): the
full flash sequence, the capacity gate, the data-partition fallback, the
pure dry-run plan, and the BROM loader dance via injected re-enumeration.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.k230_flasher import (
    K230FlashError,
    ensure_loader_mode,
    flash_image,
    plan_flash,
)
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
from dcent_toolbox.transport.k230_kburn import (
    DEV_UBOOT,
    K230Kburn,
    KBurnMockDevice,
)


def _image_bytes(capacity_safe: bool = True):
    """A two-UBI + data-partition container that fits the mock's 256 MiB."""
    parts = [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT" * 512,
            nand_offset=0x00100000,
            part_size=0x00400000,
            erase_size=0x00400000,
        ),
        KdimgPartSpec(
            name="rootfs_ubi",
            data=b"ROOT" * 2048,
            nand_offset=0x00800000,
            part_size=0x04000000,
            erase_size=0x04000000,
        ),
        KdimgPartSpec(
            name="data_ubi",
            data=b"",
            nand_offset=0x0C800000,
            part_size=0x03800000,
            erase_size=0x03800000,
        ),
    ]
    if not capacity_safe:
        # Extend far past the mock's 256 MiB capacity.
        parts.append(
            KdimgPartSpec(
                name="too_far",
                data=b"X",
                nand_offset=0x20000000,
                part_size=0x01000000,
            )
        )
    return build_kdimg(parts).data


def _open_loader_mode(**kwargs):
    dev = KBurnMockDevice(mode="loader", **kwargs)
    tp = K230Kburn(dev=dev)
    tp.open()
    return tp, dev


def test_full_flash_sequence_against_mock():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode()
    img = parse_kdimg(_image_bytes())
    stages = []
    result = flash_image(tp, img, "nano3s", on_stage=stages.append)

    assert stages == ["probe", "capacity-gate", "erase", "write", "reboot"]
    assert result.stages == stages
    assert result.rebooted
    assert result.partitions_written == ["boot_ubi", "rootfs_ubi"]
    assert result.bytes_written == 0x00400000 + 0x04000000  # padded sizes
    assert result.capacity == 256 * 1024 * 1024

    # Erases = full spans of every UBI partition, in NAND order. data_ubi is
    # present in the image, so no fallback erase appears.
    assert dev.erases == [
        (0x00100000, 0x00400000),
        (0x00800000, 0x04000000),
        (0x0C800000, 0x03800000),
    ]

    # Writes landed at the declared offsets with the FF-padded payloads.
    written = dict(dev.nand_writes)
    assert set(written) == {0x00100000, 0x00800000}
    assert len(written[0x00100000]) == 0x00400000
    assert written[0x00100000][: 2048] == b"BOOT" * 512
    assert set(written[0x00100000][2048:]) == {0xFF}

    # REBOOT was the final frame on the wire.
    assert dev.written_frames[-1][0] == 0x01
    assert dev.reboot_mark == 0x52626F74


def test_data_partition_fallback_erase_when_uncovered():
    parts = [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT" * 8,
            nand_offset=0x00100000,
            part_size=0x00400000,
            erase_size=0x00400000,
        ),
    ]
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(build_kdimg(parts).data)
    tp, dev = _open_loader_mode()
    flash_image(tp, img, "nano3s")
    # No data_ubi partition in the image -> fallback erase of the data region.
    assert dev.erases == [
        (0x00100000, 0x00400000),
        (0x0C800000, 0x03800000),
    ]


def test_capacity_gate_refuses_oversized_image():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes(capacity_safe=False))
    tp, dev = _open_loader_mode()
    with pytest.raises(K230FlashError, match="refusing"):
        flash_image(tp, img, "nano3s")
    # The gate tripped BEFORE any erase or write touched the device.
    assert dev.erases == []
    assert dev.nand_writes == []


def test_zero_capacity_refused():
    tp, dev = _open_loader_mode(capacity=0)
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="zero capacity"):
        flash_image(tp, img, "nano3s")
    assert dev.erases == []


def test_plan_is_pure_and_reports_both_sets():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    plan = plan_flash(img, "avalonq")
    assert plan["model_display"] == "Avalon Q"
    assert plan["partition_count"] == 3
    assert [e["offset"] for e in plan["erase_set"]] == [
        "0x00100000", "0x00800000", "0x0C800000"
    ]
    assert [w["name"] for w in plan["write_set"]] == ["boot_ubi", "rootfs_ubi"]
    assert plan["bytes_to_stream"] == 0x00400000 + 0x04000000
    assert plan["capacity_required"] == 0x0C800000 + 0x03800000
    assert plan["stages"] == ["probe", "capacity-gate", "erase", "write", "reboot"]


def test_plan_rejects_unknown_model():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="unknown K230 model"):
        plan_flash(img, "s9")


def test_progress_callback_receives_streamed_bytes_per_partition():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    tp, _dev = _open_loader_mode()
    events = []
    flash_image(
        tp, img, "nano3s", on_progress=lambda sent, total, name: events.append((name, sent, total))
    )
    by_name = {}
    for name, sent, total in events:
        by_name.setdefault(name, []).append((sent, total))
    assert by_name["boot_ubi"][-1] == (0x00400000, 0x00400000)
    assert by_name["rootfs_ubi"][-1] == (0x04000000, 0x04000000)


def test_ensure_loader_mode_passthrough_when_already_loader():
    tp, _ = _open_loader_mode()
    out, uploaded = ensure_loader_mode(tp, b"loader-bytes", reenum=lambda: (_ for _ in ()).throw(AssertionError))
    assert out is tp
    assert uploaded is False


def test_ensure_loader_mode_brom_dance_uses_fresh_transport():
    brom_dev = KBurnMockDevice(mode="brom")
    brom_tp = K230Kburn(dev=brom_dev)
    brom_tp.open()

    loader_dev = KBurnMockDevice(mode="loader")
    loader_tp = K230Kburn(dev=loader_dev)
    loader_tp.open()

    def reenum():
        # The BROM handle must have been used for the upload first.
        assert brom_dev.set_data_address_value == 0x80360000
        assert brom_dev.prog_start_value == 0x80360000
        # Loader streamed in 1000-byte pages.
        assert brom_dev.raw_writes and all(len(w) <= 1000 for w in brom_dev.raw_writes)
        return loader_tp

    out, uploaded = ensure_loader_mode(brom_tp, b"L" * 2500, reenum=reenum)
    assert uploaded is True
    assert out is loader_tp
    assert out.detect_mode() == DEV_UBOOT


def test_ensure_loader_mode_rejects_invalid_mode():
    dev = KBurnMockDevice(mode="invalid")
    tp = K230Kburn(dev=dev)
    tp.open()
    with pytest.raises(K230FlashError, match="not a K230"):
        ensure_loader_mode(tp, b"", reenum=lambda: None)
