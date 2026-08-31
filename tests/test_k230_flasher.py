# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the K230 flash orchestrator (core/k230_flasher.py).

End-to-end against :class:`KBurnMockDevice` (no hardware, no libusb): the
full flash sequence, the capacity gate, preserve-by-default data policy, the
explicit data-erase opt-in, pure plans, and the BROM loader dance.
"""

from __future__ import annotations

import hashlib
import struct

import pytest

from dcent_toolbox.core import k230_fingerprint as fp
from dcent_toolbox.core import k230_flasher as flasher_module
from dcent_toolbox.core.k230_flasher import (
    K230FlashError,
    ensure_loader_mode,
    flash_image,
    plan_flash,
)
from dcent_toolbox.core.kdimg import KdimgError, KdimgPartSpec, build_kdimg
from dcent_toolbox.transport.k230_kburn import (
    CMD_ERASE_LBA,
    CMD_READ_LBA,
    CMD_WRITE_LBA,
    DEV_UBOOT,
    K230Kburn,
    KBurnMockDevice,
)


_REAL_FINGERPRINT_DEVICE = flasher_module.fingerprint_device


@pytest.fixture(autouse=True)
def _accepted_model_fingerprint(monkeypatch):
    """Keep legacy flash tests focused while preserving the new core gate."""

    def accepted(transport, model):
        transport.probe()
        info = transport.get_info()
        return fp.K230FingerprintResult(
            model=model,
            display_name=model,
            profile_revision="test-profile",
            verdict="accepted_stock_revision",
            accepted_revision="test-stock",
            fingerprint_sha256="a" * 64,
            capacity=info.capacity,
            block_size=info.block_size,
            erase_size=info.erase_size,
            media_type=info.media_type,
            bytes_read=0,
            windows=(),
        )

    monkeypatch.setattr(flasher_module, "fingerprint_device", accepted)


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


def _nano3_rootfs_pair_bytes():
    return build_kdimg(
        [
            KdimgPartSpec(
                name="rootfs_1",
                data=b"ACTIVE-A" * 32,
                nand_offset=0x01400000,
                part_size=0x01800000,
                erase_size=0x00020000,
            ),
            KdimgPartSpec(
                name="rootfs_2",
                data=b"RECOVERY-B" * 32,
                nand_offset=0x02C00000,
                part_size=0x01800000,
                erase_size=0x00020000,
            ),
        ],
        chip_info="k230",
        board_info="DCENT_OS Nano 3 rootfs update",
    ).data


def _destructive_and_read_operations(dev):
    operations = []
    for cmd, _result, _size, payload in dev.written_frames:
        if cmd in {CMD_ERASE_LBA, CMD_READ_LBA}:
            offset, _length = struct.unpack("<QQ", payload)
            operations.append((cmd, offset))
        elif cmd == CMD_WRITE_LBA:
            offset, _length, _length2, _flags = struct.unpack("<QQQQ", payload)
            operations.append((cmd, offset))
    return operations


def test_flash_requires_explicit_attested_loader_before_device_io():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode()
    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="attested loader"):
        flash_image(tp, img, "nano3s")
    assert dev.nand_reads == []
    assert dev.erases == []
    assert dev.nand_writes == []


def test_payload_hash_failure_is_detected_before_fingerprint_or_erase():
    from dcent_toolbox.core.kdimg import parse_kdimg

    blob = bytearray(_image_bytes())
    blob[-1] ^= 0x01
    img = parse_kdimg(bytes(blob))
    tp, dev = _open_loader_mode()
    with pytest.raises(KdimgError, match="SHA-256 mismatch"):
        flash_image(tp, img, "nano3s", loader_attested=True)
    assert dev.written_frames == []
    assert dev.nand_reads == []
    assert dev.erases == []
    assert dev.nand_writes == []


def test_unknown_fingerprint_refuses_before_erase(monkeypatch):
    from dcent_toolbox.core.kdimg import parse_kdimg

    def unknown(_transport, model):
        return fp.K230FingerprintResult(
            model=model,
            display_name="Avalon Nano 3S",
            profile_revision="test-profile",
            verdict="unknown_nand_fingerprint",
            accepted_revision=None,
            fingerprint_sha256="b" * 64,
            capacity=0x10000000,
            block_size=0x800,
            erase_size=0x20000,
            media_type=1,
            bytes_read=0x3000,
            windows=(),
        )

    monkeypatch.setattr(flasher_module, "fingerprint_device", unknown)
    tp, dev = _open_loader_mode()
    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="unknown Avalon Nano 3S NAND fingerprint"):
        flash_image(tp, img, "nano3s", loader_attested=True)
    assert dev.erases == []
    assert dev.nand_writes == []
    assert dev.reboot_mark is None


def test_real_fingerprint_reads_precede_first_erase(monkeypatch):
    from dcent_toolbox.core.kdimg import parse_kdimg

    profile = fp.K230_FINGERPRINT_PROFILES["nano3s"]
    ff_sha256 = hashlib.sha256(b"\xff" * 0x1000).hexdigest()
    revision = fp.K230FingerprintRevision(
        key="mock-stock",
        donor_sha256="c" * 64,
        donor_description="sparse mock NAND",
        window_sha256=tuple((window.name, ff_sha256) for window in profile.windows),
    )
    monkeypatch.setitem(
        fp.K230_FINGERPRINT_PROFILES,
        "nano3s",
        fp.K230FingerprintProfile(
            model=profile.model,
            display_name=profile.display_name,
            profile_revision="mock-profile",
            capacity=profile.capacity,
            block_sizes=profile.block_sizes,
            erase_sizes=profile.erase_sizes,
            windows=profile.windows,
            accepted_revisions=(revision,),
        ),
    )
    monkeypatch.setattr(flasher_module, "fingerprint_device", _REAL_FINGERPRINT_DEVICE)
    tp, dev = _open_loader_mode()
    img = parse_kdimg(_image_bytes())
    result = flash_image(tp, img, "nano3s", loader_attested=True)
    commands = [frame[0] for frame in dev.written_frames]
    assert dev.nand_reads == [(window.offset, window.size) for window in profile.windows]
    assert commands.index(CMD_READ_LBA) < commands.index(CMD_ERASE_LBA)
    assert result.fingerprint_revision == "mock-stock"
    assert result.fingerprint_bytes_read == 0x3000


def test_full_flash_sequence_against_mock():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode()
    img = parse_kdimg(_image_bytes())
    stages = []
    result = flash_image(
        tp, img, "nano3s", on_stage=stages.append, loader_attested=True
    )

    assert stages == ["model-fingerprint", "capacity-gate", "erase", "write", "reboot"]
    assert result.stages == stages
    assert result.rebooted
    assert result.partitions_written == ["boot_ubi", "rootfs_ubi"]
    assert result.bytes_written == 0x00400000 + 0x04000000  # padded sizes
    assert result.capacity == 256 * 1024 * 1024

    # Persistent data is preserved by default even when the image carries an
    # erase-marked data_ubi partition.
    assert dev.erases == [
        (0x00100000, 0x00400000),
        (0x00800000, 0x04000000),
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


def test_nano3_rootfs_executor_verifies_recovery_before_disturbing_active():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode(in_chunk=0x8000, capacity=0x08000000)
    img = parse_kdimg(_nano3_rootfs_pair_bytes())
    stages = []
    boundary_fingerprints = []
    result = flash_image(
        tp,
        img,
        "nano3",
        on_stage=stages.append,
        before_erase=boundary_fingerprints.append,
        loader_attested=True,
    )

    assert stages == [
        "model-fingerprint",
        "capacity-gate",
        "recovery-slot",
        "active-slot",
        "reboot",
    ]
    assert result.partitions_written == ["rootfs_2", "rootfs_1"]
    assert result.partitions_verified == ["rootfs_2", "rootfs_1"]
    assert result.erases == [
        (0x02C00000, 0x01800000),
        (0x01400000, 0x01800000),
    ]
    assert result.bytes_read_back == 2 * 0x01800000
    assert len(boundary_fingerprints) == 1
    assert boundary_fingerprints[0].model == "nano3"

    operations = _destructive_and_read_operations(dev)
    first_active = next(
        index
        for index, operation in enumerate(operations)
        if operation == (CMD_ERASE_LBA, 0x01400000)
    )
    before_active = operations[:first_active]
    assert before_active[0:2] == [
        (CMD_ERASE_LBA, 0x02C00000),
        (CMD_WRITE_LBA, 0x02C00000),
    ]
    assert len(before_active[2:]) == 0x01800000 // (256 * 1024)
    assert before_active[2:] == [
        (CMD_READ_LBA, 0x02C00000 + index * 0x40000)
        for index in range(0x01800000 // 0x40000)
    ]
    assert operations[first_active : first_active + 2] == [
        (CMD_ERASE_LBA, 0x01400000),
        (CMD_WRITE_LBA, 0x01400000),
    ]
    assert all(size <= 256 * 1024 for _offset, size in dev.nand_reads)
    assert dev.reboot_mark == 0x52626F74


def test_nano3_rootfs_before_erase_failure_causes_zero_mutations():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode(capacity=0x08000000)
    calls = []

    def refuse_at_boundary(_fingerprint):
        calls.append("before-erase")
        raise K230FlashError("destructive admission expired")

    with pytest.raises(K230FlashError, match="destructive admission expired"):
        flash_image(
            tp,
            parse_kdimg(_nano3_rootfs_pair_bytes()),
            "nano3",
            before_erase=refuse_at_boundary,
            loader_attested=True,
        )

    assert calls == ["before-erase"]
    assert dev.erases == []
    assert dev.nand_writes == []
    assert dev.reboot_mark is None


def test_generic_before_erase_failure_causes_zero_mutations():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode()
    calls = []

    def refuse_at_boundary(_fingerprint):
        calls.append("before-erase")
        raise K230FlashError("rollback artifact changed")

    with pytest.raises(K230FlashError, match="rollback artifact changed"):
        flash_image(
            tp,
            parse_kdimg(_image_bytes()),
            "nano3s",
            before_erase=refuse_at_boundary,
            loader_attested=True,
        )

    assert calls == ["before-erase"]
    assert dev.erases == []
    assert dev.nand_writes == []
    assert dev.reboot_mark is None


def test_before_erase_callback_runs_once_across_multiple_erase_spans():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode()
    calls = []
    flash_image(
        tp,
        parse_kdimg(_image_bytes()),
        "nano3s",
        before_erase=lambda fingerprint: calls.append(fingerprint),
        loader_attested=True,
    )

    assert len(calls) == 1
    assert calls[0].fingerprint_sha256 == "a" * 64
    assert calls[0].profile_revision == "test-profile"
    assert len(dev.erases) == 2


def test_before_erase_callback_receives_exact_core_fingerprint_object(monkeypatch):
    from dcent_toolbox.core.kdimg import parse_kdimg

    fingerprint = fp.K230FingerprintResult(
        model="nano3s",
        display_name="Avalon Nano 3S",
        profile_revision="test-profile",
        verdict="accepted_stock_revision",
        accepted_revision="test-stock",
        fingerprint_sha256="e" * 64,
        capacity=0x10000000,
        block_size=0x800,
        erase_size=0x20000,
        media_type=1,
        bytes_read=0x3000,
        windows=(),
    )
    monkeypatch.setattr(flasher_module, "fingerprint_device", lambda *_args: fingerprint)
    tp, _dev = _open_loader_mode()
    observed = []

    flash_image(
        tp,
        parse_kdimg(_image_bytes()),
        "nano3s",
        before_erase=observed.append,
        loader_attested=True,
    )

    assert len(observed) == 1
    assert observed[0] is fingerprint


def test_before_erase_failure_also_blocks_legacy_write_only_image():
    from dcent_toolbox.core.kdimg import parse_kdimg

    image = parse_kdimg(
        build_kdimg(
            [
                KdimgPartSpec(
                    name="uboot_1",
                    data=b"UBOOT",
                    nand_offset=0x00100000,
                    part_size=0x00100000,
                    erase_size=0,
                )
            ]
        ).data
    )
    tp, dev = _open_loader_mode()

    with pytest.raises(K230FlashError, match="authorization expired"):
        flash_image(
            tp,
            image,
            "nano3s",
            before_erase=lambda _fingerprint: (_ for _ in ()).throw(
                K230FlashError("authorization expired")
            ),
            loader_attested=True,
        )

    assert dev.erases == []
    assert dev.nand_writes == []
    assert dev.reboot_mark is None


def test_before_erase_runs_once_for_successful_legacy_write_only_image():
    from dcent_toolbox.core.kdimg import parse_kdimg

    image = parse_kdimg(
        build_kdimg(
            [
                KdimgPartSpec(
                    name="uboot_1",
                    data=b"UBOOT",
                    nand_offset=0x00100000,
                    part_size=0x00100000,
                    erase_size=0,
                )
            ]
        ).data
    )
    tp, dev = _open_loader_mode()
    observed = []

    flash_image(
        tp,
        image,
        "nano3s",
        before_erase=observed.append,
        loader_attested=True,
    )

    assert len(observed) == 1
    assert observed[0].model == "nano3s"
    assert dev.erases == []
    assert [offset for offset, _payload in dev.nand_writes] == [0x00100000]


def test_nano3_core_flash_requires_explicit_executor_boundary_callback():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode(capacity=0x08000000)
    img = parse_kdimg(_nano3_rootfs_pair_bytes())

    with pytest.raises(K230FlashError, match="not production authority"):
        flash_image(tp, img, "nano3", loader_attested=True)

    assert dev.nand_reads == []
    assert dev.erases == []
    assert dev.nand_writes == []


def test_nano3_rootfs_readback_mismatch_aborts_before_active_disturbance():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode(in_chunk=0x8000, capacity=0x08000000)
    original_read_lba = tp.read_lba

    def corrupt_recovery(offset, size, on_chunk=None):
        observed = original_read_lba(offset, size, on_chunk=on_chunk)
        if offset == 0x02C00000:
            return bytes([observed[0] ^ 1]) + observed[1:]
        return observed

    tp.read_lba = corrupt_recovery
    img = parse_kdimg(_nano3_rootfs_pair_bytes())
    with pytest.raises(K230FlashError, match="read-back mismatch.*rootfs_2"):
        flash_image(
            tp,
            img,
            "nano3",
            before_erase=lambda _fingerprint: None,
            loader_attested=True,
        )

    assert dev.erases == [(0x02C00000, 0x01800000)]
    assert [offset for offset, _payload in dev.nand_writes] == [0x02C00000]
    assert not any(offset == 0x01400000 for offset, _size in dev.erases)
    assert dev.reboot_mark is None


def test_nano3_rootfs_missing_readback_refuses_before_any_mutation():
    from dcent_toolbox.core.kdimg import parse_kdimg

    tp, dev = _open_loader_mode(capacity=0x08000000)
    tp.read_lba = None
    img = parse_kdimg(_nano3_rootfs_pair_bytes())
    with pytest.raises(K230FlashError, match="requires bounded READ_LBA"):
        flash_image(
            tp,
            img,
            "nano3",
            before_erase=lambda _fingerprint: None,
            loader_attested=True,
        )

    assert dev.erases == []
    assert dev.nand_writes == []
    assert dev.reboot_mark is None


def test_nano3_rootfs_plan_is_recovery_first_and_pure():
    from dcent_toolbox.core.kdimg import parse_kdimg

    plan = plan_flash(parse_kdimg(_nano3_rootfs_pair_bytes()), "nano3")
    assert plan["execution"] == {
        "profile": "nano3-rootfs-recovery-first-r1",
        "model": "nano3",
        "destructive_order": "per-slot-recovery-then-active",
        "write_order": ["rootfs_2", "rootfs_1"],
        "readback": {
            "required": True,
            "comparison": "byte-exact-full-padded-slot",
            "maximum_request_bytes": 256 * 1024,
        },
        "active_slot_disturbance_gate": (
            "rootfs_2-byte-exact-readback-complete"
        ),
        "selector_commit": "none",
        "automatic_fallback_proven": False,
        "live_power_loss_atomicity_proven": False,
    }
    assert plan["stages"] == [
        "model-fingerprint",
        "capacity-gate",
        "recovery-slot",
        "active-slot",
        "reboot",
    ]


def test_data_partition_fallback_requires_explicit_opt_in():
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
    flash_image(tp, img, "nano3s", erase_data=True, loader_attested=True)
    # Explicit opt-in and no data_ubi partition -> model-scoped fallback erase.
    assert dev.erases == [
        (0x00100000, 0x00400000),
        (0x0C800000, 0x03800000),
    ]


def test_data_partition_fallback_is_model_scoped():
    """Nano 3 data geometry (128 MiB part) differs from the 3S constants."""
    parts = [
        KdimgPartSpec(
            name="rootfs_ubi",
            data=b"ROOT" * 8,
            nand_offset=0x01400000,
            part_size=0x01800000,
            erase_size=0x01800000,
        ),
    ]
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(build_kdimg(parts).data)
    # Plan (pure) reflects the Nano 3 tail erase, not the 3S offsets.
    plan = plan_flash(img, "nano3", erase_data=True)
    assert plan["erase_set"] == [
        {"offset": "0x01400000", "size": 0x01800000},
        {"offset": "0x06400000", "size": 0x8000000 - 0x06400000},
    ]
    # And the erase stays inside the device: the mock models 256 MiB here,
    # the assertion is on the erase list, not capacity.
    tp, dev = _open_loader_mode()
    flash_image(
        tp,
        img,
        "nano3",
        before_erase=lambda _fingerprint: None,
        erase_data=True,
        loader_attested=True,
    )
    assert dev.erases == [
        (0x01400000, 0x01800000),
        (0x06400000, 0x8000000 - 0x06400000),
    ]


def test_erase_marker_expands_to_full_partition_span():
    """A one-block vendor marker must not become a one-block erase."""
    parts = [
        KdimgPartSpec(
            name="rootfs_1",
            data=b"UBI!" * 8,
            nand_offset=0x01400000,
            part_size=0x01800000,
            erase_size=0x00020000,
        ),
    ]
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(build_kdimg(parts).data)
    plan = plan_flash(img, "nano3")
    assert plan["erase_set"] == [
        {"offset": "0x01400000", "size": 0x01800000},
    ]
    tp, dev = _open_loader_mode()
    flash_image(
        tp,
        img,
        "nano3",
        before_erase=lambda _fingerprint: None,
        loader_attested=True,
    )
    assert dev.erases == [(0x01400000, 0x01800000)]


def test_legacy_safe_no_fallback_keyword_remains_non_destructive():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    plan = plan_flash(img, "nano3s", include_data_fallback=False)
    assert plan["persistent_data"] == "preserved"
    assert [e["offset"] for e in plan["erase_set"]] == [
        "0x00100000",
        "0x00800000",
    ]


def test_legacy_destructive_keyword_is_refused():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="explicit erase_data=True"):
        plan_flash(img, "nano3s", include_data_fallback=True)


def test_data_policy_fails_closed_for_unevidenced_model():
    """mini3/avalonq have no evidenced data row: refuse instead of guessing."""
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
    with pytest.raises(K230FlashError, match="data-partition geometry"):
        plan_flash(img, "mini3")


def test_explicit_data_erase_fails_closed_even_if_unknown_image_names_data():
    """An image layout cannot substitute for reviewed per-model geometry."""
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="data-partition geometry"):
        plan_flash(img, "avalonq", erase_data=True)


def test_default_skips_data_partition_erase_and_write():
    from dcent_toolbox.core.kdimg import parse_kdimg

    parts = [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT",
            nand_offset=0x00100000,
            part_size=0x00020000,
            erase_size=0x00020000,
        ),
        KdimgPartSpec(
            name="data_ubi",
            data=b"WIFI=secret",
            nand_offset=0x0C800000,
            part_size=0x00020000,
            erase_size=0x00020000,
        ),
    ]
    img = parse_kdimg(build_kdimg(parts).data)
    plan = plan_flash(img, "nano3s")
    assert plan["persistent_data"] == "preserved"
    assert plan["preserved_partitions"] == ["data_ubi"]
    assert [w["name"] for w in plan["write_set"]] == ["boot_ubi"]
    assert plan["erase_set"] == [
        {"offset": "0x00100000", "size": 0x00020000},
    ]

    tp, dev = _open_loader_mode()
    result = flash_image(tp, img, "nano3s", loader_attested=True)
    assert result.partitions_written == ["boot_ubi"]
    assert [offset for offset, _data in dev.nand_writes] == [0x00100000]
    assert dev.erases == [(0x00100000, 0x00020000)]


def test_explicit_data_erase_includes_data_partition_and_full_fallback():
    from dcent_toolbox.core.kdimg import parse_kdimg

    parts = [
        KdimgPartSpec(
            name="data_ubi",
            data=b"RESET",
            nand_offset=0x0C800000,
            part_size=0x00020000,
            erase_size=0x00020000,
        ),
    ]
    img = parse_kdimg(build_kdimg(parts).data)
    plan = plan_flash(img, "nano3s", erase_data=True)
    assert plan["persistent_data"] == "erase_requested"
    assert plan["preserved_partitions"] == []
    assert [w["name"] for w in plan["write_set"]] == ["data_ubi"]
    assert plan["erase_set"] == [
        {"offset": "0x0C800000", "size": 0x00020000},
        {"offset": "0x0C800000", "size": 0x03800000},
    ]


def test_capacity_gate_refuses_oversized_image():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes(capacity_safe=False))
    tp, dev = _open_loader_mode()
    with pytest.raises(K230FlashError, match="refusing"):
        flash_image(tp, img, "nano3s", loader_attested=True)
    # The gate tripped BEFORE any erase or write touched the device.
    assert dev.erases == []
    assert dev.nand_writes == []


def test_zero_capacity_refused():
    tp, dev = _open_loader_mode(capacity=0)
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    with pytest.raises(K230FlashError, match="zero capacity"):
        flash_image(tp, img, "nano3s", loader_attested=True)
    assert dev.erases == []


def test_plan_is_pure_and_reports_both_sets():
    from dcent_toolbox.core.kdimg import parse_kdimg

    img = parse_kdimg(_image_bytes())
    plan = plan_flash(img, "nano3s")
    assert plan["model_display"] == "Avalon Nano 3S"
    assert plan["partition_count"] == 3
    assert [e["offset"] for e in plan["erase_set"]] == [
        "0x00100000", "0x00800000"
    ]
    assert [w["name"] for w in plan["write_set"]] == ["boot_ubi", "rootfs_ubi"]
    assert plan["bytes_to_stream"] == 0x00400000 + 0x04000000
    assert plan["capacity_required"] == 0x0C800000 + 0x03800000
    assert plan["stages"] == [
        "model-fingerprint", "capacity-gate", "erase", "write", "reboot"
    ]
    assert plan["fingerprint"]["required"] is True
    assert plan["fingerprint"]["bytes_to_read"] > 0
    assert plan["persistent_data"] == "preserved"
    assert plan["preserved_partitions"] == ["data_ubi"]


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
        tp,
        img,
        "nano3s",
        on_progress=lambda sent, total, name: events.append((name, sent, total)),
        loader_attested=True,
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
