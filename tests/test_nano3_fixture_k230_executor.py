# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import nano3_fixture_k230_executor as executor_module
from dcent_toolbox.core.k230_execution_contract import (
    NANO3_ROOTFS_EXECUTION_SLOTS,
)
from dcent_toolbox.core.k230_fingerprint import K230FingerprintResult
from dcent_toolbox.core.nano3_fixture_erase_boundary import (
    parse_nano3_k230_live_fingerprint,
)
from dcent_toolbox.core.nano3_fixture_k230_executor import (
    NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
    Nano3FixtureK230Executor,
    Nano3FixtureK230ExecutorError,
    Nano3FixtureK230ExecutorProfile,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_COMPLETED_STAGES,
)
from dcent_toolbox.transport import k230_kburn
from dcent_toolbox.transport.k230_kburn import (
    CMD_WRITE_LBA,
    KBurnMockDevice,
    K230Kburn,
)


_BOUNDARY_BUNDLE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_boundary_bundle.py"))
)
_make_boundary_bundle = _BOUNDARY_BUNDLE_TEST["_make_boundary_bundle"]
_adapter_case = _BOUNDARY_BUNDLE_TEST["_adapter_case"]


@pytest.fixture(scope="module")
def composed_case() -> SimpleNamespace:
    boundary = _make_boundary_bundle()
    case = _adapter_case(boundary)
    case.boundary = boundary
    return case


def _transport() -> tuple[K230Kburn, KBurnMockDevice]:
    device = KBurnMockDevice(
        mode="loader",
        out_chunk=256 * 1024,
        in_chunk=32 * 1024,
        capacity=0x08000000,
        block_size=0x800,
        erase_size=0x20000,
    )
    device.bus = 1
    device.port_numbers = (2, 3)
    transport = K230Kburn(dev=device)
    transport.open()
    return transport, device


def _profile(**updates: object) -> Nano3FixtureK230ExecutorProfile:
    values = {
        "schema": NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
        "usb_bus": 1,
        "usb_port_numbers": (2, 3),
        "loader_sha256": executor_module.TRUSTED_READ_LBA_LOADER_SHA256,
    }
    values.update(updates)
    return Nano3FixtureK230ExecutorProfile(**values)


def _fingerprint_result(case: SimpleNamespace) -> K230FingerprintResult:
    projection = parse_nano3_k230_live_fingerprint(case.boundary.live_fingerprint)
    return K230FingerprintResult(
        model=projection.model,
        display_name=projection.display_name,
        profile_revision=projection.profile_revision,
        verdict=projection.verdict,
        accepted_revision=projection.accepted_revision,
        fingerprint_sha256=projection.fingerprint_sha256,
        capacity=projection.capacity,
        block_size=projection.block_size,
        erase_size=projection.erase_size,
        media_type=projection.media_type,
        bytes_read=projection.bytes_read,
        windows=tuple(
            {
                "name": item.name,
                "offset": item.offset,
                "size": item.size,
                "sha256": item.sha256,
            }
            for item in projection.windows
        ),
    )


def _install_fingerprint(
    monkeypatch: pytest.MonkeyPatch,
    case: SimpleNamespace,
    *,
    result: object | None = None,
) -> None:
    admitted = _fingerprint_result(case) if result is None else result
    monkeypatch.setattr(
        executor_module,
        "fingerprint_device",
        lambda _transport_value, _model: admitted,
    )
    monkeypatch.setattr(k230_kburn, "REBOOT_SETTLE_S", 0.0)


def test_executor_composes_with_real_boundary_and_exact_mock_kburn_sequence(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fingerprint(monkeypatch, composed_case)
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    events: list[tuple[str, object]] = []

    def before_first_erase(live_fingerprint_bytes: bytes) -> None:
        assert device.erases == []
        assert device.nand_writes == []
        events.append(("boundary", live_fingerprint_bytes))
        composed_case.adapter(
            composed_case.artifacts,
            composed_case.request,
            composed_case.facts,
            live_fingerprint_bytes,
        )

    def report_stage(stage: str, digest: str | None = None) -> None:
        events.append((stage, digest))

    executor(
        composed_case.artifacts,
        composed_case.request,
        before_first_erase,
        report_stage,
    )

    assert executor.consumed
    assert events[0] == ("boundary", composed_case.boundary.live_fingerprint)
    assert tuple(item[0] for item in events[1:]) == (NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[7:])
    assert events[3][1] == composed_case.request.write_steps[0].payload_sha256
    assert events[6][1] == composed_case.request.write_steps[1].payload_sha256
    assert device.erases == [(slot.offset, slot.size) for slot in NANO3_ROOTFS_EXECUTION_SLOTS]
    assert tuple(offset for offset, _payload in device.nand_writes) == tuple(
        slot.offset for slot in NANO3_ROOTFS_EXECUTION_SLOTS
    )
    assert tuple(len(payload) for _offset, payload in device.nand_writes) == tuple(
        slot.size for slot in NANO3_ROOTFS_EXECUTION_SLOTS
    )
    assert device.reboot_mark == k230_kburn.REBOOT_MARK
    assert device.nand_reads[0][0] == NANO3_ROOTFS_EXECUTION_SLOTS[0].offset
    assert any(
        offset == NANO3_ROOTFS_EXECUTION_SLOTS[1].offset for offset, _size in device.nand_reads
    )

    operation_counts = (len(device.erases), len(device.nand_writes))
    with pytest.raises(Nano3FixtureK230ExecutorError, match="already consumed"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            before_first_erase,
            report_stage,
        )
    assert operation_counts == (len(device.erases), len(device.nand_writes))


@pytest.mark.parametrize(
    "updates",
    [
        {"schema": "wrong-schema"},
        {"usb_bus": 0},
        {"usb_port_numbers": ()},
        {"usb_port_numbers": (2, 0)},
        {"loader_sha256": "a" * 64},
    ],
)
def test_executor_profile_rejects_invalid_or_untrusted_pins(
    updates: dict[str, object],
) -> None:
    transport, _device = _transport()
    with pytest.raises(Nano3FixtureK230ExecutorError):
        Nano3FixtureK230Executor(profile=_profile(**updates), transport=transport)


def test_executor_profile_authority_claims_are_constructor_inaccessible() -> None:
    authority = {
        item.name: item
        for item in fields(Nano3FixtureK230ExecutorProfile)
        if item.name.startswith("authorizes_") or item.name.endswith("_proven")
    }
    assert authority
    assert all(not item.init for item in authority.values())
    profile = _profile()
    assert profile.persistent_data_preserved
    assert profile.full_slot_readback_required
    assert not profile.bootrom_observation_proven
    assert not profile.loader_upload_custody_proven
    assert not profile.physical_usb_custody_proven
    assert not profile.authorizes_device_contact
    assert not profile.authorizes_mutation


def test_executor_requires_exact_open_transport_and_pinned_topology() -> None:
    transport, device = _transport()
    device.port_numbers = (2, 4)
    with pytest.raises(Nano3FixtureK230ExecutorError, match="physical USB path"):
        Nano3FixtureK230Executor(profile=_profile(), transport=transport)

    closed_device = KBurnMockDevice(mode="loader")
    closed_device.bus = 1
    closed_device.port_numbers = (2, 3)
    with pytest.raises(Nano3FixtureK230ExecutorError, match="not open"):
        Nano3FixtureK230Executor(profile=_profile(), transport=K230Kburn(dev=closed_device))

    with pytest.raises(Nano3FixtureK230ExecutorError, match="exact held"):
        Nano3FixtureK230Executor(profile=_profile(), transport=object())


def test_executor_rejects_artifact_and_plan_drift_before_device_io(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []
    monkeypatch.setattr(
        executor_module,
        "fingerprint_device",
        lambda *_args: calls.append("fingerprint"),
    )
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    artifacts = dict(composed_case.artifacts)
    artifacts["fixture-erase-boundary-record"] += b"tamper"
    with pytest.raises(Nano3FixtureK230ExecutorError, match="signed request"):
        executor(artifacts, composed_case.request, lambda _raw: None, lambda *_args: None)
    assert calls == []
    assert device.written_frames == []

    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    changed_step = replace(
        composed_case.request.write_steps[0],
        offset=composed_case.request.write_steps[0].offset + 0x20000,
    )
    changed_request = replace(
        composed_case.request,
        write_steps=(changed_step,) + composed_case.request.write_steps[1:],
    )
    with pytest.raises(Nano3FixtureK230ExecutorError, match="fixed recovery-first"):
        executor(
            composed_case.artifacts,
            changed_request,
            lambda _raw: None,
            lambda *_args: None,
        )
    assert calls == []
    assert device.written_frames == []


def test_executor_rejects_wrong_fingerprint_result_and_unknown_revision_before_erase(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fingerprint(monkeypatch, composed_case, result=object())
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    with pytest.raises(Nano3FixtureK230ExecutorError, match="wrong result type"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            lambda _raw: None,
            lambda *_args: None,
        )
    assert device.erases == []

    unknown = replace(
        _fingerprint_result(composed_case),
        verdict="unknown_nand_fingerprint",
        accepted_revision=None,
    )
    _install_fingerprint(monkeypatch, composed_case, result=unknown)
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    with pytest.raises(Nano3FixtureK230ExecutorError, match="pinned Nano 3"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            lambda _raw: None,
            lambda *_args: None,
        )
    assert device.erases == []


def test_boundary_refusal_is_immediately_before_and_prevents_first_erase(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fingerprint(monkeypatch, composed_case)
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)

    def refuse(_raw: bytes) -> None:
        assert device.erases == []
        raise RuntimeError("boundary refused")

    with pytest.raises(RuntimeError, match="boundary refused"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            refuse,
            lambda *_args: None,
        )
    assert device.erases == []
    assert device.nand_writes == []
    assert device.reboot_mark is None


@pytest.mark.parametrize(
    ("attribute", "value", "match"),
    [
        ("out_chunk", 0, "geometry probe failed"),
        ("in_chunk", 0, "transfer geometry is invalid"),
        ("in_chunk", 0x10000, "transfer geometry is invalid"),
        ("valid", False, "medium information is invalid"),
        ("write_protect", 1, "reports write protection"),
        ("capacity", 0x04000000, "differs from the accepted fingerprint"),
        ("block_size", 0x1000, "differs from the accepted fingerprint"),
        ("erase_size", 0x40000, "differs from the accepted fingerprint"),
        ("media_type", 2, "differs from the accepted fingerprint"),
    ],
)
def test_fresh_write_geometry_refuses_before_boundary_or_erase(
    composed_case: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    attribute: str,
    value: object,
    match: str,
) -> None:
    _install_fingerprint(monkeypatch, composed_case)
    transport, device = _transport()
    setattr(device, attribute, value)
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    boundary_calls = []

    with pytest.raises(Nano3FixtureK230ExecutorError, match=match):
        executor(
            composed_case.artifacts,
            composed_case.request,
            lambda raw: boundary_calls.append(raw),
            lambda *_args: None,
        )
    assert boundary_calls == []
    assert device.erases == []
    assert device.nand_writes == []
    assert device.reboot_mark is None


def test_recovery_write_failure_never_disturbs_active_slot(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fingerprint(monkeypatch, composed_case)
    transport, device = _transport()
    device.bad_result_cmds.add(CMD_WRITE_LBA)
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    stages = []

    with pytest.raises(Nano3FixtureK230ExecutorError, match="rootfs_2 write failed"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            lambda _raw: None,
            lambda stage, digest=None: stages.append((stage, digest)),
        )
    assert device.erases == [
        (
            NANO3_ROOTFS_EXECUTION_SLOTS[0].offset,
            NANO3_ROOTFS_EXECUTION_SLOTS[0].size,
        )
    ]
    assert device.nand_writes == []
    assert stages == [("rootfs-2-erased", None)]
    assert device.reboot_mark is None


def test_recovery_readback_mismatch_never_disturbs_active_slot(
    composed_case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fingerprint(monkeypatch, composed_case)
    transport, device = _transport()
    original_read_lba = transport.read_lba

    def corrupt_recovery(offset: int, size: int) -> bytes:
        observed = original_read_lba(offset, size)
        if offset == NANO3_ROOTFS_EXECUTION_SLOTS[0].offset:
            return bytes([observed[0] ^ 1]) + observed[1:]
        return observed

    transport.read_lba = corrupt_recovery
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    stages = []

    with pytest.raises(Nano3FixtureK230ExecutorError, match="readback mismatch"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            lambda _raw: None,
            lambda stage, digest=None: stages.append((stage, digest)),
        )
    assert device.erases == [
        (
            NANO3_ROOTFS_EXECUTION_SLOTS[0].offset,
            NANO3_ROOTFS_EXECUTION_SLOTS[0].size,
        )
    ]
    assert tuple(offset for offset, _payload in device.nand_writes) == (
        NANO3_ROOTFS_EXECUTION_SLOTS[0].offset,
    )
    assert stages == [
        ("rootfs-2-erased", None),
        ("rootfs-2-written", None),
    ]
    assert device.reboot_mark is None


def test_executor_requires_callbacks_before_any_device_io(
    composed_case: SimpleNamespace,
) -> None:
    transport, device = _transport()
    executor = Nano3FixtureK230Executor(profile=_profile(), transport=transport)
    with pytest.raises(Nano3FixtureK230ExecutorError, match="callbacks"):
        executor(
            composed_case.artifacts,
            composed_case.request,
            None,
            lambda *_args: None,
        )
    assert device.written_frames == []
