# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_event_log_evidence as event_log,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_case = _PACKAGE_TEST["_case"]

_BOOT_ID = "00000000-0000-4000-8000-000000000951"
_ROOTFS_UUID = "00000000-0000-4000-8000-000000000803"
_ROOTFS_MEASUREMENT = (
    "file-system:ext4:00000000-0000-4000-8000-000000000803:dcent-root:"
    "00000000-0000-4000-8000-000000000952:"
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709:dcent-root"
)


def _spec_id() -> bytes:
    event_data = (
        b"Spec ID Event03\x00"
        + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 2)
        + struct.pack("<HH", 0x0004, 20)
        + struct.pack("<HH", 0x000B, 32)
        + b"\x00"
    )
    return struct.pack("<II20sI", 0, 3, b"\x00" * 20, len(event_data)) + event_data


def _event(pcr: int, event_type: int, label: bytes, *, digest: bytes | None = None) -> bytes:
    sha256 = digest if digest is not None else hashlib.sha256(b"sha256:" + label).digest()
    sha1 = hashlib.sha1(b"sha1:" + label).digest()
    return (
        struct.pack("<III", pcr, event_type, 2)
        + struct.pack("<H", 0x0004)
        + sha1
        + struct.pack("<H", 0x000B)
        + sha256
        + struct.pack("<I", len(label))
        + label
    )


def _firmware_log() -> bytes:
    return b"".join(
        (
            _spec_id(),
            _event(
                0,
                3,
                b"StartupLocality\x00\x03",
                digest=b"\x00" * 32,
            ),
            _event(0, 1, b"firmware-volume"),
            _event(2, 0x80000004, b"uefi-driver"),
            _event(4, 0x80000003, b"dcent-authority-uki"),
            _event(7, 0x80000001, b"secure-boot-policy"),
            _event(11, 13, b".linux"),
            _event(11, 13, b"kernel-section-bytes"),
        )
    )


def _systemd_record(pcr: int, event_type: str, measured: str, timestamp: int) -> bytes:
    value = {
        "pcr": pcr,
        "digests": [
            {
                "hashAlg": "sha256",
                "digest": hashlib.sha256(measured.encode("utf-8")).hexdigest(),
            }
        ],
        "content_type": "systemd",
        "content": {
            "bootId": _BOOT_ID,
            "eventType": event_type,
            "string": measured,
            "timestamp": timestamp,
        },
    }
    return b"\x1e" + json.dumps(value, separators=(",", ":")).encode("utf-8") + b"\n"


def _userspace_log(*, rootfs_measurement: str = _ROOTFS_MEASUREMENT) -> bytes:
    return b"".join(
        (
            _systemd_record(11, "phase", "enter-initrd", 10),
            _systemd_record(11, "phase", "leave-initrd", 20),
            _systemd_record(15, "machine-id", "machine-id:" + "a" * 32, 25),
            _systemd_record(11, "phase", "sysinit", 30),
            _systemd_record(15, "filesystem", rootfs_measurement, 35),
            _systemd_record(11, "phase", "ready", 40),
        )
    )


def _baseline(firmware: bytes, userspace: bytes):
    replay = event_log.replay_nano3_fixture_k230_monotonic_authority_firmware_event_log(
        firmware
    )
    values = {index: bytes.fromhex(value) for index, value in replay.pcr_values}
    for encoded in userspace.split(b"\x1e")[1:]:
        record = json.loads(encoded)
        pcr = record["pcr"]
        if pcr in values:
            digest = bytes.fromhex(record["digests"][0]["digest"])
            values[pcr] = hashlib.sha256(values[pcr] + digest).digest()
    return tuple(
        image_profile.Nano3FixtureK230MonotonicAuthorityExpectedPcr(
            index=index, sha256=values[index].hex()
        )
        for index in image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION
    )


def _context(tmp_path, monkeypatch: pytest.MonkeyPatch):
    firmware = _firmware_log()
    userspace = _userspace_log()
    baseline = _baseline(firmware, userspace)
    transform = lambda profile: replace(profile, baseline_pcrs=baseline)  # noqa: E731
    item, _controller, profile, _envelope, _payloads, built = _case(
        tmp_path,
        monkeypatch,
        image_profile_transform=transform,
    )
    raw = event_log.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        evidence_id="00000000-0000-4000-8000-000000000953",
        collected_at_utc=1_787_465_900,
        firmware_event_log=firmware,
        systemd_userspace_event_log=userspace,
    )
    return item, profile, built, firmware, userspace, raw


def test_raw_firmware_and_systemd_logs_replay_signed_baseline_without_overclaim(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, profile, built, firmware, _userspace, raw = _context(tmp_path, monkeypatch)
    verified = event_log.verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        evidence_bytes=raw,
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
    )
    value = json.loads(raw)
    firmware_replay = (
        event_log.replay_nano3_fixture_k230_monotonic_authority_firmware_event_log(firmware)
    )

    assert verified.package_signature_verified is True
    assert verified.firmware_event_log_replay_proven is True
    assert verified.userspace_event_log_replay_proven is True
    assert verified.baseline_event_log_replay_proven is True
    assert verified.component_measurements_proven is False
    assert verified.measured_boot_proven is False
    assert verified.deployed_authority_proven is False
    assert verified.authorizes_device_contact is False
    assert verified.authorizes_mutation is False
    assert verified.replay.boot_id == _BOOT_ID
    assert verified.replay.machine_id == "a" * 32
    assert verified.replay.rootfs_measurement == _ROOTFS_MEASUREMENT
    assert verified.replay.firmware_event_count == 7
    assert verified.replay.systemd_event_count == 6
    assert firmware_replay.startup_locality == 3
    assert value["pcr_policy"]["selection"] == [0, 2, 4, 7, 11, 15]
    assert value["logs"]["firmware_tcg_efi_event2"]["sha256"] == hashlib.sha256(
        firmware
    ).hexdigest()
    assert not any(value["claims"].values())
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_replay_refuses_tamper_wrong_root_and_noncanonical_evidence(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, built, firmware, userspace, raw = _context(tmp_path, monkeypatch)
    common = {
        "package_bytes": built.package_bytes,
        "pinned_deployment_authority_public_key": profile.deployment_authority_public_key,
    }

    value = json.loads(raw)
    value["claims"]["baseline_event_log_replay_proven"] = True
    claimed = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )
    with pytest.raises(
        event_log.Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
        match="requirements or claims",
    ):
        event_log.verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=claimed, **common
        )

    original_digest = hashlib.sha256(b"sha256:kernel-section-bytes").digest()
    changed_digest = original_digest[:-1] + bytes((original_digest[-1] ^ 1,))
    changed_firmware = firmware.replace(original_digest, changed_digest, 1)
    changed = event_log.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        **common,
        evidence_id="00000000-0000-4000-8000-000000000954",
        collected_at_utc=1_787_465_901,
        firmware_event_log=changed_firmware,
        systemd_userspace_event_log=userspace,
    )
    with pytest.raises(
        event_log.Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
        match="replayed baseline PCRs",
    ):
        event_log.verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=changed, **common
        )

    wrong_root = _userspace_log(
        rootfs_measurement=_ROOTFS_MEASUREMENT.replace(
            _ROOTFS_UUID, "00000000-0000-4000-8000-000000000957"
        )
    )
    wrong = event_log.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        **common,
        evidence_id="00000000-0000-4000-8000-000000000955",
        collected_at_utc=1_787_465_902,
        firmware_event_log=firmware,
        systemd_userspace_event_log=wrong_root,
    )
    with pytest.raises(
        event_log.Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
        match="root filesystem event differs",
    ):
        event_log.verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=wrong, **common
        )


@pytest.mark.parametrize(
    ("mutation", "match"),
    [
        (lambda raw: raw[:-1], "truncated"),
        (lambda raw: raw + b"\x00", "truncated"),
        (
            lambda raw: raw.replace(b"Spec ID Event03", b"Spec ID Event02", 1),
            "SpecID Event03",
        ),
    ],
)
def test_firmware_parser_requires_exact_bounded_crypto_agile_log(mutation, match) -> None:
    with pytest.raises(
        event_log.Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
        match=match,
    ):
        event_log.replay_nano3_fixture_k230_monotonic_authority_firmware_event_log(
            mutation(_firmware_log())
        )


def test_userspace_log_refuses_phase_substitution_even_with_matching_digest(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, built, firmware, _userspace, _raw = _context(tmp_path, monkeypatch)
    substituted = _userspace_log().replace(b'"string":"ready"', b'"string":"final"')
    old_digest = hashlib.sha256(b"ready").hexdigest().encode("ascii")
    new_digest = hashlib.sha256(b"final").hexdigest().encode("ascii")
    substituted = substituted.replace(old_digest, new_digest)
    raw = event_log.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        evidence_id="00000000-0000-4000-8000-000000000956",
        collected_at_utc=1_787_465_903,
        firmware_event_log=firmware,
        systemd_userspace_event_log=substituted,
    )
    with pytest.raises(
        event_log.Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
        match="boot phases differ",
    ):
        event_log.verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=raw,
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        )
