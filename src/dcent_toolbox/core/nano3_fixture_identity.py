# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Transport-free public fixture and target identity value objects."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Nano3FirstUsbFixtureIdentity:
    fixture_id: str
    fixture_hardware_revision: str
    fixture_firmware_sha256: str
    station_id: str
    station_firmware_sha256: str
    controller_id: str
    controller_firmware_sha256: str
    fixture_key_id: str


@dataclass(frozen=True)
class Nano3FirstUsbTargetIdentity:
    model: str
    profile_revision: str
    hardware_revision: str
    operator_asset_id: str
    manufacturer: str
    manufacturer_evidence_method: str
    manufacturer_evidence_sha256: str
    identity_origin: str
    identity_assurance: str
    device_identity_method: str
    device_identity_preimage_scope: str
    device_identity_digest: str


__all__ = [
    "Nano3FirstUsbFixtureIdentity",
    "Nano3FirstUsbTargetIdentity",
]
