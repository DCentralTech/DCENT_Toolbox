# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Transport-free immutable K230 acquisition deployment profile."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Tuple

from dcent_toolbox.core.nano3_fixture_identity import (
    Nano3FirstUsbFixtureIdentity,
    Nano3FirstUsbTargetIdentity,
)


NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA = "dcent.nano3.fixture-k230-acquisition-profile.v1"
NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH = 16


class Nano3FixtureK230AcquisitionProfileError(RuntimeError):
    """The public acquisition profile failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionProfile:
    schema: str
    usb_bus: int
    usb_port_numbers: Tuple[int, ...]
    loader_sha256: str
    fixture: Nano3FirstUsbFixtureIdentity
    target: Nano3FirstUsbTargetIdentity
    fixture_public_key: bytes
    bootrom_observation_proven: bool = field(default=False, init=False)
    loader_upload_custody_proven: bool = field(default=False, init=False)
    physical_usb_custody_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    durable_counter_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _canonical(value: object) -> bytes:
    try:
        return (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3FixtureK230AcquisitionProfileError(
            f"K230 acquisition profile canonicalization failed: {exc}"
        ) from exc


def canonical_nano3_fixture_k230_acquisition_profile_bytes(
    profile: Nano3FixtureK230AcquisitionProfile,
) -> bytes:
    """Return exact deployment-profile bytes without importing USB runtime."""

    if type(profile) is not Nano3FixtureK230AcquisitionProfile:
        raise Nano3FixtureK230AcquisitionProfileError("exact K230 acquisition profile is required")
    if type(profile.fixture) is not Nano3FirstUsbFixtureIdentity:
        raise Nano3FixtureK230AcquisitionProfileError(
            "exact first-USB fixture identity is required"
        )
    if type(profile.target) is not Nano3FirstUsbTargetIdentity:
        raise Nano3FixtureK230AcquisitionProfileError("exact first-USB target identity is required")
    if type(profile.fixture_public_key) is not bytes:
        raise Nano3FixtureK230AcquisitionProfileError("fixture public key must be immutable bytes")
    return _canonical(
        {
            "schema": profile.schema,
            "usb": {
                "bus": profile.usb_bus,
                "port_numbers": list(profile.usb_port_numbers),
                "loader_sha256": profile.loader_sha256,
            },
            "fixture": {
                "fixture_id": profile.fixture.fixture_id,
                "fixture_hardware_revision": profile.fixture.fixture_hardware_revision,
                "fixture_firmware_sha256": profile.fixture.fixture_firmware_sha256,
                "station_id": profile.fixture.station_id,
                "station_firmware_sha256": profile.fixture.station_firmware_sha256,
                "controller_id": profile.fixture.controller_id,
                "controller_firmware_sha256": profile.fixture.controller_firmware_sha256,
                "fixture_key_id": profile.fixture.fixture_key_id,
                "fixture_public_key_sha256": hashlib.sha256(profile.fixture_public_key).hexdigest(),
            },
            "target": {
                "model": profile.target.model,
                "profile_revision": profile.target.profile_revision,
                "hardware_revision": profile.target.hardware_revision,
                "operator_asset_id": profile.target.operator_asset_id,
                "manufacturer": profile.target.manufacturer,
                "manufacturer_evidence_method": profile.target.manufacturer_evidence_method,
                "manufacturer_evidence_sha256": profile.target.manufacturer_evidence_sha256,
                "identity_origin": profile.target.identity_origin,
                "identity_assurance": profile.target.identity_assurance,
                "device_identity_method": profile.target.device_identity_method,
                "device_identity_preimage_scope": (profile.target.device_identity_preimage_scope),
                "device_identity_digest": profile.target.device_identity_digest,
            },
        }
    )


def nano3_fixture_k230_acquisition_profile_sha256(
    profile: Nano3FixtureK230AcquisitionProfile,
) -> str:
    return hashlib.sha256(
        canonical_nano3_fixture_k230_acquisition_profile_bytes(profile)
    ).hexdigest()


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH",
    "Nano3FixtureK230AcquisitionProfileError",
    "Nano3FixtureK230AcquisitionProfile",
    "canonical_nano3_fixture_k230_acquisition_profile_bytes",
    "nano3_fixture_k230_acquisition_profile_sha256",
]
