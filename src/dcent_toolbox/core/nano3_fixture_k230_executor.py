# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""One-shot recovery-first K230 executor for an independent Nano 3 fixture.

The executor consumes one already-open loader-mode transport held by a fixture
session.  It does not discover USB, upload a loader, create a session, or grant
host access to the transport.  Before the first erase it obtains one fresh
read-only Nano 3 NAND fingerprint and hands its canonical bytes to the fixture
agent's immediate boundary callback.  Only after that callback returns does it
erase, write, and fully read back recovery rootfs B, then repeat for active
rootfs A, and finally issue reboot.

This module is deliberately not registered in the host CLI or destructive
runtime policy.  Construction from an already-running loader is not proof that
the fixture observed BootROM and uploaded the pinned loader; the concrete
first-USB/session adapter and physical deployment must establish that custody.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from typing import Mapping, Tuple

from dcent_toolbox.core.k230_execution_contract import (
    K230_EXECUTION_MAX_READ_BYTES,
    NANO3_ROOTFS_EXECUTION_PROFILE,
    NANO3_ROOTFS_EXECUTION_SLOTS,
)
from dcent_toolbox.core.k230_fingerprint import (
    FINGERPRINT_SCHEMA,
    TRUSTED_READ_LBA_LOADER_SHA256,
    K230FingerprintError,
    K230FingerprintResult,
    fingerprint_device,
)
from dcent_toolbox.core.nano3_fixture_agent import (
    Nano3FixtureBeforeFirstErase,
    Nano3FixtureStageReporter,
)
from dcent_toolbox.core.nano3_fixture_erase_boundary import (
    Nano3EraseBoundaryFingerprintProjection,
    Nano3EraseBoundaryFingerprintWindow,
    Nano3FixtureEraseBoundaryError,
    canonical_nano3_k230_live_fingerprint_bytes,
    parse_nano3_k230_live_fingerprint,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES,
    NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES,
    Nano3FixtureMutationArtifact,
    Nano3FixtureMutationRequest,
    Nano3FixtureMutationWriteStep,
)
from dcent_toolbox.transport.k230_kburn import (
    MEDIUM_SPI_NAND,
    K230Error,
    K230Kburn,
)


NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA = "dcent.nano3.fixture-k230-executor-profile.v1"
NANO3_FIXTURE_K230_EXECUTOR_MODEL = "nano3"
NANO3_FIXTURE_K230_EXECUTOR_MAX_USB_PORT_DEPTH = 16

_POST_LATCH_STAGES: Tuple[Tuple[str, str, str, str], ...] = (
    (
        "rootfs_2",
        "rootfs-2-erased",
        "rootfs-2-written",
        "rootfs-2-readback-verified",
    ),
    (
        "rootfs_1",
        "rootfs-1-erased",
        "rootfs-1-written",
        "rootfs-1-readback-verified",
    ),
)


class Nano3FixtureK230ExecutorError(RuntimeError):
    """The held transport or exact recovery-first job failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230ExecutorProfile:
    schema: str
    usb_bus: int
    usb_port_numbers: Tuple[int, ...]
    loader_sha256: str
    model: str = field(default=NANO3_FIXTURE_K230_EXECUTOR_MODEL, init=False)
    execution_profile: str = field(default=NANO3_ROOTFS_EXECUTION_PROFILE, init=False)
    persistent_data_preserved: bool = field(default=True, init=False)
    full_slot_readback_required: bool = field(default=True, init=False)
    bootrom_observation_proven: bool = field(default=False, init=False)
    loader_upload_custody_proven: bool = field(default=False, init=False)
    physical_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _validate_profile(
    value: Nano3FixtureK230ExecutorProfile,
) -> Nano3FixtureK230ExecutorProfile:
    if type(value) is not Nano3FixtureK230ExecutorProfile:
        raise Nano3FixtureK230ExecutorError("exact K230 executor profile is required")
    if value.schema != NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA:
        raise Nano3FixtureK230ExecutorError("K230 executor profile schema mismatch")
    if type(value.usb_bus) is not int or not 1 <= value.usb_bus <= 255:
        raise Nano3FixtureK230ExecutorError("executor USB bus is invalid")
    if (
        type(value.usb_port_numbers) is not tuple
        or not 1 <= len(value.usb_port_numbers) <= NANO3_FIXTURE_K230_EXECUTOR_MAX_USB_PORT_DEPTH
        or any(type(item) is not int or not 1 <= item <= 255 for item in value.usb_port_numbers)
    ):
        raise Nano3FixtureK230ExecutorError("executor USB port path is invalid")
    if value.loader_sha256 != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3FixtureK230ExecutorError(
            "executor loader digest is not the reviewed READ_LBA loader"
        )
    return value


def _immutable_bytes(value: object, context: str) -> bytes:
    if type(value) is not bytes:
        raise Nano3FixtureK230ExecutorError(f"{context} must be immutable bytes")
    return value


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _validate_artifacts_and_request(
    artifacts: Mapping[str, bytes], request: Nano3FixtureMutationRequest
) -> Tuple[Tuple[Nano3FixtureMutationWriteStep, bytes], ...]:
    if type(request) is not Nano3FixtureMutationRequest:
        raise Nano3FixtureK230ExecutorError("exact fixture mutation request is required")
    if (
        type(request.artifacts) is not tuple
        or any(type(item) is not Nano3FixtureMutationArtifact for item in request.artifacts)
        or tuple(item.role for item in request.artifacts) != NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
    ):
        raise Nano3FixtureK230ExecutorError("executor request artifact topology is not exact")
    if not isinstance(artifacts, Mapping) or tuple(artifacts) != (
        NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
    ):
        raise Nano3FixtureK230ExecutorError("executor requires the exact complete artifact mapping")
    request_artifacts = {item.role: item for item in request.artifacts}
    for role in NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES:
        payload = _immutable_bytes(artifacts[role], f"executor artifact {role}")
        metadata = request_artifacts[role]
        if (
            metadata.media_type != NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role]
            or metadata.size_bytes != len(payload)
            or metadata.sha256 != _sha256(payload)
        ):
            raise Nano3FixtureK230ExecutorError(
                "executor artifact bytes differ from the signed request"
            )

    loader = artifacts["loader"]
    if _sha256(loader) != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3FixtureK230ExecutorError(
            "executor request does not carry the reviewed READ_LBA loader"
        )
    if (
        type(request.write_steps) is not tuple
        or any(type(item) is not Nano3FixtureMutationWriteStep for item in request.write_steps)
        or len(request.write_steps) != len(NANO3_ROOTFS_EXECUTION_SLOTS)
    ):
        raise Nano3FixtureK230ExecutorError(
            "executor write plan is not the exact typed rootfs pair"
        )

    candidate = artifacts["candidate-image"]
    if len(candidate) != sum(slot.size for slot in NANO3_ROOTFS_EXECUTION_SLOTS):
        raise Nano3FixtureK230ExecutorError(
            "executor candidate is not the exact normalized rootfs pair"
        )
    admitted = []
    source_offset = 0
    for slot, step in zip(NANO3_ROOTFS_EXECUTION_SLOTS, request.write_steps):
        end = source_offset + slot.size
        payload = candidate[source_offset:end]
        if (
            step.slot != slot.name
            or step.offset != slot.offset
            or step.size_bytes != slot.size
            or step.candidate_offset != source_offset
            or step.payload_sha256 != _sha256(payload)
        ):
            raise Nano3FixtureK230ExecutorError(
                "executor write plan differs from the fixed recovery-first geometry"
            )
        admitted.append((step, payload))
        source_offset = end
    return tuple(admitted)


def canonical_nano3_fixture_k230_live_fingerprint_bytes(
    result: K230FingerprintResult,
) -> bytes:
    """Project one exact transport fingerprint into the boundary's live bytes."""
    if type(result) is not K230FingerprintResult:
        raise Nano3FixtureK230ExecutorError(
            "fingerprint acquisition returned the wrong result type"
        )
    if type(result.windows) is not tuple:
        raise Nano3FixtureK230ExecutorError(
            "fingerprint acquisition returned a mutable window collection"
        )
    windows = []
    for index, value in enumerate(result.windows):
        if type(value) is not dict or set(value) != {
            "name",
            "offset",
            "size",
            "sha256",
        }:
            raise Nano3FixtureK230ExecutorError(
                f"fingerprint window {index} has an invalid exact shape"
            )
        windows.append(
            Nano3EraseBoundaryFingerprintWindow(
                name=value["name"],
                offset=value["offset"],
                size=value["size"],
                sha256=value["sha256"],
            )
        )
    projection = Nano3EraseBoundaryFingerprintProjection(
        schema=FINGERPRINT_SCHEMA,
        model=result.model,
        display_name=result.display_name,
        profile_revision=result.profile_revision,
        verdict=result.verdict,
        accepted=result.accepted,
        accepted_revision=result.accepted_revision,
        fingerprint_sha256=result.fingerprint_sha256,
        capacity=result.capacity,
        block_size=result.block_size,
        erase_size=result.erase_size,
        media_type=result.media_type,
        bytes_read=result.bytes_read,
        windows=tuple(windows),
        read_only=True,
        persistent_media_mutated=False,
    )
    try:
        raw = canonical_nano3_k230_live_fingerprint_bytes(projection)
        if parse_nano3_k230_live_fingerprint(raw) != projection:
            raise Nano3FixtureK230ExecutorError(
                "live fingerprint canonical projection changed on parse"
            )
    except Nano3FixtureEraseBoundaryError as exc:
        raise Nano3FixtureK230ExecutorError(
            f"fresh live fingerprint failed the pinned Nano 3 profile: {exc}"
        ) from exc
    return raw


class Nano3FixtureK230Executor:
    """Consume one held loader transport for one exact rootfs-pair mutation."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230ExecutorProfile,
        transport: K230Kburn,
    ):
        self._profile = _validate_profile(profile)
        if type(transport) is not K230Kburn:
            raise Nano3FixtureK230ExecutorError("executor requires one exact held K230 transport")
        self._transport = transport
        self._lock = threading.Lock()
        self._consumed = False
        self._require_held_topology()

    @property
    def profile(self) -> Nano3FixtureK230ExecutorProfile:
        return self._profile

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._consumed

    def _claim_once(self) -> None:
        with self._lock:
            if self._consumed:
                raise Nano3FixtureK230ExecutorError(
                    "held K230 executor transport was already consumed"
                )
            self._consumed = True

    def _require_held_topology(self) -> None:
        try:
            topology = self._transport.require_usb_topology()
        except K230Error as exc:
            raise Nano3FixtureK230ExecutorError(
                f"held K230 transport lacks stable topology: {exc}"
            ) from exc
        if (
            topology.bus != self._profile.usb_bus
            or topology.port_numbers != self._profile.usb_port_numbers
        ):
            raise Nano3FixtureK230ExecutorError(
                "held K230 transport differs from the pinned physical USB path"
            )
        if type(self._transport.ep_in) is not int or type(self._transport.ep_out) is not int:
            raise Nano3FixtureK230ExecutorError("held K230 transport is not open in loader mode")

    def _require_fresh_write_geometry(self, fingerprint: K230FingerprintResult) -> None:
        """Re-probe the held medium and pin writable geometry before the latch."""
        try:
            out_chunk, in_chunk = self._transport.probe(MEDIUM_SPI_NAND)
            info = self._transport.get_info()
        except K230Error as exc:
            raise Nano3FixtureK230ExecutorError(
                f"fresh pre-erase K230 geometry probe failed: {exc}"
            ) from exc
        if out_chunk <= 0 or not 1 <= in_chunk <= 0xFFFF:
            raise Nano3FixtureK230ExecutorError("fresh pre-erase K230 transfer geometry is invalid")
        if not info.valid:
            raise Nano3FixtureK230ExecutorError(
                "fresh pre-erase K230 medium information is invalid"
            )
        if info.write_protect != 0:
            raise Nano3FixtureK230ExecutorError(
                "fresh pre-erase K230 medium reports write protection"
            )
        if (
            info.capacity,
            info.block_size,
            info.erase_size,
            info.media_type,
        ) != (
            fingerprint.capacity,
            fingerprint.block_size,
            fingerprint.erase_size,
            fingerprint.media_type,
        ):
            raise Nano3FixtureK230ExecutorError(
                "fresh pre-erase K230 geometry differs from the accepted fingerprint"
            )

    def _readback(
        self,
        *,
        step: Nano3FixtureMutationWriteStep,
        expected: bytes,
    ) -> str:
        block_size = self._transport.block_size
        if block_size <= 0:
            raise Nano3FixtureK230ExecutorError(
                "held transport cannot form bounded aligned full-slot readback"
            )
        maximum = K230_EXECUTION_MAX_READ_BYTES - (K230_EXECUTION_MAX_READ_BYTES % block_size)
        if maximum <= 0 or len(expected) % block_size:
            raise Nano3FixtureK230ExecutorError(
                "held transport cannot form bounded aligned full-slot readback"
            )
        digest = hashlib.sha256()
        cursor = 0
        while cursor < len(expected):
            size = min(maximum, len(expected) - cursor)
            try:
                observed = self._transport.read_lba(step.offset + cursor, size)
            except K230Error as exc:
                raise Nano3FixtureK230ExecutorError(
                    f"{step.slot} full-slot readback failed: {exc}"
                ) from exc
            wanted = expected[cursor : cursor + size]
            if type(observed) is not bytes or len(observed) != size:
                raise Nano3FixtureK230ExecutorError(
                    f"{step.slot} readback returned the wrong immutable byte count"
                )
            if observed != wanted:
                mismatch = next(
                    index
                    for index, (actual, expected_byte) in enumerate(zip(observed, wanted))
                    if actual != expected_byte
                )
                raise Nano3FixtureK230ExecutorError(
                    f"{step.slot} byte-exact readback mismatch at NAND "
                    f"{step.offset + cursor + mismatch:#x}"
                )
            digest.update(observed)
            cursor += size
        observed_sha256 = digest.hexdigest()
        if observed_sha256 != step.payload_sha256:
            raise Nano3FixtureK230ExecutorError(f"{step.slot} full-slot readback digest mismatch")
        return observed_sha256

    def __call__(
        self,
        artifacts: Mapping[str, bytes],
        request: Nano3FixtureMutationRequest,
        before_first_erase: Nano3FixtureBeforeFirstErase,
        report_stage: Nano3FixtureStageReporter,
    ) -> None:
        self._claim_once()
        if not callable(before_first_erase) or not callable(report_stage):
            raise Nano3FixtureK230ExecutorError(
                "executor requires immediate-boundary and stage callbacks"
            )
        admitted = _validate_artifacts_and_request(artifacts, request)
        if _sha256(artifacts["loader"]) != self._profile.loader_sha256:
            raise Nano3FixtureK230ExecutorError(
                "executor job loader differs from the deployment profile"
            )
        self._require_held_topology()

        try:
            fingerprint = fingerprint_device(self._transport, NANO3_FIXTURE_K230_EXECUTOR_MODEL)
        except (K230Error, K230FingerprintError) as exc:
            raise Nano3FixtureK230ExecutorError(
                f"fresh pre-erase Nano 3 fingerprint failed: {exc}"
            ) from exc
        live_fingerprint_bytes = canonical_nano3_fixture_k230_live_fingerprint_bytes(fingerprint)
        self._require_fresh_write_geometry(fingerprint)
        self._require_held_topology()

        # The callback performs the agent's held-fingerprint join, invokes the
        # complete pinned boundary adapter, and persists the mutation latch.
        # No USB command is issued between its return and the first erase.
        before_first_erase(live_fingerprint_bytes)

        for (step, payload), stage_names in zip(admitted, _POST_LATCH_STAGES):
            slot, erased_stage, written_stage, readback_stage = stage_names
            if step.slot != slot:
                raise Nano3FixtureK230ExecutorError(
                    "executor lost the fixed recovery-first slot order"
                )
            try:
                self._transport.erase(step.offset, step.size_bytes)
            except K230Error as exc:
                raise Nano3FixtureK230ExecutorError(
                    f"{step.slot} full-range erase failed: {exc}"
                ) from exc
            report_stage(erased_stage, None)

            try:
                self._transport.write_image(payload, step.offset)
            except K230Error as exc:
                raise Nano3FixtureK230ExecutorError(f"{step.slot} write failed: {exc}") from exc
            report_stage(written_stage, None)

            readback_sha256 = self._readback(step=step, expected=payload)
            report_stage(readback_stage, readback_sha256)

        try:
            self._transport.reboot()
        except K230Error as exc:
            raise Nano3FixtureK230ExecutorError(f"final K230 reboot command failed: {exc}") from exc
        report_stage("reboot-issued", None)


__all__ = [
    "NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_EXECUTOR_MODEL",
    "NANO3_FIXTURE_K230_EXECUTOR_MAX_USB_PORT_DEPTH",
    "canonical_nano3_fixture_k230_live_fingerprint_bytes",
    "Nano3FixtureK230ExecutorError",
    "Nano3FixtureK230ExecutorProfile",
    "Nano3FixtureK230Executor",
]
