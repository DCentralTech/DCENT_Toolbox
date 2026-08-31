# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Independent baseline PCR replay for the Nano 3 authority image.

The evidence carries the raw TCG EFI crypto-agile event log and systemd's
RFC 7464 userspace measurement log.  Verification starts every selected
SHA-256 PCR at its TPM reset value, handles StartupLocality/H-CRTM semantics,
replays both logs, and compares the result with the signed image profile.

Replay is intentionally narrower than complete measured-boot proof.  Event
digests for firmware blobs and PE/COFF images do not, by themselves, prove
that every pinned component was reconstructed with the correct event-specific
hashing semantics.  The verified result therefore proves baseline log replay
but keeps component identity, immutable boot, deployment, and contact claims
false.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
import uuid
from dataclasses import dataclass, field
from typing import Mapping, Tuple

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION,
    Nano3FixtureK230MonotonicAuthorityImageProfile,
    Nano3FixtureK230MonotonicAuthorityImageProfileError,
    parse_nano3_fixture_k230_monotonic_authority_image_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    Nano3FixtureK230MonotonicAuthorityPackageError,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_EVENT_LOG_EVIDENCE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-event-log-evidence.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_FIRMWARE_EVENT_LOG_BYTES = 8 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_USERSPACE_EVENT_LOG_BYTES = 2 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_EVENT_LOG_EVIDENCE_BYTES = 16 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_TCG_EVENTS = 16_384
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_SYSTEMD_EVENTS = 4_096

_EV_NO_ACTION = 0x00000003
_EV_EFI_HCRTM_EVENT = 0x80000010
_TPM2_ALG_SHA256 = 0x000B
_SPEC_ID_SIGNATURE = b"Spec ID Event03\x00"
_STARTUP_LOCALITY_SIGNATURE = b"StartupLocality\x00"
_HASH_ALGORITHM_SIZES = {
    0x0004: 20,  # TPM2_ALG_SHA1
    0x000B: 32,  # TPM2_ALG_SHA256
    0x000C: 48,  # TPM2_ALG_SHA384
    0x000D: 64,  # TPM2_ALG_SHA512
    0x0012: 32,  # TPM2_ALG_SM3_256
}
_SYSTEMD_HASH_SIZES = {
    "sha1": 20,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
    "sm3-256": 32,
}
_MACHINE_ID = re.compile(r"^machine-id:([0-9a-f]{32})$")


class Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(RuntimeError):
    """The authority baseline event-log evidence failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityTcgEvent:
    pcr_index: int
    event_type: int
    sha256_digest: bytes
    event_data: bytes


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityFirmwareReplay:
    pcr_values: Tuple[Tuple[int, str], ...]
    selected_event_counts: Tuple[Tuple[int, int], ...]
    event_count: int
    startup_locality: int | None


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityBaselineReplay:
    pcr_values: Tuple[Tuple[int, str], ...]
    firmware_event_count: int
    systemd_event_count: int
    boot_id: str
    machine_id: str
    rootfs_measurement: str


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityEventLogEvidence:
    schema: str
    evidence_id: str
    collected_at_utc: int
    package_sha256: str
    package_deployment_id: str
    package_deployment_revision: int
    image_profile_sha256: str
    image_profile_id: str
    image_profile_revision: int
    firmware_event_log: bytes
    systemd_userspace_event_log: bytes
    raw_logs_bound: bool = field(default=True, init=False)
    package_signature_verified: bool = field(default=False, init=False)
    firmware_event_log_replay_proven: bool = field(default=False, init=False)
    userspace_event_log_replay_proven: bool = field(default=False, init=False)
    baseline_event_log_replay_proven: bool = field(default=False, init=False)
    component_measurements_proven: bool = field(default=False, init=False)
    measured_boot_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityVerifiedEventLogEvidence:
    evidence: Nano3FixtureK230MonotonicAuthorityEventLogEvidence
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile
    replay: Nano3FixtureK230MonotonicAuthorityBaselineReplay
    package_signature_verified: bool = field(default=True, init=False)
    firmware_event_log_replay_proven: bool = field(default=True, init=False)
    userspace_event_log_replay_proven: bool = field(default=True, init=False)
    baseline_event_log_replay_proven: bool = field(default=True, init=False)
    component_measurements_proven: bool = field(default=False, init=False)
    measured_boot_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _fail(message: str) -> None:
    raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(message)


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        _fail(f"{context} must be a lowercase nonzero SHA-256")
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        _fail(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        _fail(f"{context} must be a canonical nonzero UUID")
    return value


def _exact_mapping(value: object, keys: set[str], context: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != keys:
        _fail(f"{context} fields differ")
    return value


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail(f"event-log evidence contains duplicate JSON key {key!r}")
        result[key] = value
    return result


def _canonical(value: object) -> bytes:
    try:
        raw = (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
            "event-log evidence cannot be canonicalized"
        ) from exc
    if not 0 < len(raw) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_EVENT_LOG_EVIDENCE_BYTES:
        _fail("event-log evidence exceeds its byte bound")
    return raw


def _bounded_log(value: object, *, maximum: int, context: str) -> bytes:
    if type(value) is not bytes or not 0 < len(value) <= maximum:
        _fail(f"{context} bytes are empty or oversized")
    return value


def _package_context(
    *, package_bytes: bytes, pinned_deployment_authority_public_key: bytes
):
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        )
        payloads = dict(loaded.package.payloads)
        profile_bytes = payloads["image_profile"]
        package_profile = loaded.package.envelope.profile
        image_profile = parse_nano3_fixture_k230_monotonic_authority_image_profile(
            profile_bytes=profile_bytes,
            expected_authority_id=package_profile.authority_id,
            expected_journal_generation_id=package_profile.journal_generation_id,
        )
    except (
        KeyError,
        Nano3FixtureK230MonotonicAuthorityPackageError,
        Nano3FixtureK230MonotonicAuthorityImageProfileError,
    ) as exc:
        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
            f"authority package failed closed before event-log replay: {exc}"
        ) from exc
    return loaded, profile_bytes, image_profile


def _claims() -> dict[str, bool]:
    return {
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "baseline_event_log_replay_proven": False,
        "component_measurements_proven": False,
        "deployed_authority_proven": False,
        "firmware_event_log_replay_proven": False,
        "measured_boot_proven": False,
        "package_signature_verified": False,
        "userspace_event_log_replay_proven": False,
    }


def _mapping(
    evidence: Nano3FixtureK230MonotonicAuthorityEventLogEvidence,
) -> dict[str, object]:
    return {
        "schema": evidence.schema,
        "evidence_id": evidence.evidence_id,
        "collected_at_utc": evidence.collected_at_utc,
        "package": {
            "sha256": evidence.package_sha256,
            "deployment_id": evidence.package_deployment_id,
            "deployment_revision": evidence.package_deployment_revision,
        },
        "image_profile": {
            "sha256": evidence.image_profile_sha256,
            "image_profile_id": evidence.image_profile_id,
            "image_profile_revision": evidence.image_profile_revision,
        },
        "pcr_policy": {
            "bank": "sha256",
            "selection": list(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION),
            "baseline_semantics": "before-deployment-package-and-journal-storage-events",
        },
        "logs": {
            "firmware_tcg_efi_event2": {
                "path": "/sys/kernel/security/tpm0/binary_bios_measurements",
                "size_bytes": len(evidence.firmware_event_log),
                "sha256": hashlib.sha256(evidence.firmware_event_log).hexdigest(),
                "bytes_b64": base64.b64encode(evidence.firmware_event_log).decode("ascii"),
            },
            "systemd_userspace_json_seq": {
                "path": "/run/log/systemd/tpm2-measure.log",
                "size_bytes": len(evidence.systemd_userspace_event_log),
                "sha256": hashlib.sha256(evidence.systemd_userspace_event_log).hexdigest(),
                "bytes_b64": base64.b64encode(evidence.systemd_userspace_event_log).decode(
                    "ascii"
                ),
            },
        },
        "requirements": {
            "exact_eof": True,
            "firmware_crypto_agile_event2": True,
            "independent_sha256_replay": True,
            "raw_logs_bound": True,
            "systemd_rfc7464_json_seq": True,
        },
        "claims": _claims(),
    }


def canonical_nano3_fixture_k230_monotonic_authority_event_log_evidence_bytes(
    evidence: Nano3FixtureK230MonotonicAuthorityEventLogEvidence,
) -> bytes:
    if type(evidence) is not Nano3FixtureK230MonotonicAuthorityEventLogEvidence:
        _fail("exact event-log evidence is required")
    if evidence.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_EVENT_LOG_EVIDENCE_SCHEMA:
        _fail("event-log evidence schema differs")
    _uuid(evidence.evidence_id, "event-log evidence ID")
    if type(evidence.collected_at_utc) is not int or not 1 <= evidence.collected_at_utc <= 0x7FFF_FFFF_FFFF_FFFF:
        _fail("event-log collection time is invalid")
    _sha256(evidence.package_sha256, "authority package")
    _uuid(evidence.package_deployment_id, "package deployment ID")
    if type(evidence.package_deployment_revision) is not int or not 1 <= evidence.package_deployment_revision <= 0xFFFF:
        _fail("package deployment revision is invalid")
    _sha256(evidence.image_profile_sha256, "authority image profile")
    _uuid(evidence.image_profile_id, "image profile ID")
    if type(evidence.image_profile_revision) is not int or not 1 <= evidence.image_profile_revision <= 0xFFFF:
        _fail("image profile revision is invalid")
    _bounded_log(
        evidence.firmware_event_log,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_FIRMWARE_EVENT_LOG_BYTES,
        context="firmware event log",
    )
    _bounded_log(
        evidence.systemd_userspace_event_log,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_USERSPACE_EVENT_LOG_BYTES,
        context="systemd userspace event log",
    )
    if evidence.raw_logs_bound is not True or any(
        getattr(evidence, name)
        for name in (
            "package_signature_verified",
            "firmware_event_log_replay_proven",
            "userspace_event_log_replay_proven",
            "baseline_event_log_replay_proven",
            "component_measurements_proven",
            "measured_boot_proven",
            "deployed_authority_proven",
            "authorizes_device_contact",
            "authorizes_mutation",
        )
    ):
        _fail("event-log evidence contains runtime claims")
    return _canonical(_mapping(evidence))


def build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    evidence_id: str,
    collected_at_utc: int,
    firmware_event_log: bytes,
    systemd_userspace_event_log: bytes,
) -> bytes:
    loaded, image_profile_bytes, image_profile = _package_context(
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
    )
    package_profile = loaded.package.envelope.profile
    evidence = Nano3FixtureK230MonotonicAuthorityEventLogEvidence(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_EVENT_LOG_EVIDENCE_SCHEMA,
        evidence_id=evidence_id,
        collected_at_utc=collected_at_utc,
        package_sha256=hashlib.sha256(package_bytes).hexdigest(),
        package_deployment_id=package_profile.deployment_id,
        package_deployment_revision=package_profile.deployment_revision,
        image_profile_sha256=hashlib.sha256(image_profile_bytes).hexdigest(),
        image_profile_id=image_profile.image_profile_id,
        image_profile_revision=image_profile.image_profile_revision,
        firmware_event_log=firmware_event_log,
        systemd_userspace_event_log=systemd_userspace_event_log,
    )
    return canonical_nano3_fixture_k230_monotonic_authority_event_log_evidence_bytes(evidence)


def _read_u16(raw: bytes, offset: int, context: str) -> tuple[int, int]:
    if offset + 2 > len(raw):
        _fail(f"{context} is truncated")
    return struct.unpack_from("<H", raw, offset)[0], offset + 2


def _read_u32(raw: bytes, offset: int, context: str) -> tuple[int, int]:
    if offset + 4 > len(raw):
        _fail(f"{context} is truncated")
    return struct.unpack_from("<I", raw, offset)[0], offset + 4


def _read_bytes(raw: bytes, offset: int, size: int, context: str) -> tuple[bytes, int]:
    if size < 0 or offset + size > len(raw):
        _fail(f"{context} is truncated")
    return raw[offset : offset + size], offset + size


def _parse_spec_id(raw: bytes) -> tuple[dict[int, int], int]:
    if len(raw) < 32:
        _fail("firmware event log is shorter than its legacy SpecID header")
    pcr_index, event_type = struct.unpack_from("<II", raw, 0)
    digest = raw[8:28]
    event_size = struct.unpack_from("<I", raw, 28)[0]
    if pcr_index != 0 or event_type != _EV_NO_ACTION or digest != b"\x00" * 20:
        _fail("firmware event log does not begin with an exact SpecID event")
    event_data, offset = _read_bytes(raw, 32, event_size, "SpecID event data")
    if len(event_data) < 29 or event_data[:16] != _SPEC_ID_SIGNATURE:
        _fail("firmware event log SpecID Event03 header differs")
    spec_minor, spec_major, _errata, uintn_size = event_data[20:24]
    if spec_major != 2 or spec_minor != 0 or uintn_size not in (1, 2):
        _fail("firmware event log SpecID version or UINTN size differs")
    algorithm_count = struct.unpack_from("<I", event_data, 24)[0]
    if not 1 <= algorithm_count <= 16:
        _fail("firmware event log SpecID algorithm count is invalid")
    position = 28
    algorithms: dict[int, int] = {}
    for _ in range(algorithm_count):
        if position + 4 > len(event_data):
            _fail("firmware event log SpecID algorithm table is truncated")
        algorithm, size = struct.unpack_from("<HH", event_data, position)
        position += 4
        if algorithm in algorithms or not 1 <= size <= 64:
            _fail("firmware event log SpecID algorithm table is ambiguous")
        known = _HASH_ALGORITHM_SIZES.get(algorithm)
        if known is not None and size != known:
            _fail("firmware event log SpecID digest size differs from its algorithm")
        algorithms[algorithm] = size
    if position >= len(event_data):
        _fail("firmware event log SpecID vendor size is missing")
    vendor_size = event_data[position]
    position += 1
    if position + vendor_size != len(event_data):
        _fail("firmware event log SpecID vendor data or exact EOF differs")
    if algorithms.get(_TPM2_ALG_SHA256) != 32:
        _fail("firmware event log lacks an exact SHA-256 bank")
    return algorithms, offset


def replay_nano3_fixture_k230_monotonic_authority_firmware_event_log(
    firmware_event_log: bytes,
) -> Nano3FixtureK230MonotonicAuthorityFirmwareReplay:
    raw = _bounded_log(
        firmware_event_log,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_FIRMWARE_EVENT_LOG_BYTES,
        context="firmware event log",
    )
    algorithms, offset = _parse_spec_id(raw)
    algorithm_order = tuple(algorithms)
    selected = NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION
    pcr_values = {index: b"\x00" * 32 for index in selected}
    counts = {index: 0 for index in selected}
    event_count = 0
    startup_locality = None
    pcr0_extended = False
    hcrtm_seen = False
    while offset < len(raw):
        event_count += 1
        if event_count > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_TCG_EVENTS:
            _fail("firmware event log event count exceeds its bound")
        pcr_index, offset = _read_u32(raw, offset, "TCG Event2 PCR index")
        event_type, offset = _read_u32(raw, offset, "TCG Event2 event type")
        digest_count, offset = _read_u32(raw, offset, "TCG Event2 digest count")
        if pcr_index > 23 or digest_count != len(algorithm_order):
            _fail("TCG Event2 PCR index or digest count differs")
        digests: dict[int, bytes] = {}
        observed_order = []
        for _ in range(digest_count):
            algorithm, offset = _read_u16(raw, offset, "TCG Event2 digest algorithm")
            if algorithm not in algorithms or algorithm in digests:
                _fail("TCG Event2 digest algorithm is undeclared or duplicated")
            digest, offset = _read_bytes(
                raw,
                offset,
                algorithms[algorithm],
                "TCG Event2 digest",
            )
            observed_order.append(algorithm)
            digests[algorithm] = digest
        if tuple(observed_order) != algorithm_order:
            _fail("TCG Event2 digest algorithm order differs from SpecID")
        event_size, offset = _read_u32(raw, offset, "TCG Event2 event size")
        if event_size > 1024 * 1024:
            _fail("TCG Event2 event data exceeds its bound")
        event_data, offset = _read_bytes(raw, offset, event_size, "TCG Event2 event data")
        sha256_digest = digests[_TPM2_ALG_SHA256]
        if event_type == _EV_EFI_HCRTM_EVENT:
            if pcr_index != 0 or hcrtm_seen or event_data != b"HCRTM":
                _fail("TCG Event2 H-CRTM event is invalid or duplicated")
            hcrtm_seen = True
            if 0 in pcr_values:
                pcr_values[0] = pcr_values[0][:-1] + b"\x04"
        elif (
            event_type == _EV_NO_ACTION
            and pcr_index == 0
            and not hcrtm_seen
            and event_data.startswith(_STARTUP_LOCALITY_SIGNATURE)
        ):
            if (
                startup_locality is not None
                or pcr0_extended
                or len(event_data) != len(_STARTUP_LOCALITY_SIGNATURE) + 1
                or event_data[-1] > 4
            ):
                _fail("TCG Event2 StartupLocality event is invalid or too late")
            startup_locality = event_data[-1]
            if startup_locality > 0 and 0 in pcr_values:
                pcr_values[0] = pcr_values[0][:-1] + bytes((startup_locality,))
        if event_type != _EV_NO_ACTION and pcr_index in pcr_values:
            pcr_values[pcr_index] = hashlib.sha256(
                pcr_values[pcr_index] + sha256_digest
            ).digest()
            counts[pcr_index] += 1
            if pcr_index == 0:
                pcr0_extended = True
    for index in (0, 2, 4, 7, 11):
        if counts[index] == 0:
            _fail(f"firmware event log has no SHA-256 extension for selected PCR {index}")
    return Nano3FixtureK230MonotonicAuthorityFirmwareReplay(
        pcr_values=tuple((index, pcr_values[index].hex()) for index in selected),
        selected_event_counts=tuple((index, counts[index]) for index in selected),
        event_count=event_count,
        startup_locality=startup_locality,
    )


def _systemd_records(raw: bytes) -> Tuple[Mapping[str, object], ...]:
    if not raw.startswith(b"\x1e"):
        _fail("systemd userspace event log is not RFC 7464 JSON text sequences")
    records = []
    for encoded in raw.split(b"\x1e")[1:]:
        if not encoded.endswith(b"\n") or b"\n" in encoded[:-1] or b"\r" in encoded:
            _fail("systemd userspace event record framing differs")
        if len(records) >= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_SYSTEMD_EVENTS:
            _fail("systemd userspace event count exceeds its bound")
        try:
            value = json.loads(
                encoded[:-1].decode("utf-8"), object_pairs_hook=_duplicate_pairs
            )
        except Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
                f"systemd userspace event JSON is invalid: {exc}"
            ) from exc
        if type(value) is not dict:
            _fail("systemd userspace event is not an object")
        records.append(value)
    if not records:
        _fail("systemd userspace event log is empty")
    return tuple(records)


def _systemd_digest(record: Mapping[str, object]) -> bytes:
    digests = record.get("digests")
    if type(digests) is not list or not digests:
        _fail("systemd userspace event digests are invalid")
    result = None
    seen = set()
    for item in digests:
        digest = _exact_mapping(item, {"hashAlg", "digest"}, "systemd digest")
        algorithm = digest["hashAlg"]
        encoded = digest["digest"]
        if type(algorithm) is not str or algorithm not in _SYSTEMD_HASH_SIZES or algorithm in seen:
            _fail("systemd userspace event digest algorithm differs or repeats")
        if (
            type(encoded) is not str
            or len(encoded) != _SYSTEMD_HASH_SIZES[algorithm] * 2
            or any(character not in "0123456789abcdef" for character in encoded)
        ):
            _fail("systemd userspace event digest bytes differ")
        seen.add(algorithm)
        if algorithm == "sha256":
            result = bytes.fromhex(encoded)
    if result is None:
        _fail("systemd userspace event lacks a SHA-256 digest")
    return result


def _replay_systemd_userspace_log(
    *,
    raw: bytes,
    firmware: Nano3FixtureK230MonotonicAuthorityFirmwareReplay,
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
) -> Nano3FixtureK230MonotonicAuthorityBaselineReplay:
    records = _systemd_records(raw)
    pcr_values = {index: bytes.fromhex(value) for index, value in firmware.pcr_values}
    phase_values = []
    pcr15_types = []
    boot_id = None
    last_timestamp = -1
    machine_id = None
    rootfs_measurement = None
    selected_count = 0
    for record in records:
        keys = set(record)
        if keys not in (
            {"pcr", "digests", "content_type", "content"},
            {"nv_index", "digests", "content_type", "content"},
        ):
            _fail("systemd userspace event fields differ")
        if record["content_type"] != "systemd" or type(record["content"]) is not dict:
            _fail("systemd userspace event content type differs")
        digest = _systemd_digest(record)
        if "pcr" not in record:
            if type(record["nv_index"]) is not int or not 0 <= record["nv_index"] <= 0xFFFF_FFFF:
                _fail("systemd userspace NvPCR index is invalid")
            continue
        pcr_index = record["pcr"]
        if type(pcr_index) is not int or not 0 <= pcr_index <= 23:
            _fail("systemd userspace PCR index is invalid")
        if pcr_index not in pcr_values:
            continue
        if pcr_index not in (11, 15):
            _fail(f"systemd userspace event unexpectedly extends selected PCR {pcr_index}")
        content = _exact_mapping(
            record["content"],
            {"bootId", "eventType", "string", "timestamp"},
            "selected systemd event content",
        )
        try:
            current_boot_id = str(uuid.UUID(content["bootId"]))
        except (AttributeError, TypeError, ValueError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
                "selected systemd event boot ID is invalid"
            ) from exc
        if current_boot_id != content["bootId"] or current_boot_id == str(uuid.UUID(int=0)):
            _fail("selected systemd event boot ID is not canonical and nonzero")
        if boot_id is None:
            boot_id = current_boot_id
        elif current_boot_id != boot_id:
            _fail("selected systemd events span more than one boot ID")
        timestamp = content["timestamp"]
        if type(timestamp) is not int or timestamp < 0 or timestamp < last_timestamp:
            _fail("selected systemd event timestamps are invalid or out of order")
        last_timestamp = timestamp
        event_type = content["eventType"]
        measured_string = content["string"]
        if type(event_type) is not str or type(measured_string) is not str:
            _fail("selected systemd event description is invalid")
        try:
            measured_bytes = measured_string.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
                "selected systemd event string is invalid UTF-8"
            ) from exc
        if hashlib.sha256(measured_bytes).digest() != digest:
            _fail("selected systemd event digest differs from its measured string")
        if pcr_index == 11:
            if event_type != "phase":
                _fail("PCR 11 userspace event is not a boot phase")
            phase_values.append(measured_string)
        else:
            if event_type == "machine-id":
                match = _MACHINE_ID.fullmatch(measured_string)
                if match is None or machine_id is not None:
                    _fail("PCR 15 machine ID event is invalid or duplicated")
                machine_id = match.group(1)
            elif event_type == "filesystem":
                parts = measured_string.split(":")
                if (
                    rootfs_measurement is not None
                    or len(parts) != 7
                    or parts[0] != "file-system"
                    or parts[2] != image_profile.rootfs_uuid
                ):
                    _fail("PCR 15 root filesystem event differs from the image profile")
                for value in parts[4:6]:
                    try:
                        parsed = uuid.UUID(value)
                    except ValueError as exc:
                        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
                            "PCR 15 root filesystem GPT identity is invalid"
                        ) from exc
                    if parsed.int == 0 or str(parsed) != value:
                        _fail("PCR 15 root filesystem GPT identity is not canonical")
                rootfs_measurement = measured_string
            else:
                _fail("PCR 15 userspace event type is outside the authority baseline")
            pcr15_types.append(event_type)
        pcr_values[pcr_index] = hashlib.sha256(pcr_values[pcr_index] + digest).digest()
        selected_count += 1
    if tuple(phase_values) != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES:
        _fail("PCR 11 userspace boot phases differ from the image contract")
    if sorted(pcr15_types) != ["filesystem", "machine-id"]:
        _fail("PCR 15 userspace baseline event set differs")
    if boot_id is None or machine_id is None or rootfs_measurement is None:
        _fail("systemd userspace baseline evidence is incomplete")
    return Nano3FixtureK230MonotonicAuthorityBaselineReplay(
        pcr_values=tuple((index, pcr_values[index].hex()) for index in pcr_values),
        firmware_event_count=firmware.event_count,
        systemd_event_count=selected_count,
        boot_id=boot_id,
        machine_id=machine_id,
        rootfs_measurement=rootfs_measurement,
    )


def _decode_log(value: object, *, maximum: int, context: str) -> bytes:
    item = _exact_mapping(value, {"path", "size_bytes", "sha256", "bytes_b64"}, context)
    if type(item["path"]) is not str:
        _fail(f"{context} path is invalid")
    if type(item["size_bytes"]) is not int or not 1 <= item["size_bytes"] <= maximum:
        _fail(f"{context} size is invalid")
    try:
        raw = base64.b64decode(item["bytes_b64"], validate=True)
    except (TypeError, ValueError, binascii.Error) as exc:
        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
            f"{context} bytes are not canonical base64"
        ) from exc
    if (
        len(raw) != item["size_bytes"]
        or hashlib.sha256(raw).hexdigest() != _sha256(item["sha256"], context)
        or base64.b64encode(raw).decode("ascii") != item["bytes_b64"]
    ):
        _fail(f"{context} size, digest, or base64 differs")
    return raw


def _parse_evidence(raw: bytes) -> Nano3FixtureK230MonotonicAuthorityEventLogEvidence:
    if type(raw) is not bytes or not 0 < len(raw) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_EVENT_LOG_EVIDENCE_BYTES:
        _fail("event-log evidence bytes are invalid or oversized")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError(
            f"event-log evidence JSON is invalid: {exc}"
        ) from exc
    item = _exact_mapping(
        value,
        {
            "schema",
            "evidence_id",
            "collected_at_utc",
            "package",
            "image_profile",
            "pcr_policy",
            "logs",
            "requirements",
            "claims",
        },
        "event-log evidence",
    )
    package = _exact_mapping(
        item["package"], {"sha256", "deployment_id", "deployment_revision"}, "package"
    )
    profile = _exact_mapping(
        item["image_profile"],
        {"sha256", "image_profile_id", "image_profile_revision"},
        "image profile",
    )
    policy = _exact_mapping(
        item["pcr_policy"], {"bank", "selection", "baseline_semantics"}, "PCR policy"
    )
    if policy != {
        "bank": "sha256",
        "selection": list(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION),
        "baseline_semantics": "before-deployment-package-and-journal-storage-events",
    }:
        _fail("event-log evidence PCR policy differs")
    logs = _exact_mapping(
        item["logs"],
        {"firmware_tcg_efi_event2", "systemd_userspace_json_seq"},
        "event logs",
    )
    firmware = _decode_log(
        logs["firmware_tcg_efi_event2"],
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_FIRMWARE_EVENT_LOG_BYTES,
        context="firmware event log",
    )
    userspace = _decode_log(
        logs["systemd_userspace_json_seq"],
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_USERSPACE_EVENT_LOG_BYTES,
        context="systemd userspace event log",
    )
    if item["requirements"] != {
        "exact_eof": True,
        "firmware_crypto_agile_event2": True,
        "independent_sha256_replay": True,
        "raw_logs_bound": True,
        "systemd_rfc7464_json_seq": True,
    } or item["claims"] != _claims():
        _fail("event-log evidence requirements or claims differ")
    evidence = Nano3FixtureK230MonotonicAuthorityEventLogEvidence(
        schema=item["schema"],
        evidence_id=item["evidence_id"],
        collected_at_utc=item["collected_at_utc"],
        package_sha256=package["sha256"],
        package_deployment_id=package["deployment_id"],
        package_deployment_revision=package["deployment_revision"],
        image_profile_sha256=profile["sha256"],
        image_profile_id=profile["image_profile_id"],
        image_profile_revision=profile["image_profile_revision"],
        firmware_event_log=firmware,
        systemd_userspace_event_log=userspace,
    )
    if canonical_nano3_fixture_k230_monotonic_authority_event_log_evidence_bytes(evidence) != raw:
        _fail("event-log evidence is not canonical")
    return evidence


def verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
    *,
    evidence_bytes: bytes,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityVerifiedEventLogEvidence:
    evidence = _parse_evidence(evidence_bytes)
    loaded, image_profile_bytes, image_profile = _package_context(
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
    )
    package_profile = loaded.package.envelope.profile
    if (
        evidence.package_sha256 != hashlib.sha256(package_bytes).hexdigest()
        or evidence.package_deployment_id != package_profile.deployment_id
        or evidence.package_deployment_revision != package_profile.deployment_revision
        or evidence.image_profile_sha256 != hashlib.sha256(image_profile_bytes).hexdigest()
        or evidence.image_profile_id != image_profile.image_profile_id
        or evidence.image_profile_revision != image_profile.image_profile_revision
    ):
        _fail("event-log evidence differs from its signed package or image profile")
    firmware = replay_nano3_fixture_k230_monotonic_authority_firmware_event_log(
        evidence.firmware_event_log
    )
    replay = _replay_systemd_userspace_log(
        raw=evidence.systemd_userspace_event_log,
        firmware=firmware,
        image_profile=image_profile,
    )
    expected = tuple((item.index, item.sha256) for item in image_profile.baseline_pcrs)
    if replay.pcr_values != expected:
        _fail("replayed baseline PCRs differ from the signed image profile")
    return Nano3FixtureK230MonotonicAuthorityVerifiedEventLogEvidence(
        evidence=evidence,
        image_profile=image_profile,
        replay=replay,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_EVENT_LOG_EVIDENCE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_FIRMWARE_EVENT_LOG_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_USERSPACE_EVENT_LOG_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_EVENT_LOG_EVIDENCE_BYTES",
    "Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError",
    "Nano3FixtureK230MonotonicAuthorityTcgEvent",
    "Nano3FixtureK230MonotonicAuthorityFirmwareReplay",
    "Nano3FixtureK230MonotonicAuthorityBaselineReplay",
    "Nano3FixtureK230MonotonicAuthorityEventLogEvidence",
    "Nano3FixtureK230MonotonicAuthorityVerifiedEventLogEvidence",
    "canonical_nano3_fixture_k230_monotonic_authority_event_log_evidence_bytes",
    "build_nano3_fixture_k230_monotonic_authority_event_log_evidence",
    "replay_nano3_fixture_k230_monotonic_authority_firmware_event_log",
    "verify_nano3_fixture_k230_monotonic_authority_event_log_evidence",
]
