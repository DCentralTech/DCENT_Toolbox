# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed live proof for Nano 3 protected stock-owner coexistence.

The canonical record contains observations only.  It intentionally contains
no pool payout address and no signature: a K230 release manifest must hash and
sign the exact record bytes.  This verifier compares every authority-bearing
identity and limit to caller-supplied release/qualification expectations, then
parses and cross-checks every typed evidence file.  It performs no device or
network I/O.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Mapping, Sequence, Tuple, Union


NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA = "dcent.nano3.protected-coexistence-live-proof.v2"
NANO3_PROTECTED_EVIDENCE_SCHEMA = "dcent.nano3.protected-coexistence-evidence.v1"
NANO3_PROTECTED_COEXISTENCE_SCOPE = "nano3-protected-coexistence"

NANO3_PROTECTED_PROOF_EVIDENCE_TYPES = frozenset(
    {
        "boot-identity",
        "mining-share-window",
        "payout-address-validation",
        "post-hash-ssh-management",
        "stock-btcminer-runtime",
        "thermal-fan-snapshot",
    }
)

MAX_NANO3_PROTECTED_PROOF_BYTES = 256 * 1024
MAX_NANO3_PROTECTED_EVIDENCE_FILES = len(NANO3_PROTECTED_PROOF_EVIDENCE_TYPES)
MAX_NANO3_PROTECTED_EVIDENCE_FILE_BYTES = 64 * 1024
MAX_NANO3_PROTECTED_EVIDENCE_TOTAL_BYTES = (
    MAX_NANO3_PROTECTED_EVIDENCE_FILES * MAX_NANO3_PROTECTED_EVIDENCE_FILE_BYTES
)
MAX_NANO3_PROTECTED_PROOF_AGE_S = 7 * 24 * 60 * 60
MAX_NANO3_PROTECTED_OBSERVATION_DURATION_S = 24 * 60 * 60
MAX_NANO3_PROTECTED_HASHRATE_HS = 100_000_000_000_000_000
MIN_NANO3_PROTECTED_HASHRATE_HS = 1_000_000_000_000
MIN_NANO3_PROTECTED_ACCEPTED_SHARE_DELTA = 2
MAX_NANO3_PROTECTED_REJECTED_SHARES = 0
MAX_NANO3_PROTECTED_HARDWARE_ERRORS = 0
MAX_NANO3_PROTECTED_FAN_RPM = 100_000
MIN_NANO3_PROTECTED_TEMPERATURE_MILLIC = -40_000
MAX_NANO3_PROTECTED_TEMPERATURE_MILLIC = 250_000
MAX_COUNTER_VALUE = 0x7FFF_FFFF_FFFF_FFFF

_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "example",
    "not approved",
    "not-approved",
    "not_approved",
    "pending",
    "placeholder",
    "tbd",
    "to-be-determined",
    "to_be_determined",
    "unapproved",
    "unknown",
    "unverified",
)


class Nano3ProtectedCoexistenceProofError(RuntimeError):
    """A protected-coexistence live proof failed closed."""


@dataclass(frozen=True)
class Nano3ProtectedExpectedBindings:
    image_sha256: str
    qualification_sha256: str
    candidate_manifest_sha256: str
    candidate_release_generation: int
    candidate_release_phase: str
    deployment_permit_id: str
    deployment_permit_sha256: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    capture_challenge: str
    kernel_release: str
    rootfs_slot: str
    btcminer_executable_sha256: str
    btcminer_process_owner: str


@dataclass(frozen=True)
class Nano3ProtectedQualificationEnvelope:
    minimum_fan_rpm: int
    maximum_inlet_temperature_millic: int
    maximum_outlet_temperature_millic: int


@dataclass(frozen=True)
class Nano3ProtectedVerificationWindow:
    verification_time_utc: int
    maximum_proof_age_s: int
    minimum_observation_duration_s: int
    maximum_observation_duration_s: int


@dataclass(frozen=True)
class Nano3ProtectedProofBindings:
    image_sha256: str
    qualification_sha256: str
    candidate_manifest_sha256: str
    candidate_release_generation: int
    candidate_release_phase: str
    deployment_permit_id: str
    deployment_permit_sha256: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    capture_challenge: str


@dataclass(frozen=True)
class Nano3ProtectedBootObservation:
    boot_id: str
    observed_at_utc: int
    kernel_release: str
    rootfs_slot: str


@dataclass(frozen=True)
class Nano3ProtectedStockRuntimeObservation:
    observed_at_utc: int
    btcminer_executable_sha256: str
    btcminer_process_owner: str
    stock_btcminer_owner_confirmed: bool
    dcentrald_autostart_disabled: bool


@dataclass(frozen=True)
class Nano3ProtectedMiningObservation:
    observation_started_at_utc: int
    observation_ended_at_utc: int
    payout_address_valid: bool
    accepted_shares_start: int
    accepted_shares_end: int
    rejected_shares: int
    hardware_errors: int
    hashrate_hs: int


@dataclass(frozen=True)
class Nano3ProtectedManagementObservation:
    observed_at_utc: int
    ssh_responsive_after_hashing: bool
    fan_rpm: int
    inlet_temperature_millic: int
    outlet_temperature_millic: int


@dataclass(frozen=True)
class Nano3ProtectedProofEvidence:
    evidence_type: str
    evidence_id: str
    filename: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class Nano3ProtectedCoexistenceProof:
    schema: str
    proof_id: str
    bindings: Nano3ProtectedProofBindings
    boot: Nano3ProtectedBootObservation
    stock_runtime: Nano3ProtectedStockRuntimeObservation
    mining: Nano3ProtectedMiningObservation
    management: Nano3ProtectedManagementObservation
    evidence: Tuple[Nano3ProtectedProofEvidence, ...]


@dataclass(frozen=True)
class Nano3ProtectedCoexistenceProofVerification:
    proof: Nano3ProtectedCoexistenceProof
    scope: str
    proof_sha256: str
    accepted_share_delta: int
    observation_duration_s: int
    evidence_total_bytes: int
    evidence_files_verified: Tuple[str, ...]
    device_contact: str = "none"


def _reject_duplicate_json_keys(
    pairs: Iterable[Tuple[str, object]],
) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3ProtectedCoexistenceProofError(f"protected proof repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer_json_number(value: str) -> object:
    raise Nano3ProtectedCoexistenceProofError(
        f"protected proof uses non-integer JSON number {value!r}"
    )


def canonical_nano3_protected_coexistence_proof_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Return strict canonical ASCII JSON terminated by one newline."""

    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof cannot be serialized canonically: {exc}"
        ) from exc
    return f"{encoded}\n".encode("ascii")


def canonical_nano3_protected_evidence_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Return canonical bytes for one typed evidence record."""

    return canonical_nano3_protected_coexistence_proof_bytes(record)


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3ProtectedCoexistenceProofError(f"protected proof {context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], required: Sequence[str], context: str) -> None:
    required_set = set(required)
    observed = set(value)
    if observed != required_set:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} keys mismatch: "
            f"missing={sorted(required_set - observed)}, "
            f"unknown={sorted(observed - required_set)}"
        )


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} must be lowercase SHA-256"
        )
    return value


def _require_capture_challenge(value: object, context: str) -> str:
    challenge = _require_sha256(value, context)
    if challenge == "0" * 64:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} must be a nonzero 256-bit capture challenge"
        )
    return challenge


def _contains_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _require_text(
    value: object,
    context: str,
    *,
    maximum_length: int = 256,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum_length
        or value != value.strip()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        or _contains_placeholder(value)
    ):
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} must be bounded printable non-placeholder ASCII"
        )
    return value


def _require_filename(value: object, context: str) -> str:
    filename = _require_text(value, context, maximum_length=255)
    if (
        filename in {".", ".."}
        or filename[0] in {".", " "}
        or filename[-1] in {".", " "}
        or any(character in '<>:"/\\|?*' for character in filename)
        or Path(filename).name != filename
    ):
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof {context} must be a portable evidence basename"
        )
    return filename


def _require_epoch(value: object, context: str) -> int:
    return _require_integer(value, context, minimum=1, maximum=MAX_COUNTER_VALUE)


def _parse_bindings(value: object) -> Nano3ProtectedProofBindings:
    item = _require_object(value, "bindings")
    _require_exact_keys(
        item,
        (
            "image_sha256",
            "qualification_sha256",
            "candidate_manifest_sha256",
            "candidate_release_generation",
            "candidate_release_phase",
            "deployment_permit_id",
            "deployment_permit_sha256",
            "model",
            "model_profile_revision",
            "hardware_revision",
            "unit_asset_id",
            "capture_challenge",
        ),
        "bindings",
    )
    model = _require_text(item["model"], "bindings.model")
    if model != "nano3":
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof bindings.model must be exactly 'nano3'"
        )
    return Nano3ProtectedProofBindings(
        image_sha256=_require_sha256(item["image_sha256"], "bindings.image_sha256"),
        qualification_sha256=_require_sha256(
            item["qualification_sha256"], "bindings.qualification_sha256"
        ),
        candidate_manifest_sha256=_require_sha256(
            item["candidate_manifest_sha256"],
            "bindings.candidate_manifest_sha256",
        ),
        candidate_release_generation=_require_integer(
            item["candidate_release_generation"],
            "bindings.candidate_release_generation",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        candidate_release_phase=_require_text(
            item["candidate_release_phase"], "bindings.candidate_release_phase"
        ),
        deployment_permit_id=_require_text(
            item["deployment_permit_id"], "bindings.deployment_permit_id"
        ),
        deployment_permit_sha256=_require_sha256(
            item["deployment_permit_sha256"],
            "bindings.deployment_permit_sha256",
        ),
        model=model,
        model_profile_revision=_require_text(
            item["model_profile_revision"], "bindings.model_profile_revision"
        ),
        hardware_revision=_require_text(item["hardware_revision"], "bindings.hardware_revision"),
        unit_asset_id=_require_text(item["unit_asset_id"], "bindings.unit_asset_id"),
        capture_challenge=_require_capture_challenge(
            item["capture_challenge"], "bindings.capture_challenge"
        ),
    )


def _parse_boot(value: object) -> Nano3ProtectedBootObservation:
    item = _require_object(value, "boot")
    _require_exact_keys(
        item,
        ("boot_id", "observed_at_utc", "kernel_release", "rootfs_slot"),
        "boot",
    )
    boot_id = _require_text(item["boot_id"], "boot.boot_id", maximum_length=36)
    try:
        parsed_id = uuid.UUID(boot_id)
    except ValueError as exc:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof boot.boot_id must be a canonical UUID"
        ) from exc
    if parsed_id.int == 0 or str(parsed_id) != boot_id:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof boot.boot_id must be a nonzero lowercase canonical UUID"
        )
    rootfs_slot = _require_text(item["rootfs_slot"], "boot.rootfs_slot")
    if rootfs_slot not in {"rootfs_1", "rootfs_2"}:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof boot.rootfs_slot is not admitted"
        )
    return Nano3ProtectedBootObservation(
        boot_id=boot_id,
        observed_at_utc=_require_epoch(item["observed_at_utc"], "boot.observed_at_utc"),
        kernel_release=_require_text(item["kernel_release"], "boot.kernel_release"),
        rootfs_slot=rootfs_slot,
    )


def _parse_stock_runtime(value: object) -> Nano3ProtectedStockRuntimeObservation:
    item = _require_object(value, "stock_runtime")
    _require_exact_keys(
        item,
        (
            "observed_at_utc",
            "btcminer_executable_sha256",
            "btcminer_process_owner",
            "stock_btcminer_owner_confirmed",
            "dcentrald_autostart_disabled",
        ),
        "stock_runtime",
    )
    if item["stock_btcminer_owner_confirmed"] is not True:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof does not confirm stock btcminer ownership"
        )
    if item["dcentrald_autostart_disabled"] is not True:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof does not confirm dcentrald non-autostart"
        )
    return Nano3ProtectedStockRuntimeObservation(
        observed_at_utc=_require_epoch(item["observed_at_utc"], "stock_runtime.observed_at_utc"),
        btcminer_executable_sha256=_require_sha256(
            item["btcminer_executable_sha256"],
            "stock_runtime.btcminer_executable_sha256",
        ),
        btcminer_process_owner=_require_text(
            item["btcminer_process_owner"], "stock_runtime.btcminer_process_owner"
        ),
        stock_btcminer_owner_confirmed=True,
        dcentrald_autostart_disabled=True,
    )


def _parse_mining(value: object) -> Nano3ProtectedMiningObservation:
    item = _require_object(value, "mining")
    _require_exact_keys(
        item,
        (
            "observation_started_at_utc",
            "observation_ended_at_utc",
            "payout_address_valid",
            "accepted_shares_start",
            "accepted_shares_end",
            "rejected_shares",
            "hardware_errors",
            "hashrate_hs",
        ),
        "mining",
    )
    if item["payout_address_valid"] is not True:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof payout-address validation did not pass"
        )
    accepted_start = _require_integer(
        item["accepted_shares_start"],
        "mining.accepted_shares_start",
        minimum=0,
        maximum=MAX_COUNTER_VALUE,
    )
    accepted_end = _require_integer(
        item["accepted_shares_end"],
        "mining.accepted_shares_end",
        minimum=0,
        maximum=MAX_COUNTER_VALUE,
    )
    if accepted_end <= accepted_start:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof accepted shares did not increase"
        )
    return Nano3ProtectedMiningObservation(
        observation_started_at_utc=_require_epoch(
            item["observation_started_at_utc"],
            "mining.observation_started_at_utc",
        ),
        observation_ended_at_utc=_require_epoch(
            item["observation_ended_at_utc"], "mining.observation_ended_at_utc"
        ),
        payout_address_valid=True,
        accepted_shares_start=accepted_start,
        accepted_shares_end=accepted_end,
        rejected_shares=_require_integer(
            item["rejected_shares"],
            "mining.rejected_shares",
            minimum=0,
            maximum=MAX_COUNTER_VALUE,
        ),
        hardware_errors=_require_integer(
            item["hardware_errors"],
            "mining.hardware_errors",
            minimum=0,
            maximum=MAX_COUNTER_VALUE,
        ),
        hashrate_hs=_require_integer(
            item["hashrate_hs"],
            "mining.hashrate_hs",
            minimum=1,
            maximum=MAX_NANO3_PROTECTED_HASHRATE_HS,
        ),
    )


def _parse_management(value: object) -> Nano3ProtectedManagementObservation:
    item = _require_object(value, "management")
    _require_exact_keys(
        item,
        (
            "observed_at_utc",
            "ssh_responsive_after_hashing",
            "fan_rpm",
            "inlet_temperature_millic",
            "outlet_temperature_millic",
        ),
        "management",
    )
    if item["ssh_responsive_after_hashing"] is not True:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof SSH was not responsive after hashing"
        )
    inlet = _require_integer(
        item["inlet_temperature_millic"],
        "management.inlet_temperature_millic",
        minimum=MIN_NANO3_PROTECTED_TEMPERATURE_MILLIC,
        maximum=MAX_NANO3_PROTECTED_TEMPERATURE_MILLIC,
    )
    outlet = _require_integer(
        item["outlet_temperature_millic"],
        "management.outlet_temperature_millic",
        minimum=MIN_NANO3_PROTECTED_TEMPERATURE_MILLIC,
        maximum=MAX_NANO3_PROTECTED_TEMPERATURE_MILLIC,
    )
    if inlet > outlet:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof inlet temperature exceeds outlet temperature"
        )
    return Nano3ProtectedManagementObservation(
        observed_at_utc=_require_epoch(item["observed_at_utc"], "management.observed_at_utc"),
        ssh_responsive_after_hashing=True,
        fan_rpm=_require_integer(
            item["fan_rpm"],
            "management.fan_rpm",
            minimum=1,
            maximum=MAX_NANO3_PROTECTED_FAN_RPM,
        ),
        inlet_temperature_millic=inlet,
        outlet_temperature_millic=outlet,
    )


def _parse_evidence(value: object) -> Tuple[Nano3ProtectedProofEvidence, ...]:
    if not isinstance(value, list):
        raise Nano3ProtectedCoexistenceProofError("protected proof evidence must be an array")
    if len(value) != MAX_NANO3_PROTECTED_EVIDENCE_FILES:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence must contain exactly one file per required type"
        )
    parsed = []
    ids = set()
    filenames = set()
    evidence_types = set()
    for index, raw in enumerate(value):
        item = _require_object(raw, f"evidence[{index}]")
        _require_exact_keys(
            item,
            ("evidence_type", "evidence_id", "filename", "sha256", "size_bytes"),
            f"evidence[{index}]",
        )
        evidence_type = _require_text(item["evidence_type"], f"evidence[{index}].evidence_type")
        if evidence_type not in NANO3_PROTECTED_PROOF_EVIDENCE_TYPES:
            raise Nano3ProtectedCoexistenceProofError(
                f"protected proof evidence type {evidence_type!r} is not admitted"
            )
        evidence_id = _require_text(
            item["evidence_id"], f"evidence[{index}].evidence_id", maximum_length=128
        )
        filename = _require_filename(item["filename"], f"evidence[{index}].filename")
        if (
            evidence_type in evidence_types
            or evidence_id in ids
            or filename in filenames
        ):
            raise Nano3ProtectedCoexistenceProofError(
                "protected proof evidence types, IDs, and filenames must be unique"
            )
        evidence_types.add(evidence_type)
        ids.add(evidence_id)
        filenames.add(filename)
        parsed.append(
            Nano3ProtectedProofEvidence(
                evidence_type=evidence_type,
                evidence_id=evidence_id,
                filename=filename,
                sha256=_require_sha256(item["sha256"], f"evidence[{index}].sha256"),
                size_bytes=_require_integer(
                    item["size_bytes"],
                    f"evidence[{index}].size_bytes",
                    minimum=1,
                    maximum=MAX_NANO3_PROTECTED_EVIDENCE_FILE_BYTES,
                ),
            )
        )
    sort_key = lambda item: (item.evidence_type, item.evidence_id, item.filename)
    if parsed != sorted(parsed, key=sort_key):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence index is not in canonical type/id/filename order"
        )
    if evidence_types != NANO3_PROTECTED_PROOF_EVIDENCE_TYPES:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence type set is incomplete"
        )
    if sum(item.size_bytes for item in parsed) > MAX_NANO3_PROTECTED_EVIDENCE_TOTAL_BYTES:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence declared total exceeds the admitted bound"
        )
    return tuple(parsed)


def parse_nano3_protected_coexistence_proof(
    record_bytes: bytes,
) -> Nano3ProtectedCoexistenceProof:
    """Parse canonical proof bytes into typed, non-authorizing facts."""

    if not isinstance(record_bytes, bytes):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof record must be supplied as bytes"
        )
    if not 0 < len(record_bytes) <= MAX_NANO3_PROTECTED_PROOF_BYTES:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof record size is outside the admitted bound"
        )
    try:
        text = record_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof must be canonical ASCII JSON"
        ) from exc
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_json_number,
            parse_constant=_reject_non_integer_json_number,
        )
    except Nano3ProtectedCoexistenceProofError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof is invalid JSON: {exc}"
        ) from exc
    root = _require_object(decoded, "root")
    if canonical_nano3_protected_coexistence_proof_bytes(root) != record_bytes:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof bytes are not in canonical JSON form"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "proof_id",
            "bindings",
            "boot",
            "stock_runtime",
            "mining",
            "management",
            "evidence",
        ),
        "root",
    )
    if root["schema"] != NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA:
        raise Nano3ProtectedCoexistenceProofError("protected proof schema is not admitted")
    return Nano3ProtectedCoexistenceProof(
        schema=NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA,
        proof_id=_require_text(root["proof_id"], "proof_id"),
        bindings=_parse_bindings(root["bindings"]),
        boot=_parse_boot(root["boot"]),
        stock_runtime=_parse_stock_runtime(root["stock_runtime"]),
        mining=_parse_mining(root["mining"]),
        management=_parse_management(root["management"]),
        evidence=_parse_evidence(root["evidence"]),
    )


def _validate_expected_bindings(expected: Nano3ProtectedExpectedBindings) -> None:
    if not isinstance(expected, Nano3ProtectedExpectedBindings):
        raise Nano3ProtectedCoexistenceProofError(
            "expected_bindings must be Nano3ProtectedExpectedBindings"
        )
    _require_sha256(expected.image_sha256, "expected_bindings.image_sha256")
    _require_sha256(expected.qualification_sha256, "expected_bindings.qualification_sha256")
    _require_sha256(
        expected.candidate_manifest_sha256,
        "expected_bindings.candidate_manifest_sha256",
    )
    _require_integer(
        expected.candidate_release_generation,
        "expected_bindings.candidate_release_generation",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    _require_text(
        expected.candidate_release_phase,
        "expected_bindings.candidate_release_phase",
    )
    _require_text(
        expected.deployment_permit_id,
        "expected_bindings.deployment_permit_id",
    )
    _require_sha256(
        expected.deployment_permit_sha256,
        "expected_bindings.deployment_permit_sha256",
    )
    model = _require_text(expected.model, "expected_bindings.model")
    if model != "nano3":
        raise Nano3ProtectedCoexistenceProofError("expected_bindings.model must be exactly 'nano3'")
    _require_text(
        expected.model_profile_revision,
        "expected_bindings.model_profile_revision",
    )
    _require_text(expected.hardware_revision, "expected_bindings.hardware_revision")
    _require_text(expected.unit_asset_id, "expected_bindings.unit_asset_id")
    _require_capture_challenge(
        expected.capture_challenge, "expected_bindings.capture_challenge"
    )
    _require_text(expected.kernel_release, "expected_bindings.kernel_release")
    if expected.rootfs_slot not in {"rootfs_1", "rootfs_2"}:
        raise Nano3ProtectedCoexistenceProofError("expected_bindings.rootfs_slot is not admitted")
    _require_sha256(
        expected.btcminer_executable_sha256,
        "expected_bindings.btcminer_executable_sha256",
    )
    _require_text(
        expected.btcminer_process_owner,
        "expected_bindings.btcminer_process_owner",
    )


def _validate_envelope(envelope: Nano3ProtectedQualificationEnvelope) -> None:
    if not isinstance(envelope, Nano3ProtectedQualificationEnvelope):
        raise Nano3ProtectedCoexistenceProofError(
            "qualification_envelope must be Nano3ProtectedQualificationEnvelope"
        )
    _require_integer(
        envelope.minimum_fan_rpm,
        "qualification_envelope.minimum_fan_rpm",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_FAN_RPM,
    )
    inlet = _require_integer(
        envelope.maximum_inlet_temperature_millic,
        "qualification_envelope.maximum_inlet_temperature_millic",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_TEMPERATURE_MILLIC,
    )
    outlet = _require_integer(
        envelope.maximum_outlet_temperature_millic,
        "qualification_envelope.maximum_outlet_temperature_millic",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_TEMPERATURE_MILLIC,
    )
    if inlet > outlet:
        raise Nano3ProtectedCoexistenceProofError(
            "qualification envelope inlet maximum exceeds outlet maximum"
        )


def _validate_window(window: Nano3ProtectedVerificationWindow) -> None:
    if not isinstance(window, Nano3ProtectedVerificationWindow):
        raise Nano3ProtectedCoexistenceProofError(
            "verification_window must be Nano3ProtectedVerificationWindow"
        )
    _require_epoch(window.verification_time_utc, "verification_window.verification_time_utc")
    _require_integer(
        window.maximum_proof_age_s,
        "verification_window.maximum_proof_age_s",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_PROOF_AGE_S,
    )
    minimum = _require_integer(
        window.minimum_observation_duration_s,
        "verification_window.minimum_observation_duration_s",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_OBSERVATION_DURATION_S,
    )
    maximum = _require_integer(
        window.maximum_observation_duration_s,
        "verification_window.maximum_observation_duration_s",
        minimum=1,
        maximum=MAX_NANO3_PROTECTED_OBSERVATION_DURATION_S,
    )
    if minimum > maximum:
        raise Nano3ProtectedCoexistenceProofError(
            "verification observation-duration window is reversed"
        )


def _compare_expected_bindings(
    proof: Nano3ProtectedCoexistenceProof,
    expected: Nano3ProtectedExpectedBindings,
) -> None:
    observed = proof.bindings
    comparisons = {
        "image SHA-256": (observed.image_sha256, expected.image_sha256),
        "qualification SHA-256": (
            observed.qualification_sha256,
            expected.qualification_sha256,
        ),
        "candidate manifest SHA-256": (
            observed.candidate_manifest_sha256,
            expected.candidate_manifest_sha256,
        ),
        "candidate release generation": (
            observed.candidate_release_generation,
            expected.candidate_release_generation,
        ),
        "candidate release phase": (
            observed.candidate_release_phase,
            expected.candidate_release_phase,
        ),
        "deployment permit ID": (
            observed.deployment_permit_id,
            expected.deployment_permit_id,
        ),
        "deployment permit SHA-256": (
            observed.deployment_permit_sha256,
            expected.deployment_permit_sha256,
        ),
        "model": (observed.model, expected.model),
        "model profile revision": (
            observed.model_profile_revision,
            expected.model_profile_revision,
        ),
        "hardware revision": (observed.hardware_revision, expected.hardware_revision),
        "unit asset ID": (observed.unit_asset_id, expected.unit_asset_id),
        "capture challenge": (
            observed.capture_challenge,
            expected.capture_challenge,
        ),
        "kernel release": (proof.boot.kernel_release, expected.kernel_release),
        "rootfs slot": (proof.boot.rootfs_slot, expected.rootfs_slot),
        "btcminer executable SHA-256": (
            proof.stock_runtime.btcminer_executable_sha256,
            expected.btcminer_executable_sha256,
        ),
        "btcminer process owner": (
            proof.stock_runtime.btcminer_process_owner,
            expected.btcminer_process_owner,
        ),
    }
    mismatched = [name for name, values in comparisons.items() if values[0] != values[1]]
    if mismatched:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof expected binding mismatch: {sorted(mismatched)}"
        )


def _validate_timeline_and_observations(
    proof: Nano3ProtectedCoexistenceProof,
    envelope: Nano3ProtectedQualificationEnvelope,
    window: Nano3ProtectedVerificationWindow,
) -> Tuple[int, int]:
    timestamps = (
        proof.boot.observed_at_utc,
        proof.stock_runtime.observed_at_utc,
        proof.mining.observation_started_at_utc,
        proof.mining.observation_ended_at_utc,
        proof.management.observed_at_utc,
        window.verification_time_utc,
    )
    if timestamps != tuple(sorted(timestamps)):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof observation timeline is out of order"
        )
    if proof.mining.observation_ended_at_utc <= proof.mining.observation_started_at_utc:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof mining observation duration is not positive"
        )
    proof_age = window.verification_time_utc - proof.boot.observed_at_utc
    if proof_age > window.maximum_proof_age_s:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof is older than the admitted verification window"
        )
    duration = proof.mining.observation_ended_at_utc - proof.mining.observation_started_at_utc
    if not (
        window.minimum_observation_duration_s <= duration <= window.maximum_observation_duration_s
    ):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof mining observation duration is outside the admitted window"
        )
    management = proof.management
    if management.fan_rpm < envelope.minimum_fan_rpm:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof fan RPM is below the qualified minimum"
        )
    if (
        management.inlet_temperature_millic > envelope.maximum_inlet_temperature_millic
        or management.outlet_temperature_millic > envelope.maximum_outlet_temperature_millic
    ):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof temperature exceeds the qualified envelope"
        )
    mining = proof.mining
    accepted_delta = mining.accepted_shares_end - mining.accepted_shares_start
    if mining.hashrate_hs < MIN_NANO3_PROTECTED_HASHRATE_HS:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof hashrate is below the fixed production minimum"
        )
    if accepted_delta < MIN_NANO3_PROTECTED_ACCEPTED_SHARE_DELTA:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof accepted-share delta is below the fixed production minimum"
        )
    if mining.rejected_shares > MAX_NANO3_PROTECTED_REJECTED_SHARES:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof rejected-share count exceeds the fixed production maximum"
        )
    if mining.hardware_errors > MAX_NANO3_PROTECTED_HARDWARE_ERRORS:
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof hardware-error count exceeds the fixed production maximum"
        )
    return duration, accepted_delta


def _expected_evidence_record(
    proof: Nano3ProtectedCoexistenceProof,
    evidence: Nano3ProtectedProofEvidence,
) -> Dict[str, object]:
    boot = proof.boot
    runtime = proof.stock_runtime
    mining = proof.mining
    management = proof.management
    observations: Dict[str, Dict[str, object]] = {
        "boot-identity": {
            "bindings": {
                "candidate_manifest_sha256": (
                    proof.bindings.candidate_manifest_sha256
                ),
                "candidate_release_generation": (
                    proof.bindings.candidate_release_generation
                ),
                "candidate_release_phase": proof.bindings.candidate_release_phase,
                "capture_challenge": proof.bindings.capture_challenge,
                "deployment_permit_id": proof.bindings.deployment_permit_id,
                "deployment_permit_sha256": (
                    proof.bindings.deployment_permit_sha256
                ),
                "hardware_revision": proof.bindings.hardware_revision,
                "image_sha256": proof.bindings.image_sha256,
                "model": proof.bindings.model,
                "model_profile_revision": proof.bindings.model_profile_revision,
                "qualification_sha256": proof.bindings.qualification_sha256,
                "unit_asset_id": proof.bindings.unit_asset_id,
            },
            "boot": {
                "boot_id": boot.boot_id,
                "kernel_release": boot.kernel_release,
                "observed_at_utc": boot.observed_at_utc,
                "rootfs_slot": boot.rootfs_slot,
            },
        },
        "stock-btcminer-runtime": {
            "btcminer_executable_sha256": runtime.btcminer_executable_sha256,
            "btcminer_process_owner": runtime.btcminer_process_owner,
            "dcentrald_autostart_disabled": runtime.dcentrald_autostart_disabled,
            "observed_at_utc": runtime.observed_at_utc,
            "stock_btcminer_owner_confirmed": runtime.stock_btcminer_owner_confirmed,
        },
        "mining-share-window": {
            "accepted_shares_end": mining.accepted_shares_end,
            "accepted_shares_start": mining.accepted_shares_start,
            "hardware_errors": mining.hardware_errors,
            "hashrate_hs": mining.hashrate_hs,
            "observation_ended_at_utc": mining.observation_ended_at_utc,
            "observation_started_at_utc": mining.observation_started_at_utc,
            "rejected_shares": mining.rejected_shares,
        },
        "payout-address-validation": {
            "payout_address_valid": mining.payout_address_valid,
        },
        "post-hash-ssh-management": {
            "observed_at_utc": management.observed_at_utc,
            "ssh_responsive_after_hashing": management.ssh_responsive_after_hashing,
        },
        "thermal-fan-snapshot": {
            "fan_rpm": management.fan_rpm,
            "inlet_temperature_millic": management.inlet_temperature_millic,
            "observed_at_utc": management.observed_at_utc,
            "outlet_temperature_millic": management.outlet_temperature_millic,
        },
    }
    return {
        "schema": NANO3_PROTECTED_EVIDENCE_SCHEMA,
        "evidence_type": evidence.evidence_type,
        "evidence_id": evidence.evidence_id,
        "capture_challenge": proof.bindings.capture_challenge,
        "boot_id": boot.boot_id,
        "observation": observations[evidence.evidence_type],
    }


def _parse_canonical_evidence_bytes(
    evidence_bytes: bytes,
    *,
    filename: str,
) -> Dict[str, object]:
    try:
        text = evidence_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence {filename!r} must be canonical ASCII JSON"
        ) from exc
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_json_number,
            parse_constant=_reject_non_integer_json_number,
        )
    except Nano3ProtectedCoexistenceProofError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence {filename!r} is invalid JSON: {exc}"
        ) from exc
    root = _require_object(decoded, f"evidence file {filename!r}")
    if canonical_nano3_protected_evidence_bytes(root) != evidence_bytes:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence {filename!r} is not canonical JSON"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "evidence_type",
            "evidence_id",
            "capture_challenge",
            "boot_id",
            "observation",
        ),
        f"evidence file {filename!r}",
    )
    if root["schema"] != NANO3_PROTECTED_EVIDENCE_SCHEMA:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence {filename!r} schema is not admitted"
        )
    evidence_type = _require_text(
        root["evidence_type"], f"evidence file {filename!r}.evidence_type"
    )
    if evidence_type not in NANO3_PROTECTED_PROOF_EVIDENCE_TYPES:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence {filename!r} type is not admitted"
        )
    _require_text(root["evidence_id"], f"evidence file {filename!r}.evidence_id")
    _require_capture_challenge(
        root["capture_challenge"],
        f"evidence file {filename!r}.capture_challenge",
    )
    _require_text(root["boot_id"], f"evidence file {filename!r}.boot_id")
    _require_object(root["observation"], f"evidence file {filename!r}.observation")
    return root


def _verify_evidence_files(
    proof: Nano3ProtectedCoexistenceProof, evidence_root: Path
) -> Tuple[int, Tuple[str, ...]]:
    try:
        resolved_root = evidence_root.resolve(strict=True)
    except OSError as exc:
        raise Nano3ProtectedCoexistenceProofError(
            f"protected proof evidence root cannot be resolved: {exc}"
        ) from exc
    if not resolved_root.is_dir():
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence root is not a directory"
        )
    total = 0
    verified = []
    for item in proof.evidence:
        try:
            path = (resolved_root / item.filename).resolve(strict=True)
            path.relative_to(resolved_root)
        except (OSError, ValueError) as exc:
            raise Nano3ProtectedCoexistenceProofError(
                f"protected proof evidence {item.filename!r} escapes or is absent: {exc}"
            ) from exc
        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                opened = os.fstat(handle.fileno())
                if not stat.S_ISREG(opened.st_mode):
                    raise Nano3ProtectedCoexistenceProofError(
                        f"protected proof evidence {item.filename!r} is not a regular file"
                    )
                if opened.st_size != item.size_bytes:
                    raise Nano3ProtectedCoexistenceProofError(
                        f"protected proof evidence {item.filename!r} size mismatch"
                    )
                total += opened.st_size
                if total > MAX_NANO3_PROTECTED_EVIDENCE_TOTAL_BYTES:
                    raise Nano3ProtectedCoexistenceProofError(
                        "protected proof evidence total exceeds the admitted bound"
                    )
                evidence_bytes = handle.read(MAX_NANO3_PROTECTED_EVIDENCE_FILE_BYTES + 1)
                if len(evidence_bytes) != opened.st_size:
                    raise Nano3ProtectedCoexistenceProofError(
                        f"protected proof evidence {item.filename!r} changed while reading"
                    )
                digest.update(evidence_bytes)
        except Nano3ProtectedCoexistenceProofError:
            raise
        except OSError as exc:
            raise Nano3ProtectedCoexistenceProofError(
                f"cannot read protected proof evidence {item.filename!r}: {exc}"
            ) from exc
        if digest.hexdigest() != item.sha256:
            raise Nano3ProtectedCoexistenceProofError(
                f"protected proof evidence {item.filename!r} SHA-256 mismatch"
            )
        parsed = _parse_canonical_evidence_bytes(
            evidence_bytes,
            filename=item.filename,
        )
        expected = _expected_evidence_record(proof, item)
        if parsed != expected:
            raise Nano3ProtectedCoexistenceProofError(
                f"protected proof evidence {item.filename!r} content does not match "
                f"the signed {item.evidence_type!r} observation"
            )
        verified.append(item.filename)
    return total, tuple(verified)


def verify_nano3_protected_coexistence_proof(
    *,
    record_bytes: bytes,
    evidence_root: Union[str, Path],
    expected_bindings: Nano3ProtectedExpectedBindings,
    qualification_envelope: Nano3ProtectedQualificationEnvelope,
    verification_window: Nano3ProtectedVerificationWindow,
) -> Nano3ProtectedCoexistenceProofVerification:
    """Verify one release-bound proof and all evidence without device contact."""

    _validate_expected_bindings(expected_bindings)
    _validate_envelope(qualification_envelope)
    _validate_window(verification_window)
    if not isinstance(evidence_root, (str, Path)):
        raise Nano3ProtectedCoexistenceProofError(
            "protected proof evidence root must be a filesystem path"
        )
    proof = parse_nano3_protected_coexistence_proof(record_bytes)
    _compare_expected_bindings(proof, expected_bindings)
    duration, accepted_delta = _validate_timeline_and_observations(
        proof, qualification_envelope, verification_window
    )
    evidence_total, verified_files = _verify_evidence_files(proof, Path(evidence_root))
    return Nano3ProtectedCoexistenceProofVerification(
        proof=proof,
        scope=NANO3_PROTECTED_COEXISTENCE_SCOPE,
        proof_sha256=hashlib.sha256(record_bytes).hexdigest(),
        accepted_share_delta=accepted_delta,
        observation_duration_s=duration,
        evidence_total_bytes=evidence_total,
        evidence_files_verified=verified_files,
    )


__all__ = [
    "NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA",
    "NANO3_PROTECTED_EVIDENCE_SCHEMA",
    "NANO3_PROTECTED_COEXISTENCE_SCOPE",
    "NANO3_PROTECTED_PROOF_EVIDENCE_TYPES",
    "MAX_NANO3_PROTECTED_PROOF_BYTES",
    "MAX_NANO3_PROTECTED_EVIDENCE_FILES",
    "MAX_NANO3_PROTECTED_EVIDENCE_FILE_BYTES",
    "MAX_NANO3_PROTECTED_EVIDENCE_TOTAL_BYTES",
    "MAX_NANO3_PROTECTED_PROOF_AGE_S",
    "MAX_NANO3_PROTECTED_OBSERVATION_DURATION_S",
    "MIN_NANO3_PROTECTED_HASHRATE_HS",
    "MIN_NANO3_PROTECTED_ACCEPTED_SHARE_DELTA",
    "MAX_NANO3_PROTECTED_REJECTED_SHARES",
    "MAX_NANO3_PROTECTED_HARDWARE_ERRORS",
    "Nano3ProtectedCoexistenceProofError",
    "Nano3ProtectedExpectedBindings",
    "Nano3ProtectedQualificationEnvelope",
    "Nano3ProtectedVerificationWindow",
    "Nano3ProtectedProofBindings",
    "Nano3ProtectedBootObservation",
    "Nano3ProtectedStockRuntimeObservation",
    "Nano3ProtectedMiningObservation",
    "Nano3ProtectedManagementObservation",
    "Nano3ProtectedProofEvidence",
    "Nano3ProtectedCoexistenceProof",
    "Nano3ProtectedCoexistenceProofVerification",
    "canonical_nano3_protected_coexistence_proof_bytes",
    "canonical_nano3_protected_evidence_bytes",
    "parse_nano3_protected_coexistence_proof",
    "verify_nano3_protected_coexistence_proof",
]
