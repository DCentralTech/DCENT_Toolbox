# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Two-witness live provisioning evidence for the Nano 3 authority.

The ceremony first replays the raw firmware/systemd baseline logs and verifies
a fresh package-bound TPM quote.  It then consumes one real counter step and
proves that the package-bound authority key signed an observation binding both
evidence digests from the same callback set.  Two externally pinned Ed25519
witnesses sign the canonical record.  This is deployable evidence, but it does
not turn replay into claims about complete component reconstruction, physical
custody, immutable boot, or mutation safety.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field, replace
from typing import Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_event_log_evidence import (
    Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError,
    verify_nano3_fixture_k230_monotonic_authority_event_log_evidence,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    Nano3FixtureK230MonotonicAuthorityBackendProfile,
    canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes,
    parse_nano3_fixture_k230_monotonic_authority_backend_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_quote_evidence import (
    Nano3FixtureK230MonotonicAuthorityQuoteChecker,
    Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError,
    verify_nano3_fixture_k230_monotonic_authority_quote_evidence,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_EVIDENCE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-provisioning-evidence.v3"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_ENVELOPE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-provisioning-envelope.v3"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_MAX_EVIDENCE_BYTES = 32 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_CHALLENGE_BYTES = 32

_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF
_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF
_LIVE_REQUEST_DOMAIN = b"DCENT-NANO3-AUTHORITY-PROVISIONING-LIVE-REQUEST-V1\x00"
_LIVE_PROOF_DOMAIN = b"DCENT-NANO3-AUTHORITY-PROVISIONING-LIVE-PROOF-V1\x00"


class Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(RuntimeError):
    """The authority provisioning ceremony evidence failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityProvisioningEvidence:
    schema: str
    ceremony_id: str
    package_sha256: str
    package_deployment_id: str
    package_deployment_revision: int
    backend_profile_sha256: str
    authority_id: str
    journal_generation_id: str
    counter_resource_id: str
    signer_resource_id: str
    trusted_time_source_id: str
    authority_firmware_sha256: str
    authority_image_sha256: str
    authority_boot_chain_sha256: str
    journal_storage_identity_sha256: str
    event_log_evidence_sha256: str
    quote_evidence_sha256: str
    challenge: bytes
    counter_before: int
    counter_after: int
    counter_transition_request_sha256: str
    observed_at_utc: int
    uncertainty_ms: int
    witness_1_key_id: str
    witness_1_public_key: bytes
    witness_2_key_id: str
    witness_2_public_key: bytes
    live_authority_signature: bytes
    package_signature_verified: bool = field(default=True, init=False)
    live_authority_signature_verified: bool = field(default=True, init=False)
    adjacent_counter_transition_verified: bool = field(default=True, init=False)
    two_external_witnesses_verified: bool = field(default=True, init=False)
    quote_signature_verified: bool = field(default=True, init=False)
    pcr_policy_match_proven: bool = field(default=True, init=False)
    baseline_event_log_replay_proven: bool = field(default=True, init=False)
    hardware_provisioned_proven: bool = field(default=False, init=False)
    immutable_boot_proven: bool = field(default=False, init=False)
    physical_custody_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
    record_bytes: bytes
    witness_1_signature: bytes
    witness_2_signature: bytes
    event_log_evidence_bytes: bytes
    quote_evidence_bytes: bytes
    evidence: Nano3FixtureK230MonotonicAuthorityProvisioningEvidence
    witness_signatures_verified: bool = field(default=True, init=False)
    quote_signature_verified: bool = field(default=True, init=False)
    pcr_policy_match_proven: bool = field(default=True, init=False)
    baseline_event_log_replay_proven: bool = field(default=True, init=False)
    hardware_provisioned_proven: bool = field(default=False, init=False)
    immutable_boot_proven: bool = field(default=False, init=False)
    physical_custody_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityCounterReader = Callable[[str], int]
Nano3FixtureK230MonotonicAuthorityCounterAdvancer = Callable[[str, int, str], int]
Nano3FixtureK230MonotonicAuthoritySigner = Callable[[bytes], bytes]
Nano3FixtureK230MonotonicAuthorityClock = Callable[[], int]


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
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning evidence cannot be canonicalized"
        ) from exc
    if not 0 < len(raw) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_MAX_EVIDENCE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning evidence exceeds its byte bound"
        )
    return raw


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _decode_b64(value: object, *, length: int | None, context: str) -> bytes:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} must be canonical base64"
        )
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} must be canonical base64"
        ) from exc
    if (length is not None and len(result) != length) or _b64(result) != value:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} length or encoding differs"
        )
    return result


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def _uuid(value: object, context: str) -> str:
    try:
        parsed = uuid.UUID(value) if type(value) is str else None
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} must be a canonical nonzero UUID"
        ) from exc
    if parsed is None or parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _verify_signature(public_key: bytes, signature: bytes, payload: bytes, context: str) -> None:
    if type(public_key) is not bytes or len(public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} public key must be exactly 32 bytes"
        )
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} signature must be exactly 64 bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
    except (ValueError, InvalidSignature) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"{context} signature verification failed"
        ) from exc


def _load(
    package_bytes: bytes, deployment_pin: bytes
) -> tuple[
    Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    Nano3FixtureK230MonotonicAuthorityBackendProfile,
]:
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=deployment_pin,
        )
        authority = loaded.bootstrap.controller_deployment.profile.monotonic_authority
        backend = parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=dict(loaded.package.payloads)["hardware_adapter_config"],
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=(
                loaded.bootstrap.controller_deployment.profile.journal_generation_id
            ),
            expected_authority_public_key=authority.authority_public_key,
        )
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning package or backend profile verification failed"
        ) from exc
    return loaded, backend


def _base_mapping(
    evidence: Nano3FixtureK230MonotonicAuthorityProvisioningEvidence,
) -> Mapping[str, object]:
    return {
        "schema": evidence.schema,
        "ceremony_id": evidence.ceremony_id,
        "package_sha256": evidence.package_sha256,
        "package_deployment_id": evidence.package_deployment_id,
        "package_deployment_revision": evidence.package_deployment_revision,
        "backend_profile_sha256": evidence.backend_profile_sha256,
        "authority_id": evidence.authority_id,
        "journal_generation_id": evidence.journal_generation_id,
        "counter_resource_id": evidence.counter_resource_id,
        "signer_resource_id": evidence.signer_resource_id,
        "trusted_time_source_id": evidence.trusted_time_source_id,
        "authority_firmware_sha256": evidence.authority_firmware_sha256,
        "authority_image_sha256": evidence.authority_image_sha256,
        "authority_boot_chain_sha256": evidence.authority_boot_chain_sha256,
        "journal_storage_identity_sha256": evidence.journal_storage_identity_sha256,
        "event_log_evidence_sha256": evidence.event_log_evidence_sha256,
        "quote_evidence_sha256": evidence.quote_evidence_sha256,
        "challenge": _b64(evidence.challenge),
        "counter_before": evidence.counter_before,
        "counter_after": evidence.counter_after,
        "counter_transition_request_sha256": evidence.counter_transition_request_sha256,
        "observed_at_utc": evidence.observed_at_utc,
        "uncertainty_ms": evidence.uncertainty_ms,
        "witness_1_key_id": evidence.witness_1_key_id,
        "witness_1_public_key": _b64(evidence.witness_1_public_key),
        "witness_2_key_id": evidence.witness_2_key_id,
        "witness_2_public_key": _b64(evidence.witness_2_public_key),
    }


def _live_request_bytes(base: Mapping[str, object]) -> bytes:
    selected = {
        key: base[key]
        for key in (
            "schema",
            "ceremony_id",
            "package_sha256",
            "backend_profile_sha256",
            "authority_id",
            "journal_generation_id",
            "counter_resource_id",
            "signer_resource_id",
            "trusted_time_source_id",
            "event_log_evidence_sha256",
            "quote_evidence_sha256",
            "challenge",
            "counter_before",
            "observed_at_utc",
            "uncertainty_ms",
            "witness_1_key_id",
            "witness_2_key_id",
        )
    }
    return _LIVE_REQUEST_DOMAIN + _canonical(selected)


def _live_proof_bytes(base: Mapping[str, object]) -> bytes:
    return _LIVE_PROOF_DOMAIN + _canonical(base)


def _record_bytes(
    evidence: Nano3FixtureK230MonotonicAuthorityProvisioningEvidence,
) -> bytes:
    mapping = dict(_base_mapping(evidence))
    mapping["live_authority_signature"] = _b64(evidence.live_authority_signature)
    mapping["verification"] = {
        "adjacent_counter_transition": True,
        "live_authority_signature": True,
        "package_signature": True,
        "baseline_event_log_replay": True,
        "quote_signature": True,
        "pcr_policy_match": True,
        "two_external_witnesses": True,
    }
    mapping["claims"] = {
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "hardware_provisioned_proven": False,
        "baseline_event_log_replay_proven": True,
        "immutable_boot_proven": False,
        "physical_custody_proven": False,
        "production_key_custody_proven": False,
    }
    return _canonical(mapping)


def _expected(
    *,
    loaded: Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    backend: Nano3FixtureK230MonotonicAuthorityBackendProfile,
    ceremony_id: str,
    challenge: bytes,
    counter_before: int,
    counter_after: int,
    transition_hash: str,
    observed_at_utc: int,
    uncertainty_ms: int,
    witness_1_public_key: bytes,
    witness_2_public_key: bytes,
    live_signature: bytes,
    event_log_evidence_sha256: str,
    quote_evidence_sha256: str,
) -> Nano3FixtureK230MonotonicAuthorityProvisioningEvidence:
    profile = loaded.package.envelope.profile
    for key, context in (
        (witness_1_public_key, "first witness"),
        (witness_2_public_key, "second witness"),
    ):
        if type(key) is not bytes or len(key) != 32:
            raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
                f"{context} key must be exactly 32 immutable bytes"
            )
    forbidden = {
        backend.authority_public_key,
        profile.deployment_authority_public_key,
    }
    if witness_1_public_key == witness_2_public_key or any(
        key in forbidden for key in (witness_1_public_key, witness_2_public_key)
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "ceremony witnesses must be distinct from each other and production authorities"
        )
    _uuid(ceremony_id, "ceremony ID")
    if (
        type(challenge) is not bytes
        or len(challenge)
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_CHALLENGE_BYTES
        or challenge == b"\x00" * len(challenge)
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "ceremony challenge must be 32 nonzero immutable bytes"
        )
    if (
        type(counter_before) is not int
        or type(counter_after) is not int
        or not 0 <= counter_before < _MAX_COUNTER
        or counter_after != counter_before + 1
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "ceremony counter transition must be exactly adjacent"
        )
    _sha256(transition_hash, "counter transition request")
    _sha256(event_log_evidence_sha256, "event-log evidence")
    _sha256(quote_evidence_sha256, "quote evidence")
    maximum_uncertainty_ms = (backend.ptp_max_uncertainty_ns + 999_999) // 1_000_000
    if (
        type(observed_at_utc) is not int
        or not profile.issued_at_utc <= observed_at_utc <= _MAX_CLOCK
        or type(uncertainty_ms) is not int
        or not 0 <= uncertainty_ms <= maximum_uncertainty_ms
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "ceremony trusted-time sample is outside the package-bound limits"
        )
    return Nano3FixtureK230MonotonicAuthorityProvisioningEvidence(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_EVIDENCE_SCHEMA,
        ceremony_id=ceremony_id,
        package_sha256=hashlib.sha256(loaded.package.package_bytes).hexdigest(),
        package_deployment_id=profile.deployment_id,
        package_deployment_revision=profile.deployment_revision,
        backend_profile_sha256=hashlib.sha256(
            canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(backend)
        ).hexdigest(),
        authority_id=profile.authority_id,
        journal_generation_id=profile.journal_generation_id,
        counter_resource_id=profile.counter_resource_id,
        signer_resource_id=profile.signer_resource_id,
        trusted_time_source_id=profile.trusted_time_source_id,
        authority_firmware_sha256=profile.authority_firmware_sha256,
        authority_image_sha256=profile.authority_image_sha256,
        authority_boot_chain_sha256=profile.authority_boot_chain_sha256,
        journal_storage_identity_sha256=profile.journal_storage_identity_sha256,
        event_log_evidence_sha256=event_log_evidence_sha256,
        quote_evidence_sha256=quote_evidence_sha256,
        challenge=challenge,
        counter_before=counter_before,
        counter_after=counter_after,
        counter_transition_request_sha256=transition_hash,
        observed_at_utc=observed_at_utc,
        uncertainty_ms=uncertainty_ms,
        witness_1_key_id=_key_id(witness_1_public_key),
        witness_1_public_key=witness_1_public_key,
        witness_2_key_id=_key_id(witness_2_public_key),
        witness_2_public_key=witness_2_public_key,
        live_authority_signature=live_signature,
    )


def build_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    ceremony_id: str,
    challenge: bytes,
    witness_1_public_key: bytes,
    witness_2_public_key: bytes,
    counter_reader: Nano3FixtureK230MonotonicAuthorityCounterReader,
    counter_advancer: Nano3FixtureK230MonotonicAuthorityCounterAdvancer,
    authority_signer: Nano3FixtureK230MonotonicAuthoritySigner,
    trusted_time_clock: Nano3FixtureK230MonotonicAuthorityClock,
    trusted_time_uncertainty: Nano3FixtureK230MonotonicAuthorityClock,
    witness_1_signer: Nano3FixtureK230MonotonicAuthoritySigner,
    witness_2_signer: Nano3FixtureK230MonotonicAuthoritySigner,
    event_log_evidence_bytes: bytes,
    quote_evidence_bytes: bytes,
    quote_checker: Nano3FixtureK230MonotonicAuthorityQuoteChecker,
) -> Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
    """Consume one live counter transition and produce two-witness evidence."""

    callbacks = (
        counter_reader,
        counter_advancer,
        authority_signer,
        trusted_time_clock,
        trusted_time_uncertainty,
        witness_1_signer,
        witness_2_signer,
    )
    if not all(callable(value) for value in callbacks):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning ceremony callbacks are incomplete"
        )
    loaded, backend = _load(package_bytes, pinned_deployment_authority_public_key)
    try:
        verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=event_log_evidence_bytes,
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=(
                pinned_deployment_authority_public_key
            ),
        )
    except Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"authority provisioning event-log replay failed closed: {exc}"
        ) from exc
    try:
        verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
            evidence_bytes=quote_evidence_bytes,
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=(
                pinned_deployment_authority_public_key
            ),
            expected_nonce=challenge,
            quote_checker=quote_checker,
        )
    except Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"authority provisioning quote failed closed: {exc}"
        ) from exc
    event_log_sha256 = hashlib.sha256(event_log_evidence_bytes).hexdigest()
    quote_sha256 = hashlib.sha256(quote_evidence_bytes).hexdigest()
    generation = loaded.package.envelope.profile.journal_generation_id
    observed = trusted_time_clock()
    uncertainty = trusted_time_uncertainty()
    before = counter_reader(generation)
    placeholder = _expected(
        loaded=loaded,
        backend=backend,
        ceremony_id=ceremony_id,
        challenge=challenge,
        counter_before=before,
        counter_after=before + 1 if type(before) is int else before,
        transition_hash="1" * 64,
        observed_at_utc=observed,
        uncertainty_ms=uncertainty,
        witness_1_public_key=witness_1_public_key,
        witness_2_public_key=witness_2_public_key,
        live_signature=b"\x00" * 64,
        event_log_evidence_sha256=event_log_sha256,
        quote_evidence_sha256=quote_sha256,
    )
    transition_hash = hashlib.sha256(_live_request_bytes(_base_mapping(placeholder))).hexdigest()
    after = counter_advancer(generation, before, transition_hash)
    unsigned = _expected(
        loaded=loaded,
        backend=backend,
        ceremony_id=ceremony_id,
        challenge=challenge,
        counter_before=before,
        counter_after=after,
        transition_hash=transition_hash,
        observed_at_utc=observed,
        uncertainty_ms=uncertainty,
        witness_1_public_key=witness_1_public_key,
        witness_2_public_key=witness_2_public_key,
        live_signature=b"\x00" * 64,
        event_log_evidence_sha256=event_log_sha256,
        quote_evidence_sha256=quote_sha256,
    )
    live_signature = authority_signer(_live_proof_bytes(_base_mapping(unsigned)))
    _verify_signature(
        backend.authority_public_key,
        live_signature,
        _live_proof_bytes(_base_mapping(unsigned)),
        "live authority",
    )
    evidence = _expected(
        loaded=loaded,
        backend=backend,
        ceremony_id=ceremony_id,
        challenge=challenge,
        counter_before=before,
        counter_after=after,
        transition_hash=transition_hash,
        observed_at_utc=observed,
        uncertainty_ms=uncertainty,
        witness_1_public_key=witness_1_public_key,
        witness_2_public_key=witness_2_public_key,
        live_signature=live_signature,
        event_log_evidence_sha256=event_log_sha256,
        quote_evidence_sha256=quote_sha256,
    )
    record = _record_bytes(evidence)
    signature_1 = witness_1_signer(record)
    signature_2 = witness_2_signer(record)
    _verify_signature(witness_1_public_key, signature_1, record, "first witness")
    _verify_signature(witness_2_public_key, signature_2, record, "second witness")
    return Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope(
        record_bytes=record,
        witness_1_signature=signature_1,
        witness_2_signature=signature_2,
        event_log_evidence_bytes=event_log_evidence_bytes,
        quote_evidence_bytes=quote_evidence_bytes,
        evidence=evidence,
    )


def verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
    *,
    envelope: Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    pinned_witness_1_public_key: bytes,
    pinned_witness_2_public_key: bytes,
    quote_checker: Nano3FixtureK230MonotonicAuthorityQuoteChecker,
) -> Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
    """Verify all package, live proof, counter, time, and witness joins."""

    if type(envelope) is not Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "exact authority provisioning envelope is required"
        )
    evidence = envelope.evidence
    if type(evidence) is not Nano3FixtureK230MonotonicAuthorityProvisioningEvidence:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "exact authority provisioning evidence is required"
        )
    loaded, backend = _load(package_bytes, pinned_deployment_authority_public_key)
    try:
        verify_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            evidence_bytes=envelope.event_log_evidence_bytes,
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=(
                pinned_deployment_authority_public_key
            ),
        )
    except Nano3FixtureK230MonotonicAuthorityEventLogEvidenceError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"authority provisioning event-log replay failed closed: {exc}"
        ) from exc
    try:
        verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
            evidence_bytes=envelope.quote_evidence_bytes,
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=(
                pinned_deployment_authority_public_key
            ),
            expected_nonce=evidence.challenge,
            quote_checker=quote_checker,
        )
    except Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            f"authority provisioning quote failed closed: {exc}"
        ) from exc
    event_log_sha256 = hashlib.sha256(envelope.event_log_evidence_bytes).hexdigest()
    quote_sha256 = hashlib.sha256(envelope.quote_evidence_bytes).hexdigest()
    expected = _expected(
        loaded=loaded,
        backend=backend,
        ceremony_id=evidence.ceremony_id,
        challenge=evidence.challenge,
        counter_before=evidence.counter_before,
        counter_after=evidence.counter_after,
        transition_hash=evidence.counter_transition_request_sha256,
        observed_at_utc=evidence.observed_at_utc,
        uncertainty_ms=evidence.uncertainty_ms,
        witness_1_public_key=pinned_witness_1_public_key,
        witness_2_public_key=pinned_witness_2_public_key,
        live_signature=evidence.live_authority_signature,
        event_log_evidence_sha256=event_log_sha256,
        quote_evidence_sha256=quote_sha256,
    )
    if evidence != expected or envelope.record_bytes != _record_bytes(expected):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning evidence differs from package-bound canonical bytes"
        )
    base = _base_mapping(expected)
    if hashlib.sha256(_live_request_bytes(base)).hexdigest() != (
        expected.counter_transition_request_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning counter request binding differs"
        )
    unsigned = replace(expected, live_authority_signature=b"\x00" * 64)
    _verify_signature(
        backend.authority_public_key,
        expected.live_authority_signature,
        _live_proof_bytes(_base_mapping(unsigned)),
        "live authority",
    )
    _verify_signature(
        pinned_witness_1_public_key,
        envelope.witness_1_signature,
        envelope.record_bytes,
        "first witness",
    )
    _verify_signature(
        pinned_witness_2_public_key,
        envelope.witness_2_signature,
        envelope.record_bytes,
        "second witness",
    )
    return envelope


def canonical_nano3_fixture_k230_monotonic_authority_provisioning_envelope_bytes(
    envelope: Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope,
) -> bytes:
    if type(envelope) is not Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "exact authority provisioning envelope is required"
        )
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_ENVELOPE_SCHEMA,
            "record": _b64(envelope.record_bytes),
            "witness_1_signature": _b64(envelope.witness_1_signature),
            "witness_2_signature": _b64(envelope.witness_2_signature),
            "event_log_evidence": _b64(envelope.event_log_evidence_bytes),
            "quote_evidence": _b64(envelope.quote_evidence_bytes),
        }
    )


def _pairs(values: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in values:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
                "authority provisioning envelope contains a duplicate key"
            )
        result[key] = value
    return result


def parse_nano3_fixture_k230_monotonic_authority_provisioning_envelope(
    *,
    envelope_bytes: bytes,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    pinned_witness_1_public_key: bytes,
    pinned_witness_2_public_key: bytes,
    quote_checker: Nano3FixtureK230MonotonicAuthorityQuoteChecker,
) -> Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope:
    if (
        type(envelope_bytes) is not bytes
        or not 0 < len(envelope_bytes)
        <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_MAX_EVIDENCE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning envelope bytes are invalid or oversized"
        )
    try:
        outer = json.loads(envelope_bytes.decode("ascii"), object_pairs_hook=_pairs)
    except Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning envelope is invalid JSON"
        ) from exc
    if (
        type(outer) is not dict
        or set(outer)
        != {
            "schema",
            "record",
            "witness_1_signature",
            "witness_2_signature",
            "event_log_evidence",
            "quote_evidence",
        }
        or outer["schema"]
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_ENVELOPE_SCHEMA
        or _canonical(outer) != envelope_bytes
    ):
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning envelope is noncanonical or has the wrong schema"
        )
    record = _decode_b64(
        outer["record"], length=None, context="authority provisioning record"
    )
    if not 0 < len(record) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_MAX_EVIDENCE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning record is invalid or oversized"
        )
    try:
        value = json.loads(record.decode("ascii"), object_pairs_hook=_pairs)
    except Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning record is invalid JSON"
        ) from exc
    expected_keys = {
        "schema",
        "ceremony_id",
        "package_sha256",
        "package_deployment_id",
        "package_deployment_revision",
        "backend_profile_sha256",
        "authority_id",
        "journal_generation_id",
        "counter_resource_id",
        "signer_resource_id",
        "trusted_time_source_id",
        "authority_firmware_sha256",
        "authority_image_sha256",
        "authority_boot_chain_sha256",
        "journal_storage_identity_sha256",
        "event_log_evidence_sha256",
        "quote_evidence_sha256",
        "challenge",
        "counter_before",
        "counter_after",
        "counter_transition_request_sha256",
        "observed_at_utc",
        "uncertainty_ms",
        "witness_1_key_id",
        "witness_1_public_key",
        "witness_2_key_id",
        "witness_2_public_key",
        "live_authority_signature",
        "verification",
        "claims",
    }
    if type(value) is not dict or set(value) != expected_keys or _canonical(value) != record:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning record fields or canonical bytes differ"
        )
    verification = value.pop("verification")
    claims = value.pop("claims")
    if verification != {
        "adjacent_counter_transition": True,
        "live_authority_signature": True,
        "package_signature": True,
        "baseline_event_log_replay": True,
        "quote_signature": True,
        "pcr_policy_match": True,
        "two_external_witnesses": True,
    } or claims != {
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "hardware_provisioned_proven": False,
        "baseline_event_log_replay_proven": True,
        "immutable_boot_proven": False,
        "physical_custody_proven": False,
        "production_key_custody_proven": False,
    }:
        raise Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError(
            "authority provisioning verification or claims posture differs"
        )
    for name in (
        "package_sha256",
        "backend_profile_sha256",
        "authority_firmware_sha256",
        "authority_image_sha256",
        "authority_boot_chain_sha256",
        "journal_storage_identity_sha256",
        "event_log_evidence_sha256",
        "quote_evidence_sha256",
        "counter_transition_request_sha256",
    ):
        _sha256(value[name], name)
    decoded = dict(value)
    decoded["challenge"] = _decode_b64(
        decoded["challenge"], length=32, context="challenge"
    )
    decoded["witness_1_public_key"] = _decode_b64(
        decoded["witness_1_public_key"], length=32, context="first witness key"
    )
    decoded["witness_2_public_key"] = _decode_b64(
        decoded["witness_2_public_key"], length=32, context="second witness key"
    )
    decoded["live_authority_signature"] = _decode_b64(
            decoded["live_authority_signature"],
            length=64,
            context="live authority signature",
    )
    evidence = Nano3FixtureK230MonotonicAuthorityProvisioningEvidence(**decoded)
    envelope = Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope(
        record_bytes=record,
        witness_1_signature=_decode_b64(
            outer["witness_1_signature"], length=64, context="first witness signature"
        ),
        witness_2_signature=_decode_b64(
            outer["witness_2_signature"], length=64, context="second witness signature"
        ),
        event_log_evidence_bytes=_decode_b64(
            outer["event_log_evidence"],
            length=None,
            context="authority event-log evidence",
        ),
        quote_evidence_bytes=_decode_b64(
            outer["quote_evidence"],
            length=None,
            context="authority quote evidence",
        ),
        evidence=evidence,
    )
    return verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
        envelope=envelope,
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        pinned_witness_1_public_key=pinned_witness_1_public_key,
        pinned_witness_2_public_key=pinned_witness_2_public_key,
        quote_checker=quote_checker,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_EVIDENCE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_ENVELOPE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROVISIONING_MAX_EVIDENCE_BYTES",
    "Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError",
    "Nano3FixtureK230MonotonicAuthorityProvisioningEvidence",
    "Nano3FixtureK230MonotonicAuthorityProvisioningEnvelope",
    "build_nano3_fixture_k230_monotonic_authority_provisioning_evidence",
    "verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence",
    "canonical_nano3_fixture_k230_monotonic_authority_provisioning_envelope_bytes",
    "parse_nano3_fixture_k230_monotonic_authority_provisioning_envelope",
]
