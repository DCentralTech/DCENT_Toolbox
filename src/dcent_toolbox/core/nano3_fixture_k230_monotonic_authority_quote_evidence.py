# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fresh TPM quote evidence for the independent Nano 3 authority image.

The verifier independently computes the only acceptable SHA-256 PCR value
blob from the signed image baseline.  PCR 11 is extended with a domain-
separated digest of the signed package manifest and PCR 15 with the signed
journal-storage identity.  A mandatory checker then verifies the raw quote,
signature, qualification nonce, and exact PCR blob using the package-pinned
tpm2_checkquote executable.

Only the explicit collection function contacts ``/dev/tpmrm0``.  Import,
canonicalization, parsing, and ordinary evidence verification do not contact a
TPM, miner, USB device, audit sink, or network endpoint.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field, fields
from pathlib import Path, PurePosixPath
from typing import Callable, Mapping, Tuple

from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION,
    Nano3FixtureK230MonotonicAuthorityImageProfile,
    Nano3FixtureK230MonotonicAuthorityImageProfileError,
    canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes,
    parse_nano3_fixture_k230_monotonic_authority_image_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    Nano3FixtureK230MonotonicAuthorityPackageError,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_EVIDENCE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-quote-evidence.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MEASUREMENT_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-measurement.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_LIST = "sha256:0,2,4,7,11,15"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TCTI = "device:/dev/tpmrm0"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_EVIDENCE_BYTES = 128 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_CHECKER_TRANSCRIPT_BYTES = 128 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_TIMEOUT_SECONDS = 10

_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF
_TPM2_TOOLS_VERSION = re.compile(rb'^tool="tpm2" version="([0-9]+\.[0-9]+)"(?:[^\r\n]*)\r?\n?$')
_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/usr/sbin",
    "TZ": "UTC",
}


class Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(RuntimeError):
    """The authority measured-boot quote evidence failed closed."""


_VERIFIED_TOKEN = object()


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityQuoteArtifacts:
    quote_message: bytes
    quote_signature: bytes
    pcr_values: bytes


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest:
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile
    nonce: bytes
    quote_message: bytes
    quote_signature: bytes
    pcr_values: bytes


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityCommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityQuoteEvidence:
    schema: str
    evidence_id: str
    collected_at_utc: int
    package_deployment_id: str
    package_deployment_revision: int
    package_manifest_sha256: str
    image_profile_sha256: str
    authority_id: str
    journal_generation_id: str
    tpm2_ak_name_hex: str
    tpm2_ak_key_id: str
    nonce: bytes
    quote_message: bytes
    quote_signature: bytes
    pcr_values: bytes
    quote_verified: bool = field(default=False, init=False)
    freshness_verified: bool = field(default=False, init=False)
    pcr_replay_verified: bool = field(default=False, init=False)
    pcr_policy_match_proven: bool = field(default=False, init=False)
    post_baseline_measurements_proven: bool = field(default=False, init=False)
    baseline_event_log_replay_proven: bool = field(default=False, init=False)
    measured_boot_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityVerifiedQuoteEvidence:
    evidence: Nano3FixtureK230MonotonicAuthorityQuoteEvidence
    checker_transcript_sha256: str
    _verification_token: object = field(repr=False, compare=False)
    package_verified: bool = field(default=True, init=False)
    quote_verified: bool = field(default=True, init=False)
    freshness_verified: bool = field(default=True, init=False)
    pcr_replay_verified: bool = field(default=True, init=False)
    pcr_policy_match_proven: bool = field(default=True, init=False)
    post_baseline_measurements_proven: bool = field(default=True, init=False)
    baseline_event_log_replay_proven: bool = field(default=False, init=False)
    measured_boot_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if self._verification_token is not _VERIFIED_TOKEN:
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                "verified authority quote evidence cannot be directly constructed"
            )


Nano3FixtureK230MonotonicAuthorityQuoteChecker = Callable[
    [Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest], bytes
]
Nano3FixtureK230MonotonicAuthorityCommandRunner = Callable[
    [Tuple[str, ...], Path, Mapping[str, str], int],
    Nano3FixtureK230MonotonicAuthorityCommandResult,
]
Nano3FixtureK230MonotonicAuthorityByteReader = Callable[[Path, int], bytes]


_EVIDENCE_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230MonotonicAuthorityQuoteEvidence)
)
_EVIDENCE_CLAIMS = frozenset(
    name
    for name in _EVIDENCE_FIELDS
    if name.endswith("_verified")
    or name.endswith("_proven")
    or name.startswith("authorizes_")
)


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
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence cannot be canonicalized"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_EVIDENCE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence exceeds its byte bound"
        )
    return raw


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"{context} must be a UUID"
        )
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _artifact(value: object, context: str) -> bytes:
    if (
        type(value) is not bytes
        or not value
        or len(value) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority {context} is invalid or oversized"
        )
    return value


def _measurement_digest(*, domain: str, payload_sha256: str) -> bytes:
    return hashlib.sha256(
        _canonical(
            {
                "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MEASUREMENT_SCHEMA,
                "domain": domain,
                "payload_sha256": _sha256(payload_sha256, "measurement payload"),
            }
        )
    ).digest()


def _extend(baseline_sha256: str, event_digest: bytes) -> bytes:
    return hashlib.sha256(bytes.fromhex(_sha256(baseline_sha256, "baseline PCR")) + event_digest).digest()


def expected_nano3_fixture_k230_monotonic_authority_pcr_values(
    *,
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
    package_manifest_sha256: str,
) -> bytes:
    """Replay the exact two post-baseline extensions into a values-format blob."""

    try:
        canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(image_profile)
    except Nano3FixtureK230MonotonicAuthorityImageProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority image profile failed closed: {exc}"
        ) from exc
    package_event = _measurement_digest(
        domain=image_profile.package_event_domain,
        payload_sha256=package_manifest_sha256,
    )
    storage_event = _measurement_digest(
        domain=image_profile.storage_event_domain,
        payload_sha256=image_profile.journal_storage_identity_sha256,
    )
    result = []
    for item in image_profile.baseline_pcrs:
        if item.index == 11:
            result.append(_extend(item.sha256, package_event))
        elif item.index == 15:
            result.append(_extend(item.sha256, storage_event))
        else:
            result.append(bytes.fromhex(item.sha256))
    if tuple(item.index for item in image_profile.baseline_pcrs) != (
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority image PCR selection differs"
        )
    return b"".join(result)


@dataclass(frozen=True)
class _EvidenceContext:
    loaded: Nano3FixtureK230MonotonicAuthorityLoadedPackage
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile
    package_manifest_sha256: str
    image_profile_sha256: str
    expected_pcr_values: bytes


def _context(
    *, package_bytes: bytes, pinned_deployment_authority_public_key: bytes
) -> _EvidenceContext:
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityPackageError as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote package failed closed: {exc}"
        ) from exc
    payloads = dict(loaded.package.payloads)
    profile = loaded.package.envelope.profile
    try:
        image_profile = parse_nano3_fixture_k230_monotonic_authority_image_profile(
            profile_bytes=payloads["image_profile"],
            expected_authority_id=profile.authority_id,
            expected_journal_generation_id=profile.journal_generation_id,
        )
    except Nano3FixtureK230MonotonicAuthorityImageProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote image profile failed closed: {exc}"
        ) from exc
    manifest_sha = hashlib.sha256(loaded.package.envelope.record_bytes).hexdigest()
    return _EvidenceContext(
        loaded=loaded,
        image_profile=image_profile,
        package_manifest_sha256=manifest_sha,
        image_profile_sha256=hashlib.sha256(payloads["image_profile"]).hexdigest(),
        expected_pcr_values=(
            expected_nano3_fixture_k230_monotonic_authority_pcr_values(
                image_profile=image_profile,
                package_manifest_sha256=manifest_sha,
            )
        ),
    )


def _evidence_mapping(
    evidence: Nano3FixtureK230MonotonicAuthorityQuoteEvidence,
) -> dict[str, object]:
    return {
        "schema": evidence.schema,
        "evidence_id": evidence.evidence_id,
        "collected_at_utc": evidence.collected_at_utc,
        "package": {
            "deployment_id": evidence.package_deployment_id,
            "deployment_revision": evidence.package_deployment_revision,
            "manifest_sha256": evidence.package_manifest_sha256,
            "image_profile_sha256": evidence.image_profile_sha256,
        },
        "authority": {
            "authority_id": evidence.authority_id,
            "journal_generation_id": evidence.journal_generation_id,
        },
        "attestation_key": {
            "name_hex": evidence.tpm2_ak_name_hex,
            "key_id": evidence.tpm2_ak_key_id,
        },
        "quote": {
            "qualification_nonce_b64": base64.b64encode(evidence.nonce).decode("ascii"),
            "message_b64": base64.b64encode(evidence.quote_message).decode("ascii"),
            "signature_b64": base64.b64encode(evidence.quote_signature).decode("ascii"),
            "pcr_bank": "sha256",
            "pcr_selection": list(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION),
            "pcr_values_format": "values",
            "pcr_values_b64": base64.b64encode(evidence.pcr_values).decode("ascii"),
        },
        "claims": {name: getattr(evidence, name) for name in sorted(_EVIDENCE_CLAIMS)},
    }


def build_nano3_fixture_k230_monotonic_authority_quote_evidence(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    evidence_id: str,
    collected_at_utc: int,
    nonce: bytes,
    quote_artifacts: Nano3FixtureK230MonotonicAuthorityQuoteArtifacts,
) -> bytes:
    context = _context(
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
    )
    _uuid(evidence_id, "authority quote evidence ID")
    if type(collected_at_utc) is not int or not 1 <= collected_at_utc <= _MAX_CLOCK:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote collection time is invalid"
        )
    if type(nonce) is not bytes or len(nonce) != 32:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote nonce must be exactly 32 externally fresh bytes"
        )
    if type(quote_artifacts) is not Nano3FixtureK230MonotonicAuthorityQuoteArtifacts:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "exact authority quote artifacts are required"
        )
    message = _artifact(quote_artifacts.quote_message, "quote message")
    signature = _artifact(quote_artifacts.quote_signature, "quote signature")
    if quote_artifacts.pcr_values != context.expected_pcr_values:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote PCR values differ from replayed image policy"
        )
    profile = context.loaded.package.envelope.profile
    evidence = Nano3FixtureK230MonotonicAuthorityQuoteEvidence(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_EVIDENCE_SCHEMA,
        evidence_id=evidence_id,
        collected_at_utc=collected_at_utc,
        package_deployment_id=profile.deployment_id,
        package_deployment_revision=profile.deployment_revision,
        package_manifest_sha256=context.package_manifest_sha256,
        image_profile_sha256=context.image_profile_sha256,
        authority_id=profile.authority_id,
        journal_generation_id=profile.journal_generation_id,
        tpm2_ak_name_hex=context.image_profile.tpm2_ak_name_hex,
        tpm2_ak_key_id=context.image_profile.tpm2_ak_key_id,
        nonce=nonce,
        quote_message=message,
        quote_signature=signature,
        pcr_values=quote_artifacts.pcr_values,
    )
    return _canonical(_evidence_mapping(evidence))


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                f"authority quote evidence contains duplicate field: {key}"
            )
        result[key] = value
    return result


def _exact(value: object, keys: set[str], context: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != keys:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote {context} fields differ"
        )
    return value


def _b64(value: object, context: str, maximum: int) -> bytes:
    if type(value) is not str or not value or len(value) > ((maximum + 2) // 3) * 4:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote {context} is invalid or oversized"
        )
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote {context} is not canonical base64"
        ) from exc
    if not raw or len(raw) > maximum or base64.b64encode(raw).decode("ascii") != value:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote {context} is not canonical base64"
        )
    return raw


def _parse_evidence(raw: bytes) -> Nano3FixtureK230MonotonicAuthorityQuoteEvidence:
    if (
        type(raw) is not bytes
        or not raw
        or len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_EVIDENCE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence bytes are invalid or oversized"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence is not valid bounded ASCII JSON"
        ) from exc
    top = _exact(
        value,
        {
            "schema",
            "evidence_id",
            "collected_at_utc",
            "package",
            "authority",
            "attestation_key",
            "quote",
            "claims",
        },
        "top-level",
    )
    package = _exact(
        top["package"],
        {"deployment_id", "deployment_revision", "manifest_sha256", "image_profile_sha256"},
        "package",
    )
    authority = _exact(
        top["authority"], {"authority_id", "journal_generation_id"}, "authority"
    )
    ak = _exact(top["attestation_key"], {"name_hex", "key_id"}, "attestation key")
    quote = _exact(
        top["quote"],
        {
            "qualification_nonce_b64",
            "message_b64",
            "signature_b64",
            "pcr_bank",
            "pcr_selection",
            "pcr_values_format",
            "pcr_values_b64",
        },
        "quote",
    )
    claims = _exact(top["claims"], set(_EVIDENCE_CLAIMS), "claims")
    if any(item is not False for item in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence contains proof claims"
        )
    if (
        top["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_EVIDENCE_SCHEMA
        or quote["pcr_bank"] != "sha256"
        or quote["pcr_selection"]
        != list(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION)
        or quote["pcr_values_format"] != "values"
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote schema or PCR contract differs"
        )
    collected = top["collected_at_utc"]
    revision = package["deployment_revision"]
    if type(collected) is not int or not 1 <= collected <= _MAX_CLOCK:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote collection time is invalid"
        )
    if type(revision) is not int or not 1 <= revision <= 0xFFFF:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote package revision is invalid"
        )
    evidence = Nano3FixtureK230MonotonicAuthorityQuoteEvidence(
        schema=top["schema"],
        evidence_id=_uuid(top["evidence_id"], "authority quote evidence ID"),
        collected_at_utc=collected,
        package_deployment_id=_uuid(package["deployment_id"], "authority package deployment ID"),
        package_deployment_revision=revision,
        package_manifest_sha256=_sha256(package["manifest_sha256"], "package manifest"),
        image_profile_sha256=_sha256(package["image_profile_sha256"], "image profile"),
        authority_id=authority["authority_id"],
        journal_generation_id=_uuid(
            authority["journal_generation_id"], "authority journal generation ID"
        ),
        tpm2_ak_name_hex=ak["name_hex"],
        tpm2_ak_key_id=ak["key_id"],
        nonce=_b64(quote["qualification_nonce_b64"], "nonce", 32),
        quote_message=_b64(
            quote["message_b64"],
            "message",
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES,
        ),
        quote_signature=_b64(
            quote["signature_b64"],
            "signature",
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES,
        ),
        pcr_values=_b64(quote["pcr_values_b64"], "PCR values", 32 * 6),
    )
    if len(evidence.nonce) != 32 or len(evidence.pcr_values) != 32 * 6:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote nonce or PCR value length differs"
        )
    if _canonical(_evidence_mapping(evidence)) != raw:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence is not canonical"
        )
    return evidence


def verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
    *,
    evidence_bytes: bytes,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    expected_nonce: bytes,
    quote_checker: Nano3FixtureK230MonotonicAuthorityQuoteChecker,
) -> Nano3FixtureK230MonotonicAuthorityVerifiedQuoteEvidence:
    if type(expected_nonce) is not bytes or len(expected_nonce) != 32:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote expected nonce must be exactly 32 external bytes"
        )
    if not callable(quote_checker):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote checker is required"
        )
    evidence = _parse_evidence(evidence_bytes)
    context = _context(
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
    )
    profile = context.loaded.package.envelope.profile
    if (
        evidence.package_deployment_id != profile.deployment_id
        or evidence.package_deployment_revision != profile.deployment_revision
        or evidence.package_manifest_sha256 != context.package_manifest_sha256
        or evidence.image_profile_sha256 != context.image_profile_sha256
        or evidence.authority_id != profile.authority_id
        or evidence.journal_generation_id != profile.journal_generation_id
        or evidence.tpm2_ak_name_hex != context.image_profile.tpm2_ak_name_hex
        or evidence.tpm2_ak_key_id != context.image_profile.tpm2_ak_key_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote evidence differs from the signed package"
        )
    if evidence.nonce != expected_nonce:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote qualification nonce differs from the external challenge"
        )
    if evidence.pcr_values != context.expected_pcr_values:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote PCR values differ from replayed image policy"
        )
    request = Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest(
        image_profile=context.image_profile,
        nonce=evidence.nonce,
        quote_message=evidence.quote_message,
        quote_signature=evidence.quote_signature,
        pcr_values=evidence.pcr_values,
    )
    try:
        transcript = quote_checker(request)
    except Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError:
        raise
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote checker failed"
        ) from exc
    if (
        type(transcript) is not bytes
        or not transcript
        or len(transcript)
        > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_CHECKER_TRANSCRIPT_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote checker transcript is invalid or oversized"
        )
    return Nano3FixtureK230MonotonicAuthorityVerifiedQuoteEvidence(
        evidence=evidence,
        checker_transcript_sha256=hashlib.sha256(transcript).hexdigest(),
        _verification_token=_VERIFIED_TOKEN,
    )


def _read_regular(path: Path, maximum: int) -> bytes:
    if not isinstance(path, Path) or not maximum > 0 or path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote executable path is invalid"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote executable cannot be opened"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or not 0 < metadata.st_size <= maximum:
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                "authority quote executable metadata differs"
            )
        chunks = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                    "authority quote executable is truncated"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                "authority quote executable changed while reading"
            )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _run_command(
    arguments: Tuple[str, ...],
    cwd: Path,
    environment: Mapping[str, str],
    timeout_seconds: int,
) -> Nano3FixtureK230MonotonicAuthorityCommandResult:
    try:
        completed = subprocess.run(
            list(arguments),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            cwd=cwd,
            env=dict(environment),
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote command could not execute"
        ) from exc
    if (
        type(completed.stdout) is not bytes
        or type(completed.stderr) is not bytes
        or len(completed.stdout)
        > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_CHECKER_TRANSCRIPT_BYTES
        or len(completed.stderr)
        > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_CHECKER_TRANSCRIPT_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote command output is invalid or oversized"
        )
    return Nano3FixtureK230MonotonicAuthorityCommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _mapped(root: Path, absolute: str) -> Path:
    if not isinstance(root, Path) or not root.is_absolute():
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote filesystem root must be absolute"
        )
    pure = PurePosixPath(absolute)
    if not pure.is_absolute() or ".." in pure.parts:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote tool path is not canonical absolute POSIX"
        )
    return root.joinpath(*pure.parts[1:])


def _check_tool(
    *,
    path: Path,
    expected_sha256: str,
    reader: Nano3FixtureK230MonotonicAuthorityByteReader,
    runner: Nano3FixtureK230MonotonicAuthorityCommandRunner,
    environment: Mapping[str, str],
) -> None:
    try:
        raw = reader(path, 32 * 1024 * 1024)
    except Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError:
        raise
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote executable reader failed"
        ) from exc
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote executable differs from the signed image profile"
        )
    result = runner((str(path), "--version"), Path("/"), environment, 5)
    if type(result) is not Nano3FixtureK230MonotonicAuthorityCommandResult:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority tpm2-tools version command result is not exact"
        )
    match = _TPM2_TOOLS_VERSION.fullmatch(result.stdout)
    if (
        result.returncode != 0
        or result.stderr
        or match is None
        or match.group(1).decode("ascii")
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION
    ):
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority tpm2-tools runtime version differs"
        )


def verify_nano3_fixture_k230_monotonic_authority_quote_with_pinned_tool(
    request: Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest,
    *,
    filesystem_root: Path = Path("/"),
    command_runner: Nano3FixtureK230MonotonicAuthorityCommandRunner = _run_command,
    executable_reader: Nano3FixtureK230MonotonicAuthorityByteReader = _read_regular,
) -> bytes:
    """Verify one quote offline using the exact signed tpm2_checkquote binary."""

    if type(request) is not Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "exact authority quote verification request is required"
        )
    profile = request.image_profile
    try:
        canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(profile)
    except Nano3FixtureK230MonotonicAuthorityImageProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            f"authority quote verifier image profile failed closed: {exc}"
        ) from exc
    _artifact(request.quote_message, "quote message")
    _artifact(request.quote_signature, "quote signature")
    if type(request.nonce) is not bytes or len(request.nonce) != 32:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote verifier nonce must be exactly 32 bytes"
        )
    if type(request.pcr_values) is not bytes or len(request.pcr_values) != 32 * 6:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote verifier PCR values differ"
        )
    if profile.tpm2_tools_version != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote verifier version is not security-qualified"
        )
    checker = _mapped(filesystem_root, profile.tpm2_checkquote_path)
    environment = dict(_ENVIRONMENT)
    environment["TPM2TOOLS_TCTI"] = "none"
    _check_tool(
        path=checker,
        expected_sha256=profile.tpm2_checkquote_sha256,
        reader=executable_reader,
        runner=command_runner,
        environment=environment,
    )
    public_key = serialization.load_der_public_key(profile.tpm2_ak_public_key_spki_der)
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with tempfile.TemporaryDirectory(prefix="dcent-nano3-quote-check-") as temporary:
        root = Path(temporary)
        files = {
            "public": root / "ak.pem",
            "message": root / "quote.msg",
            "signature": root / "quote.sig",
            "pcr": root / "quote.pcr-values",
        }
        files["public"].write_bytes(public_pem)
        files["message"].write_bytes(request.quote_message)
        files["signature"].write_bytes(request.quote_signature)
        files["pcr"].write_bytes(request.pcr_values)
        arguments = (
            str(checker),
            "--public",
            str(files["public"]),
            "--message",
            str(files["message"]),
            "--signature",
            str(files["signature"]),
            "--pcr",
            str(files["pcr"]),
            "--pcr-list",
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_LIST,
            "--qualification",
            request.nonce.hex(),
            "--hash-algorithm",
            "sha256",
        )
        result = command_runner(
            arguments,
            root,
            environment,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_TIMEOUT_SECONDS,
        )
    if type(result) is not Nano3FixtureK230MonotonicAuthorityCommandResult:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority checkquote command result is not exact"
        )
    if result.returncode != 0:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "pinned tpm2_checkquote rejected the authority quote"
        )
    return _canonical(
        {
            "schema": "dcent.nano3.fixture-k230-monotonic-authority-checkquote-transcript.v1",
            "tool_sha256": profile.tpm2_checkquote_sha256,
            "tool_version": profile.tpm2_tools_version,
            "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
            "returncode": result.returncode,
        }
    )


def collect_nano3_fixture_k230_monotonic_authority_quote(
    *,
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
    package_manifest_sha256: str,
    nonce: bytes,
    filesystem_root: Path = Path("/"),
    command_runner: Nano3FixtureK230MonotonicAuthorityCommandRunner = _run_command,
    executable_reader: Nano3FixtureK230MonotonicAuthorityByteReader = _read_regular,
) -> Nano3FixtureK230MonotonicAuthorityQuoteArtifacts:
    """Contact the exact TPM and collect one nonce-qualified values-format quote."""

    if type(nonce) is not bytes or len(nonce) != 32:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "authority quote nonce must be exactly 32 externally fresh bytes"
        )
    expected_pcrs = expected_nano3_fixture_k230_monotonic_authority_pcr_values(
        image_profile=image_profile,
        package_manifest_sha256=package_manifest_sha256,
    )
    quote_tool = _mapped(filesystem_root, image_profile.tpm2_quote_path)
    environment = dict(_ENVIRONMENT)
    environment["TPM2TOOLS_TCTI"] = NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TCTI
    _check_tool(
        path=quote_tool,
        expected_sha256=image_profile.tpm2_quote_sha256,
        reader=executable_reader,
        runner=command_runner,
        environment=environment,
    )
    with tempfile.TemporaryDirectory(prefix="dcent-nano3-quote-collect-") as temporary:
        root = Path(temporary)
        message = root / "quote.msg"
        signature = root / "quote.sig"
        pcr_values = root / "quote.pcr-values"
        arguments = (
            str(quote_tool),
            "--key-context",
            f"0x{image_profile.tpm2_ak_handle:08x}",
            "--pcr-list",
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_LIST,
            "--qualification",
            nonce.hex(),
            "--message",
            str(message),
            "--signature",
            str(signature),
            "--pcr",
            str(pcr_values),
            "--pcrs_format",
            "values",
            "--hash-algorithm",
            "sha256",
            "--scheme",
            "ecdsa",
        )
        result = command_runner(
            arguments,
            root,
            environment,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_TIMEOUT_SECONDS,
        )
        if type(result) is not Nano3FixtureK230MonotonicAuthorityCommandResult:
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                "authority quote command result is not exact"
            )
        if result.returncode != 0:
            raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
                "pinned tpm2_quote failed"
            )
        artifacts = Nano3FixtureK230MonotonicAuthorityQuoteArtifacts(
            quote_message=_read_regular(message, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES),
            quote_signature=_read_regular(
                signature, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES
            ),
            pcr_values=_read_regular(pcr_values, 32 * 6),
        )
    if artifacts.pcr_values != expected_pcrs:
        raise Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError(
            "live TPM PCR values differ from replayed image policy"
        )
    return artifacts


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_QUOTE_EVIDENCE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MEASUREMENT_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_LIST",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TCTI",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_EVIDENCE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_QUOTE_ARTIFACT_BYTES",
    "Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError",
    "Nano3FixtureK230MonotonicAuthorityQuoteArtifacts",
    "Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest",
    "Nano3FixtureK230MonotonicAuthorityCommandResult",
    "Nano3FixtureK230MonotonicAuthorityQuoteEvidence",
    "Nano3FixtureK230MonotonicAuthorityVerifiedQuoteEvidence",
    "expected_nano3_fixture_k230_monotonic_authority_pcr_values",
    "build_nano3_fixture_k230_monotonic_authority_quote_evidence",
    "verify_nano3_fixture_k230_monotonic_authority_quote_evidence",
    "verify_nano3_fixture_k230_monotonic_authority_quote_with_pinned_tool",
    "collect_nano3_fixture_k230_monotonic_authority_quote",
]
