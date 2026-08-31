# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for signed Nano 3 fixture-run receipt v2 records."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import k230_release_manifest_v6 as release_v6
from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as proof_v3
from dcent_toolbox.core.nano3_protected_coexistence_proof_v3 import (
    Nano3ProtectedV3Fixture,
    Nano3ProtectedV3RunSummary,
    Nano3ProtectedV3Target,
)


NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA = "dcent.nano3.fixture-run-receipt.v2"
NANO3_FIXTURE_RUN_RECEIPT_V2_ROLE = "nano3-fixture-run-authority"
NANO3_FIXTURE_RUN_RECEIPT_V2_PURPOSE = "commit-exact-protected-run-receipt"
NANO3_FIXTURE_RUN_RECEIPT_V2_OUTCOME = "protected-run-receipt-committed"
NANO3_FIXTURE_RUN_RECEIPT_V2_SCOPE = "signed-run-receipt-claims-only"
NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_BYTES = 128 * 1024
NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_DEPTH = 18
NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_COMMIT_LATENCY_SECONDS = 5
NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_AGE_SECONDS = 7 * 24 * 60 * 60


class Nano3FixtureRunReceiptV2Error(RuntimeError):
    """A fixture-run receipt v2 failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Trust:
    admitted_erase_trust_profile_sha256: str
    run_receipt_authority_key_id: str


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Release:
    candidate_manifest_sha256: str
    deployment_permit_sha256: str
    production_qualification_sha256: str
    candidate_image_sha256: str


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Session:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Commit:
    counter_domain: str
    predecessor_counter: int
    receipt_counter: int
    committed_at_utc: int
    durable_log_committed: bool
    rollback_protected: bool
    outcome: str


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2:
    schema: str
    receipt_id: str
    trust: Nano3FixtureRunReceiptV2Trust
    release: Nano3FixtureRunReceiptV2Release
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    session: Nano3FixtureRunReceiptV2Session
    run_summary: Nano3ProtectedV3RunSummary
    commit: Nano3FixtureRunReceiptV2Commit
    signer: Nano3FixtureRunReceiptV2Signer


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2ExpectedBindings:
    receipt_id: str
    trust: Nano3FixtureRunReceiptV2Trust
    release: Nano3FixtureRunReceiptV2Release
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    session: Nano3FixtureRunReceiptV2Session
    run_summary: Nano3ProtectedV3RunSummary
    commit: Nano3FixtureRunReceiptV2Commit


@dataclass(frozen=True)
class Nano3FixtureRunReceiptV2Verification:
    receipt: Nano3FixtureRunReceiptV2
    receipt_sha256: str
    authority_public_key_sha256: str
    run_summary_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    run_summary_semantics_verified: bool = field(default=True, init=False)
    adjacent_counter_attested: bool = field(default=True, init=False)
    durable_log_attested: bool = field(default=True, init=False)
    rollback_protection_attested: bool = field(default=True, init=False)
    evidence_files_reverified: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    ledger_durability_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    physical_coexistence_proven: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=NANO3_FIXTURE_RUN_RECEIPT_V2_SCOPE,
        init=False,
    )


def _duplicates(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureRunReceiptV2Error(
                f"fixture-run receipt repeats JSON key {key}"
            )
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> None:
    if level > NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_DEPTH:
        raise Nano3FixtureRunReceiptV2Error("fixture-run receipt nesting exceeds bound")
    if type(value) is dict:
        for item in value.values():
            _depth(item, level + 1)
    elif type(value) is list:
        for item in value:
            _depth(item, level + 1)


def canonical_nano3_fixture_run_receipt_v2_bytes(
    value: Mapping[str, object],
) -> bytes:
    if type(value) is not dict:
        raise Nano3FixtureRunReceiptV2Error(
            "canonical fixture-run receipt input must be an exact dict"
        )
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
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt is not canonically serializable"
        ) from exc


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not (
        0 < len(raw) <= NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_BYTES
    ):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt must be bounded immutable bytes"
        )
    try:
        root = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(
                Nano3FixtureRunReceiptV2Error("floating-point JSON is forbidden")
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                Nano3FixtureRunReceiptV2Error("non-finite JSON is forbidden")
            ),
        )
    except Nano3FixtureRunReceiptV2Error:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt is not strict ASCII JSON"
        ) from exc
    if type(root) is not dict:
        raise Nano3FixtureRunReceiptV2Error("fixture-run receipt root must be an object")
    _depth(root)
    if canonical_nano3_fixture_run_receipt_v2_bytes(root) != raw:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt is not canonical JSON"
        )
    return root


def _translate(value: object, callback: object, context: str) -> object:
    try:
        return callback(value)  # type: ignore[operator]
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3FixtureRunReceiptV2Error(f"{context}: {exc}") from exc


def _typed(value: object, cls: type[object], context: str) -> Dict[str, object]:
    try:
        return proof_v3._typed(value, cls, context)
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3FixtureRunReceiptV2Error(f"{context}: {exc}") from exc


def _sha(value: object, context: str) -> str:
    return _translate(value, lambda item: proof_v3._sha(item, context), context)  # type: ignore[return-value]


def _key_id(value: object, context: str) -> str:
    return _translate(value, lambda item: proof_v3._key_id(item, context), context)  # type: ignore[return-value]


def _uuid4(value: object, context: str) -> str:
    return _translate(value, lambda item: proof_v3._uuid4(item, context), context)  # type: ignore[return-value]


def _text(value: object, context: str) -> str:
    return _translate(value, lambda item: proof_v3._text(item, context), context)  # type: ignore[return-value]


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    return _translate(
        value,
        lambda item: proof_v3._integer(item, context, minimum, maximum),
        context,
    )  # type: ignore[return-value]


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3FixtureRunReceiptV2Error(f"{context} must be exactly true")
    return True


def _parse_trust(value: object) -> Nano3FixtureRunReceiptV2Trust:
    item = _typed(value, Nano3FixtureRunReceiptV2Trust, "trust")
    return Nano3FixtureRunReceiptV2Trust(
        _sha(
            item["admitted_erase_trust_profile_sha256"],
            "trust.admitted_erase_trust_profile_sha256",
        ),
        _key_id(
            item["run_receipt_authority_key_id"],
            "trust.run_receipt_authority_key_id",
        ),
    )


def _parse_release(value: object) -> Nano3FixtureRunReceiptV2Release:
    item = _typed(value, Nano3FixtureRunReceiptV2Release, "release")
    result = Nano3FixtureRunReceiptV2Release(
        *(
            _sha(item[name], f"release.{name}")
            for name in Nano3FixtureRunReceiptV2Release.__dataclass_fields__
        )
    )
    if len(set(asdict(result).values())) != len(asdict(result)):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt release digests must be distinct"
        )
    return result


def _parse_session(value: object) -> Nano3FixtureRunReceiptV2Session:
    item = _typed(value, Nano3FixtureRunReceiptV2Session, "session")
    result = Nano3FixtureRunReceiptV2Session(
        _uuid4(item["session_id"], "session.session_id"),
        _uuid4(item["campaign_id"], "session.campaign_id"),
        _sha(item["host_challenge"], "session.host_challenge"),
        _sha(item["operation_nonce"], "session.operation_nonce"),
    )
    if result.host_challenge == result.operation_nonce:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run host challenge and operation nonce must differ"
        )
    return result


def _parse_commit(
    value: object,
    run_summary: Nano3ProtectedV3RunSummary,
) -> Nano3FixtureRunReceiptV2Commit:
    item = _typed(value, Nano3FixtureRunReceiptV2Commit, "commit")
    result = Nano3FixtureRunReceiptV2Commit(
        _text(item["counter_domain"], "commit.counter_domain"),
        _integer(item["predecessor_counter"], "commit.predecessor_counter", 0, 2**63 - 2),
        _integer(item["receipt_counter"], "commit.receipt_counter", 1, 2**63 - 1),
        _integer(item["committed_at_utc"], "commit.committed_at_utc", 1, 2**63 - 1),
        _true(item["durable_log_committed"], "commit.durable_log_committed"),
        _true(item["rollback_protected"], "commit.rollback_protected"),
        _text(item["outcome"], "commit.outcome"),
    )
    if result.receipt_counter != result.predecessor_counter + 1:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt counter is not predecessor plus one"
        )
    if (
        result.counter_domain != run_summary.counter_domain
        or result.predecessor_counter != run_summary.predecessor_counter
        or result.receipt_counter != run_summary.receipt_counter
        or result.durable_log_committed != run_summary.durable_log_committed
    ):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run commit differs from signed run summary"
        )
    if not (
        run_summary.observation_ended_at_utc
        <= result.committed_at_utc
        <= run_summary.observation_ended_at_utc
        + NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_COMMIT_LATENCY_SECONDS
    ):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt commit latency exceeds five seconds"
        )
    if result.outcome != NANO3_FIXTURE_RUN_RECEIPT_V2_OUTCOME:
        raise Nano3FixtureRunReceiptV2Error("fixture-run receipt outcome differs")
    return result


def _parse_signer(value: object, key_id: str) -> Nano3FixtureRunReceiptV2Signer:
    item = _typed(value, Nano3FixtureRunReceiptV2Signer, "signer")
    result = Nano3FixtureRunReceiptV2Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _true(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != key_id
        or result.role != NANO3_FIXTURE_RUN_RECEIPT_V2_ROLE
        or result.purpose != NANO3_FIXTURE_RUN_RECEIPT_V2_PURPOSE
    ):
        raise Nano3FixtureRunReceiptV2Error("fixture-run receipt signer contract differs")
    return result


def parse_nano3_fixture_run_receipt_v2(
    record_bytes: bytes,
) -> Nano3FixtureRunReceiptV2:
    root = _load(record_bytes)
    expected_fields = tuple(Nano3FixtureRunReceiptV2.__dataclass_fields__)
    if set(root) != set(expected_fields):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt fields differ from v2 contract"
        )
    if root["schema"] != NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA:
        raise Nano3FixtureRunReceiptV2Error("unsupported fixture-run receipt schema")
    trust = _parse_trust(root["trust"])
    try:
        target = proof_v3._parse_target(root["target"])
        fixture = proof_v3._parse_fixture(root["fixture"])
        run_summary = proof_v3._parse_run_summary(root["run_summary"])
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3FixtureRunReceiptV2Error(f"fixture-run receipt content: {exc}") from exc
    return Nano3FixtureRunReceiptV2(
        NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA,
        _uuid4(root["receipt_id"], "receipt_id"),
        trust,
        _parse_release(root["release"]),
        target,
        fixture,
        _parse_session(root["session"]),
        run_summary,
        _parse_commit(root["commit"], run_summary),
        _parse_signer(root["signer"], trust.run_receipt_authority_key_id),
    )


def build_nano3_fixture_run_receipt_v2(
    *,
    expected_bindings: Nano3FixtureRunReceiptV2ExpectedBindings,
) -> bytes:
    if type(expected_bindings) is not Nano3FixtureRunReceiptV2ExpectedBindings:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt builder requires exact expected bindings"
        )
    receipt = Nano3FixtureRunReceiptV2(
        NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA,
        expected_bindings.receipt_id,
        expected_bindings.trust,
        expected_bindings.release,
        expected_bindings.target,
        expected_bindings.fixture,
        expected_bindings.session,
        expected_bindings.run_summary,
        expected_bindings.commit,
        Nano3FixtureRunReceiptV2Signer(
            "ed25519",
            expected_bindings.trust.run_receipt_authority_key_id,
            True,
            NANO3_FIXTURE_RUN_RECEIPT_V2_ROLE,
            NANO3_FIXTURE_RUN_RECEIPT_V2_PURPOSE,
        ),
    )
    raw = canonical_nano3_fixture_run_receipt_v2_bytes(asdict(receipt))
    parse_nano3_fixture_run_receipt_v2(raw)
    return raw


def verify_nano3_fixture_run_receipt_v2(
    *,
    record_bytes: bytes,
    signature: bytes,
    authority_public_key: bytes,
    expected_bindings: Nano3FixtureRunReceiptV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureRunReceiptV2Verification:
    receipt = parse_nano3_fixture_run_receipt_v2(record_bytes)
    expected_raw = build_nano3_fixture_run_receipt_v2(
        expected_bindings=expected_bindings
    )
    if record_bytes != expected_raw:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not (
        receipt.commit.committed_at_utc
        <= now
        <= receipt.commit.committed_at_utc + NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_AGE_SECONDS
    ):
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt is future-dated or older than seven days"
        )
    try:
        key = release_v6._validate_public_key(authority_public_key)
        admitted_signature = release_v6._validate_signature(signature)
    except release_v6.K230ReleaseManifestV6Error as exc:
        raise Nano3FixtureRunReceiptV2Error(
            f"fixture-run receipt Ed25519 admission failed: {exc}"
        ) from exc
    key_sha256 = hashlib.sha256(key).hexdigest()
    if receipt.trust.run_receipt_authority_key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt key ID differs from supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureRunReceiptV2Error(
            "fixture-run receipt detached signature is invalid"
        ) from exc
    run_summary_bytes = (
        proof_v3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
            receipt.run_summary
        )
    )
    return Nano3FixtureRunReceiptV2Verification(
        receipt,
        hashlib.sha256(record_bytes).hexdigest(),
        key_sha256,
        hashlib.sha256(run_summary_bytes).hexdigest(),
        now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("verify_nano3_")
]
