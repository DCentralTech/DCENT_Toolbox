# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for signed Nano 3 protected-coexistence proof v3 records."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import k230_release_manifest_v6 as release_v6


NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA = (
    "dcent.nano3.protected-coexistence-live-proof.v3"
)
NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA = (
    "dcent.nano3.fixture-run-receipt-summary.v2"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE = (
    "nano3-protected-coexistence-passed-v3"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_ROLE = (
    "nano3-protected-proof-safety-authority"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_PURPOSE = (
    "approve-exact-protected-coexistence-run"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_ROLE = "nano3-fixture-run-authority"
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_PURPOSE = (
    "attest-exact-post-run-receipt-summary"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME = (
    "protected-coexistence-completed"
)
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_BYTES = 192 * 1024
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_DEPTH = 18
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_VALIDITY_SECONDS = 7 * 24 * 60 * 60
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MIN_RUN_SECONDS = 300
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_RUN_SECONDS = 24 * 60 * 60
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MIN_HASHRATE_HS = 1_000_000_000_000
NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_HASHRATE_HS = 100_000_000_000_000_000
_PLACEHOLDERS = frozenset(
    {
        "candidate",
        "changeme",
        "dummy",
        "example",
        "pending",
        "placeholder",
        "sample",
        "tbd",
        "unknown",
        "unverified",
    }
)


class Nano3ProtectedCoexistenceProofV3Error(RuntimeError):
    """A protected-coexistence proof v3 failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3ProtectedV3Trust:
    admitted_erase_trust_profile_sha256: str
    safety_authority_key_id: str
    run_receipt_authority_key_id: str


@dataclass(frozen=True)
class Nano3ProtectedV3Promotion:
    candidate_manifest_sha256: str
    deployment_permit_sha256: str
    production_qualification_sha256: str
    candidate_image_sha256: str
    post_run_receipt_sha256: str


@dataclass(frozen=True)
class Nano3ProtectedV3Target:
    manufacturer: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_evidence_sha256: str
    nand_fingerprint_sha256: str


@dataclass(frozen=True)
class Nano3ProtectedV3Fixture:
    fixture_id: str
    station_id: str
    controller_id: str
    controller_firmware_sha256: str
    charger_asset_id: str
    charger_identity_sha256: str
    cable_asset_id: str
    cable_identity_sha256: str


@dataclass(frozen=True)
class Nano3ProtectedV3RunSummary:
    schema: str
    counter_domain: str
    predecessor_counter: int
    receipt_counter: int
    boot_id: str
    kernel_release: str
    rootfs_slot: str
    btcminer_executable_sha256: str
    btcminer_process_owner: str
    stock_btcminer_owner_confirmed: bool
    dcentrald_autostart_disabled: bool
    observation_started_at_utc: int
    observation_ended_at_utc: int
    accepted_share_delta: int
    rejected_shares: int
    hardware_errors: int
    hashrate_hs: int
    ssh_responsive_after_hashing: bool
    fan_rpm: int
    inlet_temperature_millic: int
    outlet_temperature_millic: int
    evidence_manifest_sha256: str
    boot_identity_sha256: str
    mining_share_window_sha256: str
    payout_address_validation_sha256: str
    post_hash_ssh_management_sha256: str
    stock_btcminer_runtime_sha256: str
    thermal_fan_snapshot_sha256: str
    outcome: str
    durable_log_committed: bool


@dataclass(frozen=True)
class Nano3ProtectedV3RunProof:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str
    public_key_hex: str
    signature_hex: str


@dataclass(frozen=True)
class Nano3ProtectedV3Approval:
    scope: str
    protected_coexistence_passed: bool
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3ProtectedV3Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3ProtectedCoexistenceProofV3:
    schema: str
    proof_id: str
    trust: Nano3ProtectedV3Trust
    promotion: Nano3ProtectedV3Promotion
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    run_summary: Nano3ProtectedV3RunSummary
    run_proof: Nano3ProtectedV3RunProof
    approval: Nano3ProtectedV3Approval
    signer: Nano3ProtectedV3Signer


@dataclass(frozen=True)
class Nano3ProtectedCoexistenceProofV3ExpectedBindings:
    proof_id: str
    trust: Nano3ProtectedV3Trust
    promotion: Nano3ProtectedV3Promotion
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    run_summary: Nano3ProtectedV3RunSummary
    approval: Nano3ProtectedV3Approval


@dataclass(frozen=True)
class Nano3ProtectedCoexistenceProofV3Verification:
    proof: Nano3ProtectedCoexistenceProofV3
    proof_sha256: str
    safety_public_key_sha256: str
    run_public_key_sha256: str
    run_summary_sha256: str
    verification_time_utc: int
    safety_signature_verified: bool = field(default=True, init=False)
    run_signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    independent_roles_verified: bool = field(default=True, init=False)
    evidence_files_reverified: bool = field(default=False, init=False)
    post_run_receipt_file_reverified: bool = field(default=False, init=False)
    physical_coexistence_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE,
        init=False,
    )


def _duplicates(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3ProtectedCoexistenceProofV3Error(
                f"duplicate protected-proof JSON key: {key}"
            )
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> None:
    if level > NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_DEPTH:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof nesting exceeds bound"
        )
    if type(value) is dict:
        for item in value.values():
            _depth(item, level + 1)
    elif type(value) is list:
        for item in value:
            _depth(item, level + 1)


def canonical_nano3_protected_coexistence_proof_v3_bytes(
    value: Mapping[str, object],
) -> bytes:
    if type(value) is not dict:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "canonical protected-proof input must be an exact dict"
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
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof is not canonically serializable"
        ) from exc


def canonical_nano3_protected_coexistence_run_summary_v2_bytes(
    value: Nano3ProtectedV3RunSummary,
) -> bytes:
    if type(value) is not Nano3ProtectedV3RunSummary:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run summary must use its exact typed class"
        )
    return canonical_nano3_protected_coexistence_proof_v3_bytes(asdict(value))


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not (
        0 < len(raw) <= NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_BYTES
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof must be bounded immutable bytes"
        )
    try:
        root = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(
                Nano3ProtectedCoexistenceProofV3Error(
                    "floating-point JSON is forbidden"
                )
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                Nano3ProtectedCoexistenceProofV3Error(
                    "non-finite JSON is forbidden"
                )
            ),
        )
    except Nano3ProtectedCoexistenceProofV3Error:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof is not strict ASCII JSON"
        ) from exc
    if type(root) is not dict:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof root must be an object"
        )
    _depth(root)
    if canonical_nano3_protected_coexistence_proof_v3_bytes(root) != raw:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof is not canonical JSON"
        )
    return root


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3ProtectedCoexistenceProofV3Error(f"{context} must be an object")
    return value


def _keys(value: Dict[str, object], names: Tuple[str, ...], context: str) -> None:
    if set(value) != set(names):
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} fields differ from v3 contract"
        )


def _text(value: object, context: str, maximum: int = 128) -> str:
    if type(value) is not str or not 0 < len(value) <= maximum:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} must be bounded text"
        )
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} must be ASCII"
        ) from exc
    if value.strip() != value or any(ord(char) < 0x21 for char in value):
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} contains forbidden whitespace"
        )
    if value.lower() in _PLACEHOLDERS:
        raise Nano3ProtectedCoexistenceProofV3Error(f"{context} is a placeholder")
    return value


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or text != text.lower():
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} must be lowercase SHA-256"
        )
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} is not SHA-256 hex"
        ) from exc
    if len(raw) != 32 or raw == b"\x00" * 32:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} is zero or malformed"
        )
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    if not text.startswith("ed25519-sha256:"):
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} is not an Ed25519 key ID"
        )
    _sha(text.split(":", 1)[1], context)
    return text


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} is outside its integer bound"
        )
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3ProtectedCoexistenceProofV3Error(f"{context} must be boolean")
    return value


def _uuid4(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} must be a UUID"
        ) from exc
    if parsed.version != 4 or str(parsed) != text:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"{context} must be canonical UUIDv4"
        )
    return text


def _typed(value: object, cls: type[object], context: str) -> Dict[str, object]:
    item = _object(value, context)
    _keys(item, tuple(cls.__dataclass_fields__), context)  # type: ignore[attr-defined]
    return item


def _parse_trust(value: object) -> Nano3ProtectedV3Trust:
    item = _typed(value, Nano3ProtectedV3Trust, "trust")
    result = Nano3ProtectedV3Trust(
        _sha(item["admitted_erase_trust_profile_sha256"], "trust.profile_sha256"),
        _key_id(item["safety_authority_key_id"], "trust.safety_authority_key_id"),
        _key_id(
            item["run_receipt_authority_key_id"],
            "trust.run_receipt_authority_key_id",
        ),
    )
    if result.safety_authority_key_id == result.run_receipt_authority_key_id:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof safety and run-receipt keys must differ"
        )
    return result


def _parse_promotion(value: object) -> Nano3ProtectedV3Promotion:
    item = _typed(value, Nano3ProtectedV3Promotion, "promotion")
    values = tuple(
        _sha(item[name], f"promotion.{name}")
        for name in Nano3ProtectedV3Promotion.__dataclass_fields__
    )
    if len(set(values)) != len(values):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof promotion digests must be distinct"
        )
    return Nano3ProtectedV3Promotion(*values)


def _parse_target(value: object) -> Nano3ProtectedV3Target:
    item = _typed(value, Nano3ProtectedV3Target, "target")
    result = Nano3ProtectedV3Target(
        _text(item["manufacturer"], "target.manufacturer", 64),
        _text(item["model"], "target.model", 64),
        _text(item["model_profile_revision"], "target.model_profile_revision"),
        _text(item["hardware_revision"], "target.hardware_revision"),
        _text(item["unit_asset_id"], "target.unit_asset_id"),
        _sha(
            item["manufacturer_evidence_sha256"],
            "target.manufacturer_evidence_sha256",
        ),
        _sha(item["nand_fingerprint_sha256"], "target.nand_fingerprint_sha256"),
    )
    if result.manufacturer != result.manufacturer.lower() or result.model != "nano3":
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof target must be lowercase manufacturer and nano3"
        )
    return result


def _parse_fixture(value: object) -> Nano3ProtectedV3Fixture:
    item = _typed(value, Nano3ProtectedV3Fixture, "fixture")
    return Nano3ProtectedV3Fixture(
        _text(item["fixture_id"], "fixture.fixture_id"),
        _text(item["station_id"], "fixture.station_id"),
        _text(item["controller_id"], "fixture.controller_id"),
        _sha(
            item["controller_firmware_sha256"],
            "fixture.controller_firmware_sha256",
        ),
        _text(item["charger_asset_id"], "fixture.charger_asset_id"),
        _sha(item["charger_identity_sha256"], "fixture.charger_identity_sha256"),
        _text(item["cable_asset_id"], "fixture.cable_asset_id"),
        _sha(item["cable_identity_sha256"], "fixture.cable_identity_sha256"),
    )


def _parse_run_summary(value: object) -> Nano3ProtectedV3RunSummary:
    item = _typed(value, Nano3ProtectedV3RunSummary, "run_summary")
    result = Nano3ProtectedV3RunSummary(
        _text(item["schema"], "run_summary.schema"),
        _text(item["counter_domain"], "run_summary.counter_domain"),
        _integer(item["predecessor_counter"], "run_summary.predecessor_counter", 0, 2**63 - 2),
        _integer(item["receipt_counter"], "run_summary.receipt_counter", 1, 2**63 - 1),
        _uuid4(item["boot_id"], "run_summary.boot_id"),
        _text(item["kernel_release"], "run_summary.kernel_release"),
        _text(item["rootfs_slot"], "run_summary.rootfs_slot"),
        _sha(
            item["btcminer_executable_sha256"],
            "run_summary.btcminer_executable_sha256",
        ),
        _text(item["btcminer_process_owner"], "run_summary.btcminer_process_owner"),
        _boolean(
            item["stock_btcminer_owner_confirmed"],
            "run_summary.stock_btcminer_owner_confirmed",
        ),
        _boolean(
            item["dcentrald_autostart_disabled"],
            "run_summary.dcentrald_autostart_disabled",
        ),
        _integer(
            item["observation_started_at_utc"],
            "run_summary.observation_started_at_utc",
            1,
            2**63 - 1,
        ),
        _integer(
            item["observation_ended_at_utc"],
            "run_summary.observation_ended_at_utc",
            1,
            2**63 - 1,
        ),
        _integer(item["accepted_share_delta"], "run_summary.accepted_share_delta", 2, 2**63 - 1),
        _integer(item["rejected_shares"], "run_summary.rejected_shares", 0, 0),
        _integer(item["hardware_errors"], "run_summary.hardware_errors", 0, 0),
        _integer(
            item["hashrate_hs"],
            "run_summary.hashrate_hs",
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MIN_HASHRATE_HS,
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_HASHRATE_HS,
        ),
        _boolean(
            item["ssh_responsive_after_hashing"],
            "run_summary.ssh_responsive_after_hashing",
        ),
        _integer(item["fan_rpm"], "run_summary.fan_rpm", 1, 100_000),
        _integer(
            item["inlet_temperature_millic"],
            "run_summary.inlet_temperature_millic",
            -40_000,
            250_000,
        ),
        _integer(
            item["outlet_temperature_millic"],
            "run_summary.outlet_temperature_millic",
            -40_000,
            250_000,
        ),
        *(
            _sha(item[name], f"run_summary.{name}")
            for name in (
                "evidence_manifest_sha256",
                "boot_identity_sha256",
                "mining_share_window_sha256",
                "payout_address_validation_sha256",
                "post_hash_ssh_management_sha256",
                "stock_btcminer_runtime_sha256",
                "thermal_fan_snapshot_sha256",
            )
        ),
        _text(item["outcome"], "run_summary.outcome"),
        _boolean(item["durable_log_committed"], "run_summary.durable_log_committed"),
    )
    duration = result.observation_ended_at_utc - result.observation_started_at_utc
    evidence_digests = (
        result.evidence_manifest_sha256,
        result.boot_identity_sha256,
        result.mining_share_window_sha256,
        result.payout_address_validation_sha256,
        result.post_hash_ssh_management_sha256,
        result.stock_btcminer_runtime_sha256,
        result.thermal_fan_snapshot_sha256,
    )
    if result.schema != NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA:
        raise Nano3ProtectedCoexistenceProofV3Error("run-summary schema differs")
    if result.receipt_counter != result.predecessor_counter + 1:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run receipt counter is not predecessor plus one"
        )
    if result.rootfs_slot not in {"rootfs_1", "rootfs_2"}:
        raise Nano3ProtectedCoexistenceProofV3Error("run rootfs slot is not admitted")
    if not (
        result.stock_btcminer_owner_confirmed
        and result.dcentrald_autostart_disabled
        and result.ssh_responsive_after_hashing
        and result.durable_log_committed
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "mandatory protected-run claims must all be true"
        )
    if not (
        NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MIN_RUN_SECONDS
        <= duration
        <= NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_RUN_SECONDS
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-run duration is outside 300 seconds through 24 hours"
        )
    if result.inlet_temperature_millic > result.outlet_temperature_millic:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run inlet temperature exceeds outlet temperature"
        )
    if len(set(evidence_digests)) != len(evidence_digests):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-run evidence digests must be distinct"
        )
    if result.outcome != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME:
        raise Nano3ProtectedCoexistenceProofV3Error("protected-run outcome differs")
    return result


def _parse_run_proof(
    value: object,
    trust: Nano3ProtectedV3Trust,
) -> Nano3ProtectedV3RunProof:
    item = _typed(value, Nano3ProtectedV3RunProof, "run_proof")
    public_key_hex = _text(item["public_key_hex"], "run_proof.public_key_hex", 64)
    signature_hex = _text(item["signature_hex"], "run_proof.signature_hex", 128)
    if len(public_key_hex) != 64 or any(
        char not in "0123456789abcdef" for char in public_key_hex
    ):
        raise Nano3ProtectedCoexistenceProofV3Error("run public key hex is invalid")
    if len(signature_hex) != 128 or any(
        char not in "0123456789abcdef" for char in signature_hex
    ):
        raise Nano3ProtectedCoexistenceProofV3Error("run signature hex is invalid")
    result = Nano3ProtectedV3RunProof(
        _text(item["algorithm"], "run_proof.algorithm"),
        _key_id(item["key_id"], "run_proof.key_id"),
        _boolean(item["detached"], "run_proof.detached"),
        _text(item["role"], "run_proof.role"),
        _text(item["purpose"], "run_proof.purpose"),
        public_key_hex,
        signature_hex,
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != trust.run_receipt_authority_key_id
        or result.detached is not True
        or result.role != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_ROLE
        or result.purpose != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_PURPOSE
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run-receipt proof contract is not fixed v3"
        )
    return result


def _parse_approval(
    value: object,
    run_summary: Nano3ProtectedV3RunSummary,
) -> Nano3ProtectedV3Approval:
    item = _typed(value, Nano3ProtectedV3Approval, "approval")
    result = Nano3ProtectedV3Approval(
        _text(item["scope"], "approval.scope"),
        _boolean(
            item["protected_coexistence_passed"],
            "approval.protected_coexistence_passed",
        ),
        _integer(item["issued_at_utc"], "approval.issued_at_utc", 1, 2**63 - 1),
        _integer(item["expires_at_utc"], "approval.expires_at_utc", 1, 2**63 - 1),
    )
    if (
        result.scope != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE
        or result.protected_coexistence_passed is not True
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof approval is not fixed v3"
        )
    if not (
        run_summary.observation_ended_at_utc
        <= result.issued_at_utc
        < result.expires_at_utc
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof approval chronology is invalid"
        )
    if (
        result.expires_at_utc - result.issued_at_utc
        > NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_VALIDITY_SECONDS
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof validity exceeds seven days"
        )
    return result


def _parse_signer(
    value: object,
    trust: Nano3ProtectedV3Trust,
) -> Nano3ProtectedV3Signer:
    item = _typed(value, Nano3ProtectedV3Signer, "signer")
    result = Nano3ProtectedV3Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _boolean(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != trust.safety_authority_key_id
        or result.detached is not True
        or result.role != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_ROLE
        or result.purpose != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_PURPOSE
    ):
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof safety signer contract is not fixed v3"
        )
    return result


def parse_nano3_protected_coexistence_proof_v3(
    record_bytes: bytes,
) -> Nano3ProtectedCoexistenceProofV3:
    root = _load(record_bytes)
    _keys(root, tuple(Nano3ProtectedCoexistenceProofV3.__dataclass_fields__), "proof")
    if root["schema"] != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "unsupported protected-proof schema"
        )
    trust = _parse_trust(root["trust"])
    run_summary = _parse_run_summary(root["run_summary"])
    return Nano3ProtectedCoexistenceProofV3(
        NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA,
        _uuid4(root["proof_id"], "proof_id"),
        trust,
        _parse_promotion(root["promotion"]),
        _parse_target(root["target"]),
        _parse_fixture(root["fixture"]),
        run_summary,
        _parse_run_proof(root["run_proof"], trust),
        _parse_approval(root["approval"], run_summary),
        _parse_signer(root["signer"], trust),
    )


def build_nano3_protected_coexistence_proof_v3(
    *,
    expected_bindings: Nano3ProtectedCoexistenceProofV3ExpectedBindings,
    run_signature: bytes,
    run_public_key: bytes,
) -> bytes:
    if type(expected_bindings) is not Nano3ProtectedCoexistenceProofV3ExpectedBindings:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof builder requires exact expected bindings"
        )
    if type(run_signature) is not bytes or len(run_signature) != 64:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run signature must be exactly 64 immutable bytes"
        )
    if type(run_public_key) is not bytes or len(run_public_key) != 32:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run public key must be exactly 32 immutable bytes"
        )
    proof = Nano3ProtectedCoexistenceProofV3(
        NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA,
        expected_bindings.proof_id,
        expected_bindings.trust,
        expected_bindings.promotion,
        expected_bindings.target,
        expected_bindings.fixture,
        expected_bindings.run_summary,
        Nano3ProtectedV3RunProof(
            "ed25519",
            expected_bindings.trust.run_receipt_authority_key_id,
            True,
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_ROLE,
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_RUN_PURPOSE,
            run_public_key.hex(),
            run_signature.hex(),
        ),
        expected_bindings.approval,
        Nano3ProtectedV3Signer(
            "ed25519",
            expected_bindings.trust.safety_authority_key_id,
            True,
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_ROLE,
            NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SAFETY_PURPOSE,
        ),
    )
    raw = canonical_nano3_protected_coexistence_proof_v3_bytes(asdict(proof))
    parse_nano3_protected_coexistence_proof_v3(raw)
    return raw


def verify_nano3_protected_coexistence_proof_v3(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_bindings: Nano3ProtectedCoexistenceProofV3ExpectedBindings,
    verification_time_utc: int,
) -> Nano3ProtectedCoexistenceProofV3Verification:
    proof = parse_nano3_protected_coexistence_proof_v3(record_bytes)
    run_public_key = bytes.fromhex(proof.run_proof.public_key_hex)
    run_signature = bytes.fromhex(proof.run_proof.signature_hex)
    expected_raw = build_nano3_protected_coexistence_proof_v3(
        expected_bindings=expected_bindings,
        run_signature=run_signature,
        run_public_key=run_public_key,
    )
    if record_bytes != expected_raw:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not proof.approval.issued_at_utc <= now < proof.approval.expires_at_utc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected proof is not valid at verification time"
        )
    try:
        safety_key = release_v6._validate_public_key(safety_public_key)
        admitted_safety_signature = release_v6._validate_signature(signature)
        admitted_run_key = release_v6._validate_public_key(run_public_key)
        admitted_run_signature = release_v6._validate_signature(run_signature)
    except release_v6.K230ReleaseManifestV6Error as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            f"protected-proof Ed25519 admission failed: {exc}"
        ) from exc
    safety_sha256 = hashlib.sha256(safety_key).hexdigest()
    run_sha256 = hashlib.sha256(admitted_run_key).hexdigest()
    if proof.trust.safety_authority_key_id != "ed25519-sha256:" + safety_sha256:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof safety key ID differs from public key"
        )
    if proof.trust.run_receipt_authority_key_id != "ed25519-sha256:" + run_sha256:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run-receipt key ID differs from embedded public key"
        )
    if safety_key == admitted_run_key:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof safety and run-receipt public keys must differ"
        )
    run_summary_bytes = canonical_nano3_protected_coexistence_run_summary_v2_bytes(
        proof.run_summary
    )
    try:
        Ed25519PublicKey.from_public_bytes(admitted_run_key).verify(
            admitted_run_signature,
            run_summary_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "run-receipt summary detached signature is invalid"
        ) from exc
    try:
        Ed25519PublicKey.from_public_bytes(safety_key).verify(
            admitted_safety_signature,
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3ProtectedCoexistenceProofV3Error(
            "protected-proof safety detached signature is invalid"
        ) from exc
    return Nano3ProtectedCoexistenceProofV3Verification(
        proof,
        hashlib.sha256(record_bytes).hexdigest(),
        safety_sha256,
        run_sha256,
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
