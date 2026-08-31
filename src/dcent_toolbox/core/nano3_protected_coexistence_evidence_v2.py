# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for a signed Nano 3 protected-coexistence evidence v2 bundle."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import k230_release_manifest_v6 as release_v6
from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as proof_v3
from dcent_toolbox.core.nano3_fixture_run_receipt_v2 import (
    Nano3FixtureRunReceiptV2Release,
    Nano3FixtureRunReceiptV2Session,
)
from dcent_toolbox.core.nano3_protected_coexistence_proof_v3 import (
    Nano3ProtectedV3Fixture,
    Nano3ProtectedV3RunSummary,
    Nano3ProtectedV3Target,
)


NANO3_PROTECTED_EVIDENCE_V2_SCHEMA = "dcent.nano3.protected-coexistence-evidence.v2"
NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA = (
    "dcent.nano3.protected-coexistence-evidence-item.v2"
)
NANO3_PROTECTED_EVIDENCE_V2_MANIFEST_SCHEMA = (
    "dcent.nano3.protected-coexistence-evidence-manifest.v2"
)
NANO3_PROTECTED_EVIDENCE_V2_ROLE = "nano3-fixture-evidence-authority"
NANO3_PROTECTED_EVIDENCE_V2_PURPOSE = "attest-exact-protected-run-evidence-bundle"
NANO3_PROTECTED_EVIDENCE_V2_SCOPE = "signed-evidence-bundle-claims-only"
NANO3_PROTECTED_EVIDENCE_V2_MAX_BYTES = 192 * 1024
NANO3_PROTECTED_EVIDENCE_V2_MAX_DEPTH = 18
NANO3_PROTECTED_EVIDENCE_V2_TYPES = (
    "boot-identity",
    "mining-share-window",
    "payout-address-validation",
    "post-hash-ssh-management",
    "stock-btcminer-runtime",
    "thermal-fan-snapshot",
)


class Nano3ProtectedEvidenceV2Error(RuntimeError):
    """A protected evidence v2 bundle failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2Trust:
    admitted_erase_trust_profile_sha256: str
    evidence_authority_key_id: str


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2BootIdentity:
    schema: str
    evidence_type: str
    evidence_id: str
    boot_id: str
    observed_at_utc: int
    kernel_release: str
    rootfs_slot: str


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2MiningShareWindow:
    schema: str
    evidence_type: str
    evidence_id: str
    observation_started_at_utc: int
    observation_ended_at_utc: int
    accepted_share_delta: int
    rejected_shares: int
    hardware_errors: int
    hashrate_hs: int


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2PayoutValidation:
    schema: str
    evidence_type: str
    evidence_id: str
    observed_at_utc: int
    validation_method: str
    configured_payout_descriptor_sha256: str
    payout_address_valid: bool


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2PostHashSsh:
    schema: str
    evidence_type: str
    evidence_id: str
    observed_at_utc: int
    ssh_responsive_after_hashing: bool


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2StockRuntime:
    schema: str
    evidence_type: str
    evidence_id: str
    observed_at_utc: int
    btcminer_executable_sha256: str
    btcminer_process_owner: str
    stock_btcminer_owner_confirmed: bool
    dcentrald_autostart_disabled: bool


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2ThermalFan:
    schema: str
    evidence_type: str
    evidence_id: str
    observed_at_utc: int
    fan_rpm: int
    inlet_temperature_millic: int
    outlet_temperature_millic: int


Nano3ProtectedEvidenceV2Item = Union[
    Nano3ProtectedEvidenceV2BootIdentity,
    Nano3ProtectedEvidenceV2MiningShareWindow,
    Nano3ProtectedEvidenceV2PayoutValidation,
    Nano3ProtectedEvidenceV2PostHashSsh,
    Nano3ProtectedEvidenceV2StockRuntime,
    Nano3ProtectedEvidenceV2ThermalFan,
]


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2ManifestItem:
    evidence_type: str
    evidence_id: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2Manifest:
    schema: str
    bundle_id: str
    items: Tuple[Nano3ProtectedEvidenceV2ManifestItem, ...]
    total_size_bytes: int


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2:
    schema: str
    bundle_id: str
    trust: Nano3ProtectedEvidenceV2Trust
    release: Nano3FixtureRunReceiptV2Release
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    session: Nano3FixtureRunReceiptV2Session
    run_summary_sha256: str
    boot_identity: Nano3ProtectedEvidenceV2BootIdentity
    mining_share_window: Nano3ProtectedEvidenceV2MiningShareWindow
    payout_address_validation: Nano3ProtectedEvidenceV2PayoutValidation
    post_hash_ssh_management: Nano3ProtectedEvidenceV2PostHashSsh
    stock_btcminer_runtime: Nano3ProtectedEvidenceV2StockRuntime
    thermal_fan_snapshot: Nano3ProtectedEvidenceV2ThermalFan
    manifest: Nano3ProtectedEvidenceV2Manifest
    signer: Nano3ProtectedEvidenceV2Signer


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2ExpectedBindings:
    bundle_id: str
    trust: Nano3ProtectedEvidenceV2Trust
    release: Nano3FixtureRunReceiptV2Release
    target: Nano3ProtectedV3Target
    fixture: Nano3ProtectedV3Fixture
    session: Nano3FixtureRunReceiptV2Session
    run_summary: Nano3ProtectedV3RunSummary
    boot_identity: Nano3ProtectedEvidenceV2BootIdentity
    mining_share_window: Nano3ProtectedEvidenceV2MiningShareWindow
    payout_address_validation: Nano3ProtectedEvidenceV2PayoutValidation
    post_hash_ssh_management: Nano3ProtectedEvidenceV2PostHashSsh
    stock_btcminer_runtime: Nano3ProtectedEvidenceV2StockRuntime
    thermal_fan_snapshot: Nano3ProtectedEvidenceV2ThermalFan
    manifest: Nano3ProtectedEvidenceV2Manifest


@dataclass(frozen=True)
class Nano3ProtectedEvidenceV2Verification:
    evidence: Nano3ProtectedEvidenceV2
    evidence_sha256: str
    authority_public_key_sha256: str
    manifest_sha256: str
    item_sha256_by_type: Mapping[str, str]
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    manifest_and_six_items_reverified: bool = field(default=True, init=False)
    run_summary_semantics_verified: bool = field(default=True, init=False)
    physical_observations_proven: bool = field(default=False, init=False)
    evidence_provenance_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(default=NANO3_PROTECTED_EVIDENCE_V2_SCOPE, init=False)


def _duplicates(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3ProtectedEvidenceV2Error(
                f"protected evidence repeats JSON key {key}"
            )
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> None:
    if level > NANO3_PROTECTED_EVIDENCE_V2_MAX_DEPTH:
        raise Nano3ProtectedEvidenceV2Error("protected evidence nesting exceeds bound")
    if type(value) is dict:
        for item in value.values():
            _depth(item, level + 1)
    elif type(value) is list:
        for item in value:
            _depth(item, level + 1)


def canonical_nano3_protected_evidence_v2_bytes(value: Mapping[str, object]) -> bytes:
    if type(value) is not dict:
        raise Nano3ProtectedEvidenceV2Error("canonical evidence input must be an exact dict")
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
        raise Nano3ProtectedEvidenceV2Error(
            "protected evidence is not canonically serializable"
        ) from exc


def canonical_nano3_protected_evidence_v2_item_bytes(
    value: Nano3ProtectedEvidenceV2Item,
) -> bytes:
    if type(value) not in _ITEM_CLASS_BY_TYPE.values():
        raise Nano3ProtectedEvidenceV2Error("evidence item must use an exact typed class")
    return canonical_nano3_protected_evidence_v2_bytes(asdict(value))


def canonical_nano3_protected_evidence_v2_manifest_bytes(
    value: Nano3ProtectedEvidenceV2Manifest,
) -> bytes:
    if type(value) is not Nano3ProtectedEvidenceV2Manifest:
        raise Nano3ProtectedEvidenceV2Error("evidence manifest must use its exact type")
    return canonical_nano3_protected_evidence_v2_bytes(asdict(value))


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not (0 < len(raw) <= NANO3_PROTECTED_EVIDENCE_V2_MAX_BYTES):
        raise Nano3ProtectedEvidenceV2Error("protected evidence must be bounded immutable bytes")
    try:
        root = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(
                Nano3ProtectedEvidenceV2Error("floating-point JSON is forbidden")
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                Nano3ProtectedEvidenceV2Error("non-finite JSON is forbidden")
            ),
        )
    except Nano3ProtectedEvidenceV2Error:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3ProtectedEvidenceV2Error(
            "protected evidence is not strict ASCII JSON"
        ) from exc
    if type(root) is not dict:
        raise Nano3ProtectedEvidenceV2Error("protected evidence root must be an object")
    _depth(root)
    if canonical_nano3_protected_evidence_v2_bytes(root) != raw:
        raise Nano3ProtectedEvidenceV2Error("protected evidence is not canonical JSON")
    return root


def _call(callback: object) -> object:
    try:
        return callback()  # type: ignore[operator]
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3ProtectedEvidenceV2Error(str(exc)) from exc


def _typed(value: object, cls: type[object], context: str) -> Dict[str, object]:
    return _call(lambda: proof_v3._typed(value, cls, context))  # type: ignore[return-value]


def _sha(value: object, context: str) -> str:
    return _call(lambda: proof_v3._sha(value, context))  # type: ignore[return-value]


def _key_id(value: object, context: str) -> str:
    return _call(lambda: proof_v3._key_id(value, context))  # type: ignore[return-value]


def _uuid4(value: object, context: str) -> str:
    return _call(lambda: proof_v3._uuid4(value, context))  # type: ignore[return-value]


def _text(value: object, context: str) -> str:
    return _call(lambda: proof_v3._text(value, context))  # type: ignore[return-value]


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    return _call(
        lambda: proof_v3._integer(value, context, minimum, maximum)
    )  # type: ignore[return-value]


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3ProtectedEvidenceV2Error(f"{context} must be exactly true")
    return True


def _header(item: Dict[str, object], expected_type: str, context: str) -> Tuple[str, str, str]:
    schema = _text(item["schema"], f"{context}.schema")
    evidence_type = _text(item["evidence_type"], f"{context}.evidence_type")
    evidence_id = _uuid4(item["evidence_id"], f"{context}.evidence_id")
    if schema != NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA or evidence_type != expected_type:
        raise Nano3ProtectedEvidenceV2Error(f"{context} header differs")
    return schema, evidence_type, evidence_id


def _parse_boot(value: object) -> Nano3ProtectedEvidenceV2BootIdentity:
    c = "boot_identity"
    item = _typed(value, Nano3ProtectedEvidenceV2BootIdentity, c)
    header = _header(item, "boot-identity", c)
    boot_id = _uuid4(item["boot_id"], f"{c}.boot_id")
    rootfs = _text(item["rootfs_slot"], f"{c}.rootfs_slot")
    if rootfs not in {"rootfs_1", "rootfs_2"}:
        raise Nano3ProtectedEvidenceV2Error("boot identity rootfs slot differs")
    return Nano3ProtectedEvidenceV2BootIdentity(
        *header,
        boot_id,
        _integer(item["observed_at_utc"], f"{c}.observed_at_utc", 1, 2**63 - 1),
        _text(item["kernel_release"], f"{c}.kernel_release"),
        rootfs,
    )


def _parse_mining(value: object) -> Nano3ProtectedEvidenceV2MiningShareWindow:
    c = "mining_share_window"
    item = _typed(value, Nano3ProtectedEvidenceV2MiningShareWindow, c)
    header = _header(item, "mining-share-window", c)
    result = Nano3ProtectedEvidenceV2MiningShareWindow(
        *header,
        _integer(item["observation_started_at_utc"], f"{c}.start", 1, 2**63 - 1),
        _integer(item["observation_ended_at_utc"], f"{c}.end", 1, 2**63 - 1),
        _integer(item["accepted_share_delta"], f"{c}.accepted", 2, 2**63 - 1),
        _integer(item["rejected_shares"], f"{c}.rejected", 0, 0),
        _integer(item["hardware_errors"], f"{c}.hardware_errors", 0, 0),
        _integer(
            item["hashrate_hs"],
            f"{c}.hashrate_hs",
            proof_v3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MIN_HASHRATE_HS,
            proof_v3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_HASHRATE_HS,
        ),
    )
    if not result.observation_started_at_utc < result.observation_ended_at_utc:
        raise Nano3ProtectedEvidenceV2Error("mining evidence chronology differs")
    return result


def _parse_payout(value: object) -> Nano3ProtectedEvidenceV2PayoutValidation:
    c = "payout_address_validation"
    item = _typed(value, Nano3ProtectedEvidenceV2PayoutValidation, c)
    header = _header(item, "payout-address-validation", c)
    result = Nano3ProtectedEvidenceV2PayoutValidation(
        *header,
        _integer(item["observed_at_utc"], f"{c}.observed_at_utc", 1, 2**63 - 1),
        _text(item["validation_method"], f"{c}.validation_method"),
        _sha(item["configured_payout_descriptor_sha256"], f"{c}.descriptor"),
        _true(item["payout_address_valid"], f"{c}.payout_address_valid"),
    )
    if result.validation_method != "configured-payout-descriptor-sha256":
        raise Nano3ProtectedEvidenceV2Error("payout validation method differs")
    return result


def _parse_ssh(value: object) -> Nano3ProtectedEvidenceV2PostHashSsh:
    c = "post_hash_ssh_management"
    item = _typed(value, Nano3ProtectedEvidenceV2PostHashSsh, c)
    return Nano3ProtectedEvidenceV2PostHashSsh(
        *_header(item, "post-hash-ssh-management", c),
        _integer(item["observed_at_utc"], f"{c}.observed_at_utc", 1, 2**63 - 1),
        _true(item["ssh_responsive_after_hashing"], f"{c}.ssh_responsive"),
    )


def _parse_stock(value: object) -> Nano3ProtectedEvidenceV2StockRuntime:
    c = "stock_btcminer_runtime"
    item = _typed(value, Nano3ProtectedEvidenceV2StockRuntime, c)
    return Nano3ProtectedEvidenceV2StockRuntime(
        *_header(item, "stock-btcminer-runtime", c),
        _integer(item["observed_at_utc"], f"{c}.observed_at_utc", 1, 2**63 - 1),
        _sha(item["btcminer_executable_sha256"], f"{c}.btcminer_sha256"),
        _text(item["btcminer_process_owner"], f"{c}.process_owner"),
        _true(item["stock_btcminer_owner_confirmed"], f"{c}.stock_owner"),
        _true(item["dcentrald_autostart_disabled"], f"{c}.dcentrald_disabled"),
    )


def _parse_thermal(value: object) -> Nano3ProtectedEvidenceV2ThermalFan:
    c = "thermal_fan_snapshot"
    item = _typed(value, Nano3ProtectedEvidenceV2ThermalFan, c)
    result = Nano3ProtectedEvidenceV2ThermalFan(
        *_header(item, "thermal-fan-snapshot", c),
        _integer(item["observed_at_utc"], f"{c}.observed_at_utc", 1, 2**63 - 1),
        _integer(item["fan_rpm"], f"{c}.fan_rpm", 1, 100_000),
        _integer(item["inlet_temperature_millic"], f"{c}.inlet", -40_000, 250_000),
        _integer(item["outlet_temperature_millic"], f"{c}.outlet", -40_000, 250_000),
    )
    if result.inlet_temperature_millic > result.outlet_temperature_millic:
        raise Nano3ProtectedEvidenceV2Error("thermal evidence inlet exceeds outlet")
    return result


_ITEM_CLASS_BY_TYPE = {
    "boot-identity": Nano3ProtectedEvidenceV2BootIdentity,
    "mining-share-window": Nano3ProtectedEvidenceV2MiningShareWindow,
    "payout-address-validation": Nano3ProtectedEvidenceV2PayoutValidation,
    "post-hash-ssh-management": Nano3ProtectedEvidenceV2PostHashSsh,
    "stock-btcminer-runtime": Nano3ProtectedEvidenceV2StockRuntime,
    "thermal-fan-snapshot": Nano3ProtectedEvidenceV2ThermalFan,
}


def build_nano3_protected_evidence_v2_manifest(
    *,
    bundle_id: str,
    items: Tuple[Nano3ProtectedEvidenceV2Item, ...],
) -> Nano3ProtectedEvidenceV2Manifest:
    admitted_bundle_id = _uuid4(bundle_id, "manifest.bundle_id")
    if type(items) is not tuple or tuple(item.evidence_type for item in items) != (
        NANO3_PROTECTED_EVIDENCE_V2_TYPES
    ):
        raise Nano3ProtectedEvidenceV2Error("evidence items are not in exact required order")
    references = tuple(
        Nano3ProtectedEvidenceV2ManifestItem(
            item.evidence_type,
            item.evidence_id,
            hashlib.sha256(canonical_nano3_protected_evidence_v2_item_bytes(item)).hexdigest(),
            len(canonical_nano3_protected_evidence_v2_item_bytes(item)),
        )
        for item in items
    )
    if len({item.evidence_id for item in references}) != len(references):
        raise Nano3ProtectedEvidenceV2Error("evidence IDs must be distinct")
    return Nano3ProtectedEvidenceV2Manifest(
        NANO3_PROTECTED_EVIDENCE_V2_MANIFEST_SCHEMA,
        admitted_bundle_id,
        references,
        sum(item.size_bytes for item in references),
    )


def _parse_manifest(value: object) -> Nano3ProtectedEvidenceV2Manifest:
    item = _typed(value, Nano3ProtectedEvidenceV2Manifest, "manifest")
    raw_items = item["items"]
    if type(raw_items) is not list or len(raw_items) != len(NANO3_PROTECTED_EVIDENCE_V2_TYPES):
        raise Nano3ProtectedEvidenceV2Error("evidence manifest item cardinality differs")
    parsed = []
    for index, raw in enumerate(raw_items):
        entry = _typed(raw, Nano3ProtectedEvidenceV2ManifestItem, f"manifest.items[{index}]")
        parsed.append(
            Nano3ProtectedEvidenceV2ManifestItem(
                _text(entry["evidence_type"], f"manifest.items[{index}].type"),
                _uuid4(entry["evidence_id"], f"manifest.items[{index}].id"),
                _sha(entry["sha256"], f"manifest.items[{index}].sha256"),
                _integer(entry["size_bytes"], f"manifest.items[{index}].size", 1, 64 * 1024),
            )
        )
    result = Nano3ProtectedEvidenceV2Manifest(
        _text(item["schema"], "manifest.schema"),
        _uuid4(item["bundle_id"], "manifest.bundle_id"),
        tuple(parsed),
        _integer(item["total_size_bytes"], "manifest.total_size_bytes", 1, 384 * 1024),
    )
    if result.schema != NANO3_PROTECTED_EVIDENCE_V2_MANIFEST_SCHEMA:
        raise Nano3ProtectedEvidenceV2Error("evidence manifest schema differs")
    return result


def _parse_trust(value: object) -> Nano3ProtectedEvidenceV2Trust:
    item = _typed(value, Nano3ProtectedEvidenceV2Trust, "trust")
    return Nano3ProtectedEvidenceV2Trust(
        _sha(item["admitted_erase_trust_profile_sha256"], "trust.profile_sha256"),
        _key_id(item["evidence_authority_key_id"], "trust.evidence_authority_key_id"),
    )


def _parse_release(value: object) -> Nano3FixtureRunReceiptV2Release:
    item = _typed(value, Nano3FixtureRunReceiptV2Release, "release")
    result = Nano3FixtureRunReceiptV2Release(
        *(
            _sha(item[name], f"release.{name}")
            for name in Nano3FixtureRunReceiptV2Release.__dataclass_fields__
        )
    )
    if len(set(asdict(result).values())) != 4:
        raise Nano3ProtectedEvidenceV2Error("evidence release digests must be distinct")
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
        raise Nano3ProtectedEvidenceV2Error("session challenge and nonce must differ")
    return result


def _parse_signer(value: object, key_id: str) -> Nano3ProtectedEvidenceV2Signer:
    item = _typed(value, Nano3ProtectedEvidenceV2Signer, "signer")
    result = Nano3ProtectedEvidenceV2Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _true(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != key_id
        or result.role != NANO3_PROTECTED_EVIDENCE_V2_ROLE
        or result.purpose != NANO3_PROTECTED_EVIDENCE_V2_PURPOSE
    ):
        raise Nano3ProtectedEvidenceV2Error("protected evidence signer contract differs")
    return result


def _items(value: Nano3ProtectedEvidenceV2 | Nano3ProtectedEvidenceV2ExpectedBindings) -> Tuple[Nano3ProtectedEvidenceV2Item, ...]:
    return (
        value.boot_identity,
        value.mining_share_window,
        value.payout_address_validation,
        value.post_hash_ssh_management,
        value.stock_btcminer_runtime,
        value.thermal_fan_snapshot,
    )


def _validate_against_summary(
    items: Tuple[Nano3ProtectedEvidenceV2Item, ...],
    manifest: Nano3ProtectedEvidenceV2Manifest,
    summary: Nano3ProtectedV3RunSummary,
) -> None:
    boot, mining, payout, ssh, stock, thermal = items
    assert type(boot) is Nano3ProtectedEvidenceV2BootIdentity
    assert type(mining) is Nano3ProtectedEvidenceV2MiningShareWindow
    assert type(payout) is Nano3ProtectedEvidenceV2PayoutValidation
    assert type(ssh) is Nano3ProtectedEvidenceV2PostHashSsh
    assert type(stock) is Nano3ProtectedEvidenceV2StockRuntime
    assert type(thermal) is Nano3ProtectedEvidenceV2ThermalFan
    expected_manifest = build_nano3_protected_evidence_v2_manifest(
        bundle_id=manifest.bundle_id,
        items=items,
    )
    manifest_sha = hashlib.sha256(
        canonical_nano3_protected_evidence_v2_manifest_bytes(manifest)
    ).hexdigest()
    item_sha = tuple(item.sha256 for item in manifest.items)
    summary_sha = (
        summary.boot_identity_sha256,
        summary.mining_share_window_sha256,
        summary.payout_address_validation_sha256,
        summary.post_hash_ssh_management_sha256,
        summary.stock_btcminer_runtime_sha256,
        summary.thermal_fan_snapshot_sha256,
    )
    if manifest != expected_manifest or manifest_sha != summary.evidence_manifest_sha256:
        raise Nano3ProtectedEvidenceV2Error("evidence manifest differs from exact item bytes")
    if item_sha != summary_sha:
        raise Nano3ProtectedEvidenceV2Error("evidence item digests differ from run summary")
    if (
        boot.boot_id != summary.boot_id
        or boot.kernel_release != summary.kernel_release
        or boot.rootfs_slot != summary.rootfs_slot
        or mining.observation_started_at_utc != summary.observation_started_at_utc
        or mining.observation_ended_at_utc != summary.observation_ended_at_utc
        or mining.accepted_share_delta != summary.accepted_share_delta
        or mining.rejected_shares != summary.rejected_shares
        or mining.hardware_errors != summary.hardware_errors
        or mining.hashrate_hs != summary.hashrate_hs
        or stock.btcminer_executable_sha256 != summary.btcminer_executable_sha256
        or stock.btcminer_process_owner != summary.btcminer_process_owner
        or stock.stock_btcminer_owner_confirmed != summary.stock_btcminer_owner_confirmed
        or stock.dcentrald_autostart_disabled != summary.dcentrald_autostart_disabled
        or ssh.ssh_responsive_after_hashing != summary.ssh_responsive_after_hashing
        or thermal.fan_rpm != summary.fan_rpm
        or thermal.inlet_temperature_millic != summary.inlet_temperature_millic
        or thermal.outlet_temperature_millic != summary.outlet_temperature_millic
        or not boot.observed_at_utc <= stock.observed_at_utc <= summary.observation_started_at_utc
        or not summary.observation_started_at_utc <= payout.observed_at_utc <= summary.observation_ended_at_utc
        or not summary.observation_ended_at_utc <= ssh.observed_at_utc
        or thermal.observed_at_utc != ssh.observed_at_utc
    ):
        raise Nano3ProtectedEvidenceV2Error("evidence observations differ from run summary")


def parse_nano3_protected_evidence_v2(record_bytes: bytes) -> Nano3ProtectedEvidenceV2:
    root = _load(record_bytes)
    if set(root) != set(Nano3ProtectedEvidenceV2.__dataclass_fields__):
        raise Nano3ProtectedEvidenceV2Error("protected evidence fields differ from v2 contract")
    if root["schema"] != NANO3_PROTECTED_EVIDENCE_V2_SCHEMA:
        raise Nano3ProtectedEvidenceV2Error("unsupported protected evidence schema")
    trust = _parse_trust(root["trust"])
    try:
        target = proof_v3._parse_target(root["target"])
        fixture = proof_v3._parse_fixture(root["fixture"])
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3ProtectedEvidenceV2Error(str(exc)) from exc
    evidence = Nano3ProtectedEvidenceV2(
        NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
        _uuid4(root["bundle_id"], "bundle_id"),
        trust,
        _parse_release(root["release"]),
        target,
        fixture,
        _parse_session(root["session"]),
        _sha(root["run_summary_sha256"], "run_summary_sha256"),
        _parse_boot(root["boot_identity"]),
        _parse_mining(root["mining_share_window"]),
        _parse_payout(root["payout_address_validation"]),
        _parse_ssh(root["post_hash_ssh_management"]),
        _parse_stock(root["stock_btcminer_runtime"]),
        _parse_thermal(root["thermal_fan_snapshot"]),
        _parse_manifest(root["manifest"]),
        _parse_signer(root["signer"], trust.evidence_authority_key_id),
    )
    if evidence.manifest.bundle_id != evidence.bundle_id:
        raise Nano3ProtectedEvidenceV2Error("manifest bundle ID differs")
    return evidence


def build_nano3_protected_evidence_v2(
    *,
    expected_bindings: Nano3ProtectedEvidenceV2ExpectedBindings,
) -> bytes:
    if type(expected_bindings) is not Nano3ProtectedEvidenceV2ExpectedBindings:
        raise Nano3ProtectedEvidenceV2Error("evidence builder requires exact expected bindings")
    try:
        proof_v3._parse_run_summary(asdict(expected_bindings.run_summary))
    except proof_v3.Nano3ProtectedCoexistenceProofV3Error as exc:
        raise Nano3ProtectedEvidenceV2Error(str(exc)) from exc
    items = _items(expected_bindings)
    _validate_against_summary(items, expected_bindings.manifest, expected_bindings.run_summary)
    summary_bytes = proof_v3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
        expected_bindings.run_summary
    )
    evidence = Nano3ProtectedEvidenceV2(
        NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
        expected_bindings.bundle_id,
        expected_bindings.trust,
        expected_bindings.release,
        expected_bindings.target,
        expected_bindings.fixture,
        expected_bindings.session,
        hashlib.sha256(summary_bytes).hexdigest(),
        *items,
        expected_bindings.manifest,
        Nano3ProtectedEvidenceV2Signer(
            "ed25519",
            expected_bindings.trust.evidence_authority_key_id,
            True,
            NANO3_PROTECTED_EVIDENCE_V2_ROLE,
            NANO3_PROTECTED_EVIDENCE_V2_PURPOSE,
        ),
    )
    raw = canonical_nano3_protected_evidence_v2_bytes(asdict(evidence))
    parse_nano3_protected_evidence_v2(raw)
    return raw


def verify_nano3_protected_evidence_v2(
    *,
    record_bytes: bytes,
    signature: bytes,
    authority_public_key: bytes,
    expected_bindings: Nano3ProtectedEvidenceV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3ProtectedEvidenceV2Verification:
    evidence = parse_nano3_protected_evidence_v2(record_bytes)
    expected_raw = build_nano3_protected_evidence_v2(expected_bindings=expected_bindings)
    if record_bytes != expected_raw:
        raise Nano3ProtectedEvidenceV2Error(
            "protected evidence differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if now < expected_bindings.run_summary.observation_ended_at_utc:
        raise Nano3ProtectedEvidenceV2Error("evidence verification precedes run completion")
    try:
        key = release_v6._validate_public_key(authority_public_key)
        admitted_signature = release_v6._validate_signature(signature)
    except release_v6.K230ReleaseManifestV6Error as exc:
        raise Nano3ProtectedEvidenceV2Error(f"evidence Ed25519 admission failed: {exc}") from exc
    key_sha = hashlib.sha256(key).hexdigest()
    if evidence.trust.evidence_authority_key_id != "ed25519-sha256:" + key_sha:
        raise Nano3ProtectedEvidenceV2Error("evidence key ID differs from public key")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3ProtectedEvidenceV2Error("evidence detached signature is invalid") from exc
    items = _items(evidence)
    _validate_against_summary(items, evidence.manifest, expected_bindings.run_summary)
    manifest_sha = hashlib.sha256(
        canonical_nano3_protected_evidence_v2_manifest_bytes(evidence.manifest)
    ).hexdigest()
    return Nano3ProtectedEvidenceV2Verification(
        evidence,
        hashlib.sha256(record_bytes).hexdigest(),
        key_sha,
        manifest_sha,
        {item.evidence_type: ref.sha256 for item, ref in zip(items, evidence.manifest.items)},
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
