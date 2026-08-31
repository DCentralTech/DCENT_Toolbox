# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Callable

import pytest

from dcent_toolbox.core import nano3_protected_coexistence_proof as protected
from dcent_toolbox.core.nano3_protected_coexistence_proof import (
    NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA,
    NANO3_PROTECTED_COEXISTENCE_SCOPE,
    NANO3_PROTECTED_EVIDENCE_SCHEMA,
    NANO3_PROTECTED_PROOF_EVIDENCE_TYPES,
    Nano3ProtectedCoexistenceProofError,
    Nano3ProtectedExpectedBindings,
    Nano3ProtectedQualificationEnvelope,
    Nano3ProtectedVerificationWindow,
    canonical_nano3_protected_coexistence_proof_bytes,
    canonical_nano3_protected_evidence_bytes,
    parse_nano3_protected_coexistence_proof,
    verify_nano3_protected_coexistence_proof,
)


IMAGE_SHA256 = "11" * 32
QUALIFICATION_SHA256 = "22" * 32
BTCMINER_SHA256 = "33" * 32
CANDIDATE_MANIFEST_SHA256 = "55" * 32
DEPLOYMENT_PERMIT_SHA256 = "66" * 32
CANDIDATE_RELEASE_GENERATION = 7
CANDIDATE_RELEASE_PHASE = "safety-permit-required-first-deployment"
DEPLOYMENT_PERMIT_ID = "nano3-deploy-20260822-0001"
MODEL_PROFILE = "nano3-kdimg-release-r1-recovery-master"
HARDWARE_REVISION = "nano3-pcb-revision-1"
UNIT_ASSET_ID = "DC-N3-UNIT-0001"
KERNEL_RELEASE = "5.10.4-k230-dcent"
ROOTFS_SLOT = "rootfs_1"
PROCESS_OWNER = "root"
CAPTURE_CHALLENGE = "44" * 32
BOOT_TIME = 1_800_000_000
RUNTIME_TIME = BOOT_TIME + 1
MINING_START = BOOT_TIME + 2
MINING_END = MINING_START + 300
MANAGEMENT_TIME = MINING_END + 1
VERIFICATION_TIME = MANAGEMENT_TIME + 1


def _expected() -> Nano3ProtectedExpectedBindings:
    return Nano3ProtectedExpectedBindings(
        image_sha256=IMAGE_SHA256,
        qualification_sha256=QUALIFICATION_SHA256,
        candidate_manifest_sha256=CANDIDATE_MANIFEST_SHA256,
        candidate_release_generation=CANDIDATE_RELEASE_GENERATION,
        candidate_release_phase=CANDIDATE_RELEASE_PHASE,
        deployment_permit_id=DEPLOYMENT_PERMIT_ID,
        deployment_permit_sha256=DEPLOYMENT_PERMIT_SHA256,
        model="nano3",
        model_profile_revision=MODEL_PROFILE,
        hardware_revision=HARDWARE_REVISION,
        unit_asset_id=UNIT_ASSET_ID,
        capture_challenge=CAPTURE_CHALLENGE,
        kernel_release=KERNEL_RELEASE,
        rootfs_slot=ROOTFS_SLOT,
        btcminer_executable_sha256=BTCMINER_SHA256,
        btcminer_process_owner=PROCESS_OWNER,
    )


def _envelope() -> Nano3ProtectedQualificationEnvelope:
    return Nano3ProtectedQualificationEnvelope(
        minimum_fan_rpm=1_500,
        maximum_inlet_temperature_millic=90_000,
        maximum_outlet_temperature_millic=110_000,
    )


def _window() -> Nano3ProtectedVerificationWindow:
    return Nano3ProtectedVerificationWindow(
        verification_time_utc=VERIFICATION_TIME,
        maximum_proof_age_s=600,
        minimum_observation_duration_s=60,
        maximum_observation_duration_s=600,
    )


def _record(tmp_path: Path) -> dict:
    record = {
        "schema": NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA,
        "proof_id": "nano3-protected-live-proof-2026-01",
        "bindings": {
            "image_sha256": IMAGE_SHA256,
            "qualification_sha256": QUALIFICATION_SHA256,
            "candidate_manifest_sha256": CANDIDATE_MANIFEST_SHA256,
            "candidate_release_generation": CANDIDATE_RELEASE_GENERATION,
            "candidate_release_phase": CANDIDATE_RELEASE_PHASE,
            "deployment_permit_id": DEPLOYMENT_PERMIT_ID,
            "deployment_permit_sha256": DEPLOYMENT_PERMIT_SHA256,
            "model": "nano3",
            "model_profile_revision": MODEL_PROFILE,
            "hardware_revision": HARDWARE_REVISION,
            "unit_asset_id": UNIT_ASSET_ID,
            "capture_challenge": CAPTURE_CHALLENGE,
        },
        "boot": {
            "boot_id": "12345678-1234-5678-9234-567812345678",
            "observed_at_utc": BOOT_TIME,
            "kernel_release": KERNEL_RELEASE,
            "rootfs_slot": ROOTFS_SLOT,
        },
        "stock_runtime": {
            "observed_at_utc": RUNTIME_TIME,
            "btcminer_executable_sha256": BTCMINER_SHA256,
            "btcminer_process_owner": PROCESS_OWNER,
            "stock_btcminer_owner_confirmed": True,
            "dcentrald_autostart_disabled": True,
        },
        "mining": {
            "observation_started_at_utc": MINING_START,
            "observation_ended_at_utc": MINING_END,
            "payout_address_valid": True,
            "accepted_shares_start": 41,
            "accepted_shares_end": 44,
            "rejected_shares": 0,
            "hardware_errors": 0,
            "hashrate_hs": 4_000_000_000_000,
        },
        "management": {
            "observed_at_utc": MANAGEMENT_TIME,
            "ssh_responsive_after_hashing": True,
            "fan_rpm": 2_200,
            "inlet_temperature_millic": 70_000,
            "outlet_temperature_millic": 85_000,
        },
        "evidence": [],
    }
    evidence_observations = {
        "boot-identity": {
            "bindings": dict(record["bindings"]),
            "boot": dict(record["boot"]),
        },
        "mining-share-window": {
            key: value
            for key, value in record["mining"].items()
            if key != "payout_address_valid"
        },
        "payout-address-validation": {
            "payout_address_valid": record["mining"]["payout_address_valid"]
        },
        "post-hash-ssh-management": {
            "observed_at_utc": record["management"]["observed_at_utc"],
            "ssh_responsive_after_hashing": record["management"][
                "ssh_responsive_after_hashing"
            ],
        },
        "stock-btcminer-runtime": dict(record["stock_runtime"]),
        "thermal-fan-snapshot": {
            key: record["management"][key]
            for key in (
                "fan_rpm",
                "inlet_temperature_millic",
                "observed_at_utc",
                "outlet_temperature_millic",
            )
        },
    }
    for evidence_type in sorted(NANO3_PROTECTED_PROOF_EVIDENCE_TYPES):
        evidence_id = f"nano3-{evidence_type}-2026-01"
        filename = f"{evidence_type.replace('-', '_')}.evidence.json"
        content = canonical_nano3_protected_evidence_bytes(
            {
                "schema": NANO3_PROTECTED_EVIDENCE_SCHEMA,
                "evidence_type": evidence_type,
                "evidence_id": evidence_id,
                "capture_challenge": CAPTURE_CHALLENGE,
                "boot_id": record["boot"]["boot_id"],
                "observation": evidence_observations[evidence_type],
            }
        )
        (tmp_path / filename).write_bytes(content)
        record["evidence"].append(
            {
                "evidence_type": evidence_type,
                "evidence_id": evidence_id,
                "filename": filename,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }
        )
    return record


def _bytes(record: dict) -> bytes:
    return canonical_nano3_protected_coexistence_proof_bytes(record)


def _rewrite_evidence(
    tmp_path: Path,
    record: dict,
    evidence_type: str,
    mutate: Callable[[dict], None],
) -> None:
    index = next(
        item for item in record["evidence"] if item["evidence_type"] == evidence_type
    )
    path = tmp_path / index["filename"]
    evidence_record = json.loads(path.read_text(encoding="ascii"))
    mutate(evidence_record)
    content = canonical_nano3_protected_evidence_bytes(evidence_record)
    path.write_bytes(content)
    index["sha256"] = hashlib.sha256(content).hexdigest()
    index["size_bytes"] = len(content)


def _verify(
    tmp_path: Path,
    record: dict,
    *,
    expected: Nano3ProtectedExpectedBindings = None,
    envelope: Nano3ProtectedQualificationEnvelope = None,
    window: Nano3ProtectedVerificationWindow = None,
):
    return verify_nano3_protected_coexistence_proof(
        record_bytes=_bytes(record),
        evidence_root=tmp_path,
        expected_bindings=expected or _expected(),
        qualification_envelope=envelope or _envelope(),
        verification_window=window or _window(),
    )


def test_complete_proof_verifies_and_derives_release_bound_facts(tmp_path: Path) -> None:
    record = _record(tmp_path)
    encoded = _bytes(record)
    result = verify_nano3_protected_coexistence_proof(
        record_bytes=encoded,
        evidence_root=tmp_path,
        expected_bindings=_expected(),
        qualification_envelope=_envelope(),
        verification_window=_window(),
    )

    assert result.scope == NANO3_PROTECTED_COEXISTENCE_SCOPE
    assert result.proof_sha256 == hashlib.sha256(encoded).hexdigest()
    assert result.accepted_share_delta == 3
    assert result.observation_duration_s == 300
    assert result.device_contact == "none"
    assert result.evidence_total_bytes == sum(item["size_bytes"] for item in record["evidence"])
    assert set(result.evidence_files_verified) == {item["filename"] for item in record["evidence"]}


def test_every_evidence_file_is_canonical_and_challenge_bound(tmp_path: Path) -> None:
    record = _record(tmp_path)
    for index in record["evidence"]:
        content = (tmp_path / index["filename"]).read_bytes()
        decoded = json.loads(content)
        assert content == canonical_nano3_protected_evidence_bytes(decoded)
        assert decoded["schema"] == NANO3_PROTECTED_EVIDENCE_SCHEMA
        assert decoded["evidence_type"] == index["evidence_type"]
        assert decoded["evidence_id"] == index["evidence_id"]
        assert decoded["capture_challenge"] == CAPTURE_CHALLENGE
        assert decoded["boot_id"] == record["boot"]["boot_id"]


@pytest.mark.parametrize(
    "evidence_type,mutate",
    [
        (
            "boot-identity",
            lambda item: item["observation"]["boot"].__setitem__(
                "rootfs_slot", "rootfs_2"
            ),
        ),
        (
            "mining-share-window",
            lambda item: item["observation"].__setitem__(
                "hashrate_hs", item["observation"]["hashrate_hs"] + 1
            ),
        ),
        (
            "payout-address-validation",
            lambda item: item["observation"].__setitem__(
                "payout_address_valid", False
            ),
        ),
        (
            "post-hash-ssh-management",
            lambda item: item["observation"].__setitem__(
                "ssh_responsive_after_hashing", False
            ),
        ),
        (
            "stock-btcminer-runtime",
            lambda item: item["observation"].__setitem__(
                "btcminer_process_owner", "miner"
            ),
        ),
        (
            "thermal-fan-snapshot",
            lambda item: item["observation"].__setitem__(
                "fan_rpm", item["observation"]["fan_rpm"] + 1
            ),
        ),
    ],
)
def test_each_typed_evidence_payload_is_cross_checked_against_proof(
    tmp_path: Path,
    evidence_type: str,
    mutate: Callable[[dict], None],
) -> None:
    record = _record(tmp_path)
    _rewrite_evidence(tmp_path, record, evidence_type, mutate)
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="content does not match"):
        _verify(tmp_path, record)


def test_evidence_challenge_mismatch_fails_even_after_index_rehash(tmp_path: Path) -> None:
    record = _record(tmp_path)
    _rewrite_evidence(
        tmp_path,
        record,
        "thermal-fan-snapshot",
        lambda item: item.__setitem__("capture_challenge", "55" * 32),
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="content does not match"):
        _verify(tmp_path, record)


def test_zero_capture_challenge_is_rejected(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["bindings"]["capture_challenge"] = "0" * 64
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="nonzero 256-bit"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_noncanonical_evidence_fails_after_index_rehash(tmp_path: Path) -> None:
    record = _record(tmp_path)
    index = next(
        item
        for item in record["evidence"]
        if item["evidence_type"] == "payout-address-validation"
    )
    path = tmp_path / index["filename"]
    content = path.read_bytes().replace(b'"boot_id":', b'"boot_id": ', 1)
    path.write_bytes(content)
    index["sha256"] = hashlib.sha256(content).hexdigest()
    index["size_bytes"] = len(content)
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="not canonical JSON"):
        _verify(tmp_path, record)


def test_record_contains_only_payout_validity_not_address_bytes(tmp_path: Path) -> None:
    record = _record(tmp_path)
    encoded = _bytes(record)
    assert b"payout_address_valid" in encoded
    assert b'payout_address"' not in encoded

    record["mining"]["payout_address"] = "bc1q-not-permitted"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="unknown="):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_duplicate_and_unknown_keys_are_rejected(tmp_path: Path) -> None:
    encoded = _bytes(_record(tmp_path))
    duplicated = encoded.replace(
        b'"schema":',
        (
            b'"schema":"'
            + NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA.encode("ascii")
            + b'","schema":'
        ),
        1,
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="repeats JSON key"):
        parse_nano3_protected_coexistence_proof(duplicated)

    record = _record(tmp_path)
    record["signature"] = "not-admitted"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="unknown="):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_noncanonical_and_noninteger_json_are_rejected(tmp_path: Path) -> None:
    encoded = _bytes(_record(tmp_path))
    spaced = encoded.replace(b'"accepted_shares_start":41', b'"accepted_shares_start": 41')
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="not in canonical"):
        parse_nano3_protected_coexistence_proof(spaced)

    for token in (b"1.0", b"1e0", b"NaN", b"Infinity", b"-Infinity"):
        altered = encoded.replace(
            b'"accepted_shares_start":41', b'"accepted_shares_start":' + token
        )
        with pytest.raises(Nano3ProtectedCoexistenceProofError, match="non-integer"):
            parse_nano3_protected_coexistence_proof(altered)


@pytest.mark.parametrize(
    "section,field,value",
    [
        ("bindings", "image_sha256", "44" * 32),
        ("bindings", "qualification_sha256", "44" * 32),
        ("bindings", "candidate_manifest_sha256", "77" * 32),
        ("bindings", "candidate_release_generation", 8),
        ("bindings", "candidate_release_phase", "production"),
        ("bindings", "deployment_permit_id", "nano3-deploy-20260822-0002"),
        ("bindings", "deployment_permit_sha256", "77" * 32),
        ("bindings", "model_profile_revision", "nano3-profile-r2"),
        ("bindings", "hardware_revision", "nano3-pcb-revision-2"),
        ("bindings", "unit_asset_id", "DC-N3-UNIT-0002"),
        ("bindings", "capture_challenge", "55" * 32),
        ("boot", "kernel_release", "5.10.4-other"),
        ("boot", "rootfs_slot", "rootfs_2"),
        ("stock_runtime", "btcminer_executable_sha256", "44" * 32),
        ("stock_runtime", "btcminer_process_owner", "miner"),
    ],
)
def test_every_authority_binding_must_match_caller_expectation(
    tmp_path: Path, section: str, field: str, value: object
) -> None:
    record = _record(tmp_path)
    record[section][field] = value
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="binding mismatch"):
        _verify(tmp_path, record)


def test_wrong_model_is_rejected_even_if_caller_requests_it(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["bindings"]["model"] = "nano3s"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="exactly 'nano3'"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


@pytest.mark.parametrize(
    "field,match",
    [
        ("stock_btcminer_owner_confirmed", "stock btcminer ownership"),
        ("dcentrald_autostart_disabled", "dcentrald non-autostart"),
    ],
)
def test_stock_owner_and_non_autostart_booleans_must_be_true(
    tmp_path: Path, field: str, match: str
) -> None:
    record = _record(tmp_path)
    record["stock_runtime"][field] = False
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match=match):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_payout_validation_must_be_true(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["mining"]["payout_address_valid"] = False
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="payout-address"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


@pytest.mark.parametrize(
    "start,end",
    [(41, 41), (42, 41)],
)
def test_accepted_share_counter_must_increase(tmp_path: Path, start: int, end: int) -> None:
    record = _record(tmp_path)
    record["mining"]["accepted_shares_start"] = start
    record["mining"]["accepted_shares_end"] = end
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="did not increase"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


@pytest.mark.parametrize("field", ["rejected_shares", "hardware_errors"])
def test_reject_and_hardware_error_counts_are_nonnegative(tmp_path: Path, field: str) -> None:
    record = _record(tmp_path)
    record["mining"][field] = -1
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match=field):
        parse_nano3_protected_coexistence_proof(_bytes(record))


@pytest.mark.parametrize("value", [0, -1, True, 100_000_000_000_000_001])
def test_hashrate_must_be_positive_bounded_integer(tmp_path: Path, value: object) -> None:
    record = _record(tmp_path)
    record["mining"]["hashrate_hs"] = value
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="hashrate_hs"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


@pytest.mark.parametrize(
    "field,value,match",
    [
        (
            "hashrate_hs",
            protected.MIN_NANO3_PROTECTED_HASHRATE_HS - 1,
            "hashrate is below",
        ),
        (
            "accepted_shares_end",
            42,
            "accepted-share delta is below",
        ),
        (
            "rejected_shares",
            protected.MAX_NANO3_PROTECTED_REJECTED_SHARES + 1,
            "rejected-share count exceeds",
        ),
        (
            "hardware_errors",
            protected.MAX_NANO3_PROTECTED_HARDWARE_ERRORS + 1,
            "hardware-error count exceeds",
        ),
    ],
)
def test_fixed_production_health_policy_fails_closed(
    tmp_path: Path, field: str, value: int, match: str
) -> None:
    record = _record(tmp_path)
    record["mining"][field] = value
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match=match):
        _verify(tmp_path, record)


@pytest.mark.parametrize(
    "field,value",
    [
        ("boot", RUNTIME_TIME + 1),
        ("stock_runtime", MINING_START + 1),
        ("mining_start", MINING_END + 1),
        ("management", MINING_END - 1),
    ],
)
def test_observation_timeline_must_be_ordered(tmp_path: Path, field: str, value: int) -> None:
    record = _record(tmp_path)
    if field == "boot":
        record["boot"]["observed_at_utc"] = value
    elif field == "stock_runtime":
        record["stock_runtime"]["observed_at_utc"] = value
    elif field == "mining_start":
        record["mining"]["observation_started_at_utc"] = value
    else:
        record["management"]["observed_at_utc"] = value
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="timeline|duration"):
        _verify(tmp_path, record)


def test_observation_duration_boundaries_and_freshness(tmp_path: Path) -> None:
    record = _record(tmp_path)
    for duration in (60, 600):
        record["mining"]["observation_ended_at_utc"] = MINING_START + duration
        record["management"]["observed_at_utc"] = MINING_START + duration + 1
        _rewrite_evidence(
            tmp_path,
            record,
            "mining-share-window",
            lambda item: item["observation"].__setitem__(
                "observation_ended_at_utc", MINING_START + duration
            ),
        )
        _rewrite_evidence(
            tmp_path,
            record,
            "post-hash-ssh-management",
            lambda item: item["observation"].__setitem__(
                "observed_at_utc", MINING_START + duration + 1
            ),
        )
        _rewrite_evidence(
            tmp_path,
            record,
            "thermal-fan-snapshot",
            lambda item: item["observation"].__setitem__(
                "observed_at_utc", MINING_START + duration + 1
            ),
        )
        window = Nano3ProtectedVerificationWindow(
            verification_time_utc=MINING_START + duration + 2,
            maximum_proof_age_s=1_000,
            minimum_observation_duration_s=60,
            maximum_observation_duration_s=600,
        )
        assert _verify(tmp_path, record, window=window).observation_duration_s == duration

    record = _record(tmp_path)
    record["mining"]["observation_ended_at_utc"] = MINING_START + 59
    record["management"]["observed_at_utc"] = MINING_START + 60
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="duration is outside"):
        _verify(tmp_path, record)

    stale = Nano3ProtectedVerificationWindow(
        verification_time_utc=VERIFICATION_TIME + 1_000,
        maximum_proof_age_s=600,
        minimum_observation_duration_s=60,
        maximum_observation_duration_s=600,
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="older"):
        _verify(tmp_path, _record(tmp_path), window=stale)


def test_verification_window_itself_is_bounded(tmp_path: Path) -> None:
    reversed_window = Nano3ProtectedVerificationWindow(
        verification_time_utc=VERIFICATION_TIME,
        maximum_proof_age_s=600,
        minimum_observation_duration_s=601,
        maximum_observation_duration_s=600,
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="reversed"):
        _verify(tmp_path, _record(tmp_path), window=reversed_window)

    unbounded = Nano3ProtectedVerificationWindow(
        verification_time_utc=VERIFICATION_TIME,
        maximum_proof_age_s=protected.MAX_NANO3_PROTECTED_PROOF_AGE_S + 1,
        minimum_observation_duration_s=60,
        maximum_observation_duration_s=600,
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="maximum_proof_age"):
        _verify(tmp_path, _record(tmp_path), window=unbounded)


def test_ssh_must_be_responsive_after_hashing(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["management"]["ssh_responsive_after_hashing"] = False
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="SSH"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_fan_and_temperature_qualification_boundaries(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["management"]["fan_rpm"] = 1_500
    record["management"]["inlet_temperature_millic"] = 90_000
    record["management"]["outlet_temperature_millic"] = 110_000
    _rewrite_evidence(
        tmp_path,
        record,
        "thermal-fan-snapshot",
        lambda item: item["observation"].update(
            {
                "fan_rpm": 1_500,
                "inlet_temperature_millic": 90_000,
                "outlet_temperature_millic": 110_000,
            }
        ),
    )
    _verify(tmp_path, record)

    record["management"]["fan_rpm"] = 1_499
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="below"):
        _verify(tmp_path, record)

    record = _record(tmp_path)
    record["management"]["outlet_temperature_millic"] = 110_001
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="exceeds"):
        _verify(tmp_path, record)


def test_management_temperature_order_is_structurally_checked(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["management"]["inlet_temperature_millic"] = 85_001
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="inlet temperature"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_boot_id_and_rootfs_slot_are_strict(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["boot"]["boot_id"] = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="nonzero"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    record["boot"]["rootfs_slot"] = "rootfs_A"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="not admitted"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_evidence_index_is_closed_complete_sorted_and_unique(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["evidence"] = record["evidence"][1:]
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="exactly one file"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    record["evidence"][0]["evidence_type"] = "operator-note"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="not admitted"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    record["evidence"][0], record["evidence"][1] = (
        record["evidence"][1],
        record["evidence"][0],
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="canonical type"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    record["evidence"][1]["evidence_id"] = record["evidence"][0]["evidence_id"]
    record["evidence"] = sorted(
        record["evidence"],
        key=lambda item: (item["evidence_type"], item["evidence_id"], item["filename"]),
    )
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="must be unique"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_evidence_traversal_missing_size_and_hash_fail_closed(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["evidence"][0]["filename"] = "../escape"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="portable evidence"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    first = record["evidence"][0]
    (tmp_path / first["filename"]).unlink()
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="escapes or is absent"):
        _verify(tmp_path, record)

    record = _record(tmp_path)
    first = record["evidence"][0]
    path = tmp_path / first["filename"]
    path.write_bytes(b"X" * first["size_bytes"])
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="SHA-256 mismatch"):
        _verify(tmp_path, record)

    record = _record(tmp_path)
    record["evidence"][0]["size_bytes"] += 1
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="size mismatch"):
        _verify(tmp_path, record)


def test_placeholder_identity_and_boolean_numeric_proxy_are_rejected(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["bindings"]["unit_asset_id"] = "candidate-unit"
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="non-placeholder"):
        parse_nano3_protected_coexistence_proof(_bytes(record))

    record = _record(tmp_path)
    record["mining"]["rejected_shares"] = True
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="rejected_shares"):
        parse_nano3_protected_coexistence_proof(_bytes(record))


def test_expected_inputs_are_typed_and_copied_facts_are_immutable(tmp_path: Path) -> None:
    with pytest.raises(Nano3ProtectedCoexistenceProofError, match="expected_bindings"):
        verify_nano3_protected_coexistence_proof(
            record_bytes=_bytes(_record(tmp_path)),
            evidence_root=tmp_path,
            expected_bindings=object(),
            qualification_envelope=_envelope(),
            verification_window=_window(),
        )

    record = _record(tmp_path)
    original = copy.deepcopy(record)
    parsed = parse_nano3_protected_coexistence_proof(_bytes(record))
    record["bindings"]["unit_asset_id"] = "DC-N3-UNIT-9999"
    assert parsed.bindings.unit_asset_id == original["bindings"]["unit_asset_id"]
