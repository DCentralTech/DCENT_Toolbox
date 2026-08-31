# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Optional

import pytest

from dcent_toolbox.core import nano3_production_qualification as qualification
from dcent_toolbox.core.nano3_production_qualification import (
    NANO3_COMMON_REQUIRED_EVIDENCE_TYPES,
    NANO3_NATIVE_PRODUCTION_SCOPE,
    NANO3_PRODUCTION_QUALIFICATION_SCHEMA,
    NANO3_PROTECTED_COEXISTENCE_SCOPE,
    Nano3ProductionQualificationError,
    canonical_nano3_production_qualification_bytes,
    parse_nano3_production_qualification,
    verify_nano3_production_qualification,
)


TRUST_ANCHOR_ID = "dcentral-nano3-safety-approval-2026-01"
FAKE_PUBLIC_KEY = bytes(range(32))
FAKE_SIGNATURE = bytes(range(64))
VALID_FROM = 1_700_000_000
VALID_UNTIL = 2_000_000_000


def _evidence_types(scope: str) -> list[str]:
    required = qualification.NANO3_REQUIRED_EVIDENCE_TYPES_BY_SCOPE[scope]
    return sorted(required)


def _record(
    tmp_path: Path,
    *,
    scope: str = NANO3_PROTECTED_COEXISTENCE_SCOPE,
) -> dict:
    evidence = []
    for evidence_type in _evidence_types(scope):
        filename = f"{evidence_type.replace('-', '_')}.evidence"
        content = f"qualified {evidence_type} evidence\n".encode("ascii")
        (tmp_path / filename).write_bytes(content)
        evidence.append(
            {
                "evidence_type": evidence_type,
                "evidence_id": f"nano3-{evidence_type}-2026-01",
                "filename": filename,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }
        )
    return {
        "schema": NANO3_PRODUCTION_QUALIFICATION_SCHEMA,
        "record_id": "nano3-safety-qualification-2026-01",
        "record_generation": 1,
        "target": {
            "model": "nano3",
            "model_profile_revision": "nano3-kdimg-release-r1-recovery-master",
            "hardware_revision": "nano3-pcb-revision-1",
        },
        "power_chain": {
            "fixture": {
                "asset_id": "DC-N3-INTERLOCK-0001",
                "serial_number": "ILK20260001",
                "hardware_revision": "interlock-revision-1",
                "controller_firmware_sha256": "11" * 32,
            },
            "charger": {
                "asset_id": "DC-N3-CHARGER-0001",
                "manufacturer": "Plugable",
                "model": "PS-EPR-140C1",
                "serial_number": "PS14020260001",
                "input_nameplate": "100-240Vac 50-60Hz 1.8A",
                "qualified_output_voltage_mv": 28_000,
                "qualified_output_current_ma": 5_000,
            },
            "output_cable": {
                "asset_id": "DC-N3-CABLE-0001",
                "manufacturer": "Plugable",
                "model": "USB4-240W-1M",
                "serial_number": "CBL20260001",
                "e_marker_identity": "VID-1234-PID-5678-XID-00000001",
                "rated_voltage_mv": 48_000,
                "rated_current_ma": 5_000,
                "length_mm": 1_000,
            },
        },
        "operating_envelope": {
            "minimum_fan_rpm": 1_500,
            "maximum_inlet_temperature_millic": 90_000,
            "maximum_outlet_temperature_millic": 110_000,
            "heartbeat_timeout_ms": 1_000,
        },
        "cut_envelope": {
            "topology": "whole-device",
            "maximum_safe_cutoff_ms": 1_200,
            "worst_case_contactor_release_ms": 80,
            "worst_case_hash_stop_ms": 250,
            "worst_case_rail_collapse_ms": 300,
            "worst_case_watchdog_expiry_to_cut_ms": 1_100,
            "maximum_post_cut_temperature_rise_millic": 20_000,
            "worst_case_post_cut_temperature_rise_millic": 12_000,
            "maximum_post_cut_peak_temperature_millic": 140_000,
            "worst_case_post_cut_peak_temperature_millic": 125_000,
        },
        "evidence": evidence,
        "safety_approval": {
            "algorithm": "ed25519",
            "trust_anchor_id": TRUST_ANCHOR_ID,
            "detached": True,
            "scope": scope,
            "destructive_flash_under_interlock_authorized": True,
            "valid_from_utc": VALID_FROM,
            "valid_until_utc": VALID_UNTIL,
        },
    }


def _bytes(record: dict) -> bytes:
    return canonical_nano3_production_qualification_bytes(record)


def _accept_signature(monkeypatch: pytest.MonkeyPatch) -> list[tuple]:
    calls = []

    def accept(record_bytes: bytes, signature: bytes, public_key: bytes) -> None:
        calls.append((record_bytes, signature, public_key))

    monkeypatch.setattr(qualification, "_verify_safety_signature", accept)
    return calls


def _verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    record: dict,
    *,
    expected_scope: Optional[str] = None,
    verification_time_utc: int = 1_800_000_000,
):
    _accept_signature(monkeypatch)
    return verify_nano3_production_qualification(
        record_bytes=_bytes(record),
        signature=FAKE_SIGNATURE,
        safety_public_key=FAKE_PUBLIC_KEY,
        expected_trust_anchor_id=TRUST_ANCHOR_ID,
        expected_scope=expected_scope or record["safety_approval"]["scope"],
        verification_time_utc=verification_time_utc,
        evidence_root=tmp_path,
    )


def test_protected_record_parses_and_rehashes_every_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    calls = _accept_signature(monkeypatch)
    encoded = _bytes(record)

    result = verify_nano3_production_qualification(
        record_bytes=encoded,
        signature=FAKE_SIGNATURE,
        safety_public_key=FAKE_PUBLIC_KEY,
        expected_trust_anchor_id=TRUST_ANCHOR_ID,
        expected_scope=NANO3_PROTECTED_COEXISTENCE_SCOPE,
        verification_time_utc=VALID_FROM,
        evidence_root=tmp_path,
    )

    assert result.scope == NANO3_PROTECTED_COEXISTENCE_SCOPE
    assert result.record_sha256 == hashlib.sha256(encoded).hexdigest()
    assert result.safety_public_key_sha256 == hashlib.sha256(FAKE_PUBLIC_KEY).hexdigest()
    assert result.signature_verified is True
    assert result.device_contact == "none"
    assert set(result.evidence_files_verified) == {item["filename"] for item in record["evidence"]}
    assert result.evidence_total_bytes == sum(item["size_bytes"] for item in record["evidence"])
    assert calls == [(encoded, FAKE_SIGNATURE, FAKE_PUBLIC_KEY)]


def test_native_scope_requires_and_verifies_soak_and_factory_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, scope=NANO3_NATIVE_PRODUCTION_SCOPE)
    result = _verify(tmp_path, monkeypatch, record)

    observed = {item.evidence_type for item in result.qualification.evidence}
    assert {"factory-restore", "thermal-soak"} <= observed
    assert result.scope == NANO3_NATIVE_PRODUCTION_SCOPE


@pytest.mark.parametrize("missing_type", ["factory-restore", "thermal-soak"])
def test_native_scope_rejects_missing_native_evidence(tmp_path: Path, missing_type: str) -> None:
    record = _record(tmp_path, scope=NANO3_NATIVE_PRODUCTION_SCOPE)
    record["evidence"] = [
        item for item in record["evidence"] if item["evidence_type"] != missing_type
    ]

    with pytest.raises(Nano3ProductionQualificationError, match="missing required types"):
        parse_nano3_production_qualification(_bytes(record))


def test_protected_scope_does_not_require_native_only_evidence(tmp_path: Path) -> None:
    parsed = parse_nano3_production_qualification(_bytes(_record(tmp_path)))
    assert {item.evidence_type for item in parsed.evidence} == set(
        NANO3_COMMON_REQUIRED_EVIDENCE_TYPES
    )


def test_duplicate_json_key_is_rejected_before_signature(tmp_path: Path) -> None:
    encoded = _bytes(_record(tmp_path))
    duplicated = encoded.replace(
        b'"schema":',
        b'"schema":"dcent.nano3.production-safety-qualification.v1","schema":',
        1,
    )
    with pytest.raises(Nano3ProductionQualificationError, match="repeats JSON key"):
        parse_nano3_production_qualification(duplicated)


@pytest.mark.parametrize(
    "path,key,value",
    [
        ((), "unexpected", "closed-schema"),
        (("target",), "display_name", "Avalon Nano 3"),
        (("power_chain", "fixture"), "fixture_model", "ILK-1"),
        (("operating_envelope",), "minimum_pwm_percent", 50),
        (("cut_envelope",), "cut_verified", True),
        (("safety_approval",), "signer", "safety-team"),
    ],
)
def test_unknown_key_at_every_level_is_rejected(
    tmp_path: Path, path: tuple[str, ...], key: str, value: object
) -> None:
    record = _record(tmp_path)
    target = record
    for component in path:
        target = target[component]
    target[key] = value

    with pytest.raises(Nano3ProductionQualificationError, match="unknown="):
        parse_nano3_production_qualification(_bytes(record))


def test_noncanonical_json_is_rejected(tmp_path: Path) -> None:
    encoded = _bytes(_record(tmp_path))
    noncanonical = encoded.replace(b'"record_generation":1', b'"record_generation": 1')
    with pytest.raises(Nano3ProductionQualificationError, match="not in canonical"):
        parse_nano3_production_qualification(noncanonical)


@pytest.mark.parametrize("token", [b"1.0", b"1e0", b"NaN", b"Infinity", b"-Infinity"])
def test_noninteger_and_nonfinite_json_numbers_are_rejected(tmp_path: Path, token: bytes) -> None:
    encoded = _bytes(_record(tmp_path))
    altered = encoded.replace(b'"record_generation":1', b'"record_generation":' + token)
    with pytest.raises(Nano3ProductionQualificationError, match="non-integer JSON number"):
        parse_nano3_production_qualification(altered)


def test_canonical_encoder_rejects_nan(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["operating_envelope"]["maximum_inlet_temperature_millic"] = float("nan")
    with pytest.raises(Nano3ProductionQualificationError, match="Out of range float"):
        _bytes(record)


@pytest.mark.parametrize(
    "path,value",
    [
        (("record_id",), "TBD_AFTER_TEST"),
        (("target", "hardware_revision"), "unknown"),
        (("power_chain", "fixture", "asset_id"), "candidate-fixture"),
        (("power_chain", "charger", "model"), "unverified-model"),
        (("power_chain", "output_cable", "e_marker_identity"), "pending"),
    ],
)
def test_placeholder_and_candidate_strings_are_rejected(
    tmp_path: Path, path: tuple[str, ...], value: str
) -> None:
    record = _record(tmp_path)
    target = record
    for component in path[:-1]:
        target = target[component]
    target[path[-1]] = value
    with pytest.raises(Nano3ProductionQualificationError, match="non-placeholder"):
        parse_nano3_production_qualification(_bytes(record))


def test_wrong_target_model_is_rejected(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["target"]["model"] = "nano3s"
    with pytest.raises(Nano3ProductionQualificationError, match="exactly 'nano3'"):
        parse_nano3_production_qualification(_bytes(record))


@pytest.mark.parametrize("bad_value", [0, -1, True, 100_001])
def test_fan_rpm_numeric_bounds_are_strict(tmp_path: Path, bad_value: object) -> None:
    record = _record(tmp_path)
    record["operating_envelope"]["minimum_fan_rpm"] = bad_value
    with pytest.raises(Nano3ProductionQualificationError, match="minimum_fan_rpm"):
        parse_nano3_production_qualification(_bytes(record))


def test_heartbeat_commissioning_boundary_is_inclusive(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["operating_envelope"]["heartbeat_timeout_ms"] = 1_500
    assert (
        parse_nano3_production_qualification(_bytes(record)).operating_envelope.heartbeat_timeout_ms
        == 1_500
    )

    record["operating_envelope"]["heartbeat_timeout_ms"] = 1_501
    with pytest.raises(Nano3ProductionQualificationError, match="heartbeat_timeout_ms"):
        parse_nano3_production_qualification(_bytes(record))


def test_temperature_order_and_bounds_are_enforced(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["operating_envelope"]["maximum_inlet_temperature_millic"] = 110_001
    with pytest.raises(Nano3ProductionQualificationError, match="inlet temperature exceeds"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["operating_envelope"]["maximum_outlet_temperature_millic"] = 250_001
    with pytest.raises(Nano3ProductionQualificationError, match="maximum_outlet"):
        parse_nano3_production_qualification(_bytes(record))


def test_charger_and_cable_electrical_bounds_are_enforced(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["power_chain"]["charger"]["qualified_output_voltage_mv"] = 20_000
    with pytest.raises(Nano3ProductionQualificationError, match="exactly 28000"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["power_chain"]["charger"]["qualified_output_current_ma"] = 4_999
    with pytest.raises(Nano3ProductionQualificationError, match="exactly 5000"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["power_chain"]["output_cable"]["rated_current_ma"] = 4_999
    with pytest.raises(Nano3ProductionQualificationError, match="below the qualified"):
        parse_nano3_production_qualification(_bytes(record))


@pytest.mark.parametrize(
    "field",
    [
        "worst_case_contactor_release_ms",
        "worst_case_hash_stop_ms",
        "worst_case_rail_collapse_ms",
        "worst_case_watchdog_expiry_to_cut_ms",
    ],
)
def test_cut_timing_boundary_and_overflow(field: str, tmp_path: Path) -> None:
    record = _record(tmp_path)
    maximum = record["cut_envelope"]["maximum_safe_cutoff_ms"]
    record["cut_envelope"][field] = maximum
    parse_nano3_production_qualification(_bytes(record))

    record["cut_envelope"][field] = maximum + 1
    with pytest.raises(Nano3ProductionQualificationError, match="exceeds the safe cutoff"):
        parse_nano3_production_qualification(_bytes(record))


@pytest.mark.parametrize(
    "measured,limit",
    [
        (
            "worst_case_post_cut_temperature_rise_millic",
            "maximum_post_cut_temperature_rise_millic",
        ),
        (
            "worst_case_post_cut_peak_temperature_millic",
            "maximum_post_cut_peak_temperature_millic",
        ),
    ],
)
def test_post_cut_measurements_cannot_exceed_limits(
    tmp_path: Path, measured: str, limit: str
) -> None:
    record = _record(tmp_path)
    record["cut_envelope"][measured] = record["cut_envelope"][limit]
    parse_nano3_production_qualification(_bytes(record))
    record["cut_envelope"][measured] += 1
    with pytest.raises(Nano3ProductionQualificationError, match="post-cut measurement"):
        parse_nano3_production_qualification(_bytes(record))


@pytest.mark.parametrize(
    "field,value,match",
    [
        ("algorithm", "rsa", "algorithm"),
        ("detached", False, "detached"),
        (
            "destructive_flash_under_interlock_authorized",
            False,
            "does not authorize",
        ),
        ("scope", "nano3-lab", "scope is not admitted"),
    ],
)
def test_safety_approval_contract_is_exact(
    tmp_path: Path, field: str, value: object, match: str
) -> None:
    record = _record(tmp_path)
    record["safety_approval"][field] = value
    with pytest.raises(Nano3ProductionQualificationError, match=match):
        parse_nano3_production_qualification(_bytes(record))


def test_empty_or_reversed_validity_window_is_rejected(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["safety_approval"]["valid_from_utc"] = VALID_UNTIL
    with pytest.raises(Nano3ProductionQualificationError, match="empty or reversed"):
        parse_nano3_production_qualification(_bytes(record))


@pytest.mark.parametrize(
    "verification_time",
    [VALID_FROM - 1, VALID_UNTIL + 1],
)
def test_not_yet_valid_and_expired_records_are_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verification_time: int,
) -> None:
    with pytest.raises(Nano3ProductionQualificationError, match="not valid"):
        _verify(
            tmp_path,
            monkeypatch,
            _record(tmp_path),
            verification_time_utc=verification_time,
        )


@pytest.mark.parametrize("verification_time", [VALID_FROM, VALID_UNTIL])
def test_validity_time_boundaries_are_inclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verification_time: int,
) -> None:
    assert _verify(
        tmp_path,
        monkeypatch,
        _record(tmp_path),
        verification_time_utc=verification_time,
    ).signature_verified


def test_scope_and_trust_anchor_must_match_caller_expectation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    _accept_signature(monkeypatch)
    kwargs = {
        "record_bytes": _bytes(record),
        "signature": FAKE_SIGNATURE,
        "safety_public_key": FAKE_PUBLIC_KEY,
        "expected_trust_anchor_id": TRUST_ANCHOR_ID,
        "expected_scope": NANO3_NATIVE_PRODUCTION_SCOPE,
        "verification_time_utc": 1_800_000_000,
        "evidence_root": tmp_path,
    }
    with pytest.raises(Nano3ProductionQualificationError, match="scope mismatch"):
        verify_nano3_production_qualification(**kwargs)

    kwargs["expected_scope"] = NANO3_PROTECTED_COEXISTENCE_SCOPE
    kwargs["expected_trust_anchor_id"] = "dcentral-different-safety-anchor"
    with pytest.raises(Nano3ProductionQualificationError, match="trust-anchor"):
        verify_nano3_production_qualification(**kwargs)


def test_unhashable_scope_and_nonpath_evidence_root_fail_closed(
    tmp_path: Path,
) -> None:
    record = _record(tmp_path)
    kwargs = {
        "record_bytes": _bytes(record),
        "signature": FAKE_SIGNATURE,
        "safety_public_key": FAKE_PUBLIC_KEY,
        "expected_trust_anchor_id": TRUST_ANCHOR_ID,
        "expected_scope": [NANO3_PROTECTED_COEXISTENCE_SCOPE],
        "verification_time_utc": 1_800_000_000,
        "evidence_root": tmp_path,
    }
    with pytest.raises(Nano3ProductionQualificationError, match="scope is not admitted"):
        verify_nano3_production_qualification(**kwargs)

    kwargs["expected_scope"] = NANO3_PROTECTED_COEXISTENCE_SCOPE
    kwargs["evidence_root"] = object()
    with pytest.raises(Nano3ProductionQualificationError, match="filesystem path"):
        verify_nano3_production_qualification(**kwargs)


def test_evidence_type_order_ids_and_filenames_are_strict(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["evidence"][0], record["evidence"][1] = (
        record["evidence"][1],
        record["evidence"][0],
    )
    with pytest.raises(Nano3ProductionQualificationError, match="canonical type"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["evidence"][1]["evidence_id"] = record["evidence"][0]["evidence_id"]
    record["evidence"] = sorted(
        record["evidence"],
        key=lambda item: (item["evidence_type"], item["evidence_id"], item["filename"]),
    )
    with pytest.raises(Nano3ProductionQualificationError, match="must be unique"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["evidence"][0]["filename"] = "../escape"
    with pytest.raises(Nano3ProductionQualificationError, match="portable evidence"):
        parse_nano3_production_qualification(_bytes(record))


def test_unknown_and_missing_common_evidence_are_rejected(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["evidence"][0]["evidence_type"] = "operator-photo"
    with pytest.raises(Nano3ProductionQualificationError, match="not admitted"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    record["evidence"] = record["evidence"][1:]
    with pytest.raises(Nano3ProductionQualificationError, match="missing required types"):
        parse_nano3_production_qualification(_bytes(record))


def test_missing_tampered_and_wrong_size_evidence_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    _accept_signature(monkeypatch)
    first = record["evidence"][0]
    (tmp_path / first["filename"]).unlink()
    with pytest.raises(Nano3ProductionQualificationError, match="escapes or is absent"):
        verify_nano3_production_qualification(
            record_bytes=_bytes(record),
            signature=FAKE_SIGNATURE,
            safety_public_key=FAKE_PUBLIC_KEY,
            expected_trust_anchor_id=TRUST_ANCHOR_ID,
            expected_scope=NANO3_PROTECTED_COEXISTENCE_SCOPE,
            verification_time_utc=1_800_000_000,
            evidence_root=tmp_path,
        )

    record = _record(tmp_path)
    first = record["evidence"][0]
    path = tmp_path / first["filename"]
    path.write_bytes(b"X" * first["size_bytes"])
    with pytest.raises(Nano3ProductionQualificationError, match="SHA-256 mismatch"):
        _verify(tmp_path, monkeypatch, record)

    record = _record(tmp_path)
    record["evidence"][0]["size_bytes"] += 1
    with pytest.raises(Nano3ProductionQualificationError, match="size mismatch"):
        _verify(tmp_path, monkeypatch, record)


def test_total_evidence_bound_is_enforced_after_rehash_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    monkeypatch.setattr(qualification, "MAX_NANO3_QUALIFICATION_EVIDENCE_TOTAL_BYTES", 1)
    with pytest.raises(Nano3ProductionQualificationError, match="total exceeds"):
        _verify(tmp_path, monkeypatch, record)


def test_raw_key_and_signature_lengths_are_strict(tmp_path: Path) -> None:
    record = _record(tmp_path)
    encoded = _bytes(record)
    common = {
        "record_bytes": encoded,
        "signature": FAKE_SIGNATURE,
        "safety_public_key": FAKE_PUBLIC_KEY,
        "expected_trust_anchor_id": TRUST_ANCHOR_ID,
        "expected_scope": NANO3_PROTECTED_COEXISTENCE_SCOPE,
        "verification_time_utc": 1_800_000_000,
        "evidence_root": tmp_path,
    }
    common["safety_public_key"] = b"x" * 31
    with pytest.raises(Nano3ProductionQualificationError, match="32 raw"):
        verify_nano3_production_qualification(**common)

    common["safety_public_key"] = FAKE_PUBLIC_KEY
    common["signature"] = b"x" * 63
    with pytest.raises(Nano3ProductionQualificationError, match="64 raw"):
        verify_nano3_production_qualification(**common)


def test_invalid_real_ed25519_signature_fails_before_missing_evidence(
    tmp_path: Path,
) -> None:
    record = _record(tmp_path)
    for item in record["evidence"]:
        (tmp_path / item["filename"]).unlink()
    with pytest.raises(Nano3ProductionQualificationError, match="signature is invalid"):
        verify_nano3_production_qualification(
            record_bytes=_bytes(record),
            signature=b"\x00" * 64,
            safety_public_key=b"\x01" * 32,
            expected_trust_anchor_id=TRUST_ANCHOR_ID,
            expected_scope=NANO3_PROTECTED_COEXISTENCE_SCOPE,
            verification_time_utc=1_800_000_000,
            evidence_root=tmp_path,
        )


def test_ed25519_primitive_matches_rfc8032_public_vector() -> None:
    # RFC 8032 section 7.1, test 1: public key/signature over the empty message.
    # No private key material is generated, stored, or read by this test.
    public_key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    )
    qualification._verify_safety_signature(b"", signature, public_key)

    altered = bytearray(signature)
    altered[-1] ^= 1
    with pytest.raises(Nano3ProductionQualificationError, match="signature is invalid"):
        qualification._verify_safety_signature(b"", bytes(altered), public_key)


def test_record_input_and_verification_time_cannot_use_boolean(tmp_path: Path) -> None:
    record = _record(tmp_path)
    record["record_generation"] = True
    with pytest.raises(Nano3ProductionQualificationError, match="record_generation"):
        parse_nano3_production_qualification(_bytes(record))

    record = _record(tmp_path)
    with pytest.raises(Nano3ProductionQualificationError, match="verification_time_utc"):
        verify_nano3_production_qualification(
            record_bytes=_bytes(record),
            signature=FAKE_SIGNATURE,
            safety_public_key=FAKE_PUBLIC_KEY,
            expected_trust_anchor_id=TRUST_ANCHOR_ID,
            expected_scope=NANO3_PROTECTED_COEXISTENCE_SCOPE,
            verification_time_utc=True,
            evidence_root=tmp_path,
        )


def test_parsed_record_is_a_copy_of_facts_not_mutable_input(tmp_path: Path) -> None:
    record = _record(tmp_path)
    original = copy.deepcopy(record)
    parsed = parse_nano3_production_qualification(_bytes(record))
    record["power_chain"]["charger"]["asset_id"] = "DC-N3-CHARGER-9999"
    assert parsed.power_chain.charger.asset_id == original["power_chain"]["charger"]["asset_id"]
