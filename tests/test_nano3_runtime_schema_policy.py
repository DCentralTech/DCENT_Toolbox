# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exhaustive downgrade tests for the closed Nano 3 runtime schema policy."""

from __future__ import annotations

import json
from dataclasses import fields
from typing import Mapping

import pytest

from dcent_toolbox.core import nano3_runtime_schema_policy as policy


def _selector(schema: str) -> bytes:
    return policy.build_nano3_runtime_schema_selector(schema=schema)


def _encode(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


@pytest.mark.parametrize(
    ("table", "disposition"),
    (
        (
            policy.NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES,
            policy.NANO3_RUNTIME_DISPOSITION_HISTORICAL,
        ),
        (
            policy.NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES,
            policy.NANO3_RUNTIME_DISPOSITION_STRUCTURAL,
        ),
        (
            policy.NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES,
            policy.NANO3_RUNTIME_DISPOSITION_REQUIRED,
        ),
    ),
)
def test_every_exact_policy_entry_classifies_without_authority(
    table: Mapping[str, str], disposition: str
) -> None:
    for schema, role in table.items():
        result = policy.classify_nano3_runtime_schema(
            record_bytes=_selector(schema), intended_role=role
        )
        assert result.schema == schema
        assert result.intended_role == role
        assert result.disposition == disposition
        assert result.reason
        assert result.runtime_effect == "none"
        assert result.device_contact == "none"
        assert result.full_artifact_verified is False
        assert result.schema_implemented_for_runtime is False
        assert result.authorizes_device_contact is False
        assert result.authorizes_erase is False
        assert result.authorizes_mutation is False


def test_exact_historical_inventory() -> None:
    assert policy.NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES == {
        "dcent.k230.release-manifest.v5": "release-manifest",
        "dcent.nano3.deployment-permit.v2": "deployment-permit",
        "dcent.nano3.production-safety-qualification.v1": "production-qualification",
        "dcent.nano3.protected-coexistence-live-proof.v2": "protected-coexistence-proof",
        "dcent.nano3.protected-coexistence-evidence.v1": "protected-coexistence-evidence",
        "dcent.nano3.global-consumption-request.v1": "global-consumption-request",
        "dcent.nano3.global-consumption-receipt.v1": "global-consumption-receipt",
        "dcent.nano3.fixture-boundary-attestation.v1": "fixture-erase-boundary",
        "dcent.nano3.fixture-run-receipt.v1": "fixture-run-receipt",
        "dcent.nano3.fixture-contact-readiness.v1": "fixture-contact-readiness",
        "dcent.nano3.permit-consumption.v1": "host-permit-consumption",
    }


def test_exact_structural_inventory() -> None:
    assert policy.NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES == {
        "dcent.nano3.fixture-first-usb-observation.v1": "first-usb-observation",
        "dcent.k230.nand-fingerprint.v1": "k230-nand-fingerprint",
        "dcent.nano3.recovery-payload-index.v1": "recovery-payload-index",
        "dcent.nano3.recovery-set-binding.v1": "recovery-set-binding",
        "dcent.nano3.recovery-capsule.v2": "recovery-capsule",
        "dcent.nano3.recovery-medium-receipt.v2": "recovery-medium-receipt",
        "dcent.nano3.recovery-predecessor-checkpoint.v2": ("recovery-predecessor-checkpoint"),
        "dcent.nano3.recovery-current-checkpoint.v2": "recovery-current-checkpoint",
        "dcent.nano3.cutoff-fixture-measurement.v1": "cutoff-fixture-measurement",
        "dcent.nano3.cutoff-trace.v1": "cutoff-trace",
        "dcent.nano3.cutoff-acquisition-envelope.v1": "cutoff-acquisition-envelope",
        "dcent.k230.release-manifest.v6": "release-manifest",
        "dcent.nano3.deployment-permit.v3": "deployment-permit",
        "dcent.nano3.production-safety-qualification.v2": "production-qualification",
        "dcent.nano3.protected-coexistence-evidence.v2": "protected-coexistence-evidence",
        "dcent.nano3.fixture-run-receipt.v2": "fixture-run-receipt",
        "dcent.nano3.protected-coexistence-live-proof.v3": "protected-coexistence-proof",
        "dcent.nano3.fixture-fresh-safety-acquisition.v2": "fresh-safety-acquisition",
        "dcent.nano3.global-consumption-request.v2": "global-consumption-request",
        "dcent.nano3.global-consumption-receipt.v2": "global-consumption-receipt",
        "dcent.nano3.fixture-live-usb-custody.v1": "live-usb-custody",
        "dcent.nano3.fixture-contact-readiness.v2": "fixture-contact-readiness",
        "dcent.nano3.fixture-mutation-request.v1": "fixture-mutation-request",
        "dcent.nano3.fixture-mutation-response.v1": "fixture-mutation-response",
    }


def test_exact_required_future_inventory() -> None:
    assert policy.NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES == {
        "dcent.nano3.fixture-erase-boundary.v2": "fixture-erase-boundary",
    }


def test_destructive_runtime_policy_is_immutably_empty() -> None:
    assert policy.NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES == {}
    assert policy.NANO3_RUNTIME_DESTRUCTIVE_SCHEMAS == frozenset()
    with pytest.raises(TypeError):
        policy.NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES[
            "dcent.k230.release-manifest.v6"
        ] = "release-manifest"  # type: ignore[index]


def test_policy_tables_are_pairwise_disjoint_at_import() -> None:
    tables = (
        frozenset(policy.NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES),
        frozenset(policy.NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES),
        frozenset(policy.NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES),
    )
    assert not (tables[0] & tables[1])
    assert not (tables[0] & tables[2])
    assert not (tables[1] & tables[2])
    assert len(frozenset().union(*tables)) == policy.NANO3_RUNTIME_POLICY_SCHEMA_COUNT


@pytest.mark.parametrize(
    "table",
    (
        policy.NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES,
        policy.NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES,
        policy.NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES,
    ),
)
def test_require_fails_for_every_known_schema_while_runtime_set_empty(
    table: Mapping[str, str],
) -> None:
    for schema, role in table.items():
        with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="empty"):
            policy.require_nano3_runtime_schema(record_bytes=_selector(schema), intended_role=role)


def test_classification_result_has_no_constructible_positive_capability() -> None:
    result_fields = {item.name for item in fields(policy.Nano3RuntimeSchemaClassification)}
    assert not any(name.startswith("is_") for name in result_fields)
    with pytest.raises(TypeError):
        policy.Nano3RuntimeSchemaClassification(
            schema="dcent.k230.release-manifest.v5",
            intended_role="release-manifest",
            disposition=policy.NANO3_RUNTIME_DISPOSITION_HISTORICAL,
            reason="historical",
            authorizes_erase=True,
        )


@pytest.mark.parametrize(
    ("schema", "wrong_role"),
    (
        ("dcent.k230.release-manifest.v5", "deployment-permit"),
        ("dcent.nano3.deployment-permit.v3", "release-manifest"),
        ("dcent.nano3.recovery-set-binding.v1", "fixture-contact-readiness"),
        ("dcent.nano3.fixture-run-receipt.v2", "fixture-erase-boundary"),
    ),
)
def test_exact_schema_role_mismatch_fails(schema: str, wrong_role: str) -> None:
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="intended role"):
        policy.classify_nano3_runtime_schema(
            record_bytes=_selector(schema), intended_role=wrong_role
        )


@pytest.mark.parametrize(
    "schema",
    (
        "dcent.k230.release-manifest.v4",
        "dcent.k230.release-manifest.v7",
        "dcent.k230.release-manifest.v05",
        "dcent.k230.release-manifest.v5.0",
        "dcent.k230.release-manifest.v5-beta",
        "dcent.k230.release-manifest.v5x",
        "xdcent.k230.release-manifest.v5",
        "dcent.nano3.deployment-permit.v1",
        "dcent.nano3.deployment-permit.v4",
        "dcent.nano3.fixture-contact-readiness.v3",
        "dcent.nano3.recovery-payload.v1",
        "dcent.nano3.recovery-capsule.v1",
        "dcent.nano3.recovery-medium-receipt.v1",
    ),
)
def test_downgrades_upgrades_aliases_and_unlisted_adjacent_schemas_fail(schema: str) -> None:
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="unsupported"):
        policy.classify_nano3_runtime_schema(
            record_bytes=_selector(schema), intended_role="release-manifest"
        )


@pytest.mark.parametrize(
    "schema",
    (
        "Dcent.k230.release-manifest.v5",
        "dcent.k230.release_manifest.v5",
        "dcent k230.release-manifest.v5",
        "dcent.k230.release-manifest.v5 ",
        ".dcent.k230.release-manifest.v5",
        "dcent..k230.release-manifest.v5",
        "dcent.k230.release-manifest.v5.",
        "dcent.k230.release–manifest.v5",
        "dсent.k230.release-manifest.v5",
    ),
)
def test_case_punctuation_whitespace_and_unicode_confusables_fail(schema: str) -> None:
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError):
        policy.build_nano3_runtime_schema_selector(schema=schema)


@pytest.mark.parametrize(
    "raw",
    (
        b"{}\n",
        b'{"schema":"dcent.k230.release-manifest.v5","schema":"dcent.k230.release-manifest.v5"}\n',
        b'{"schema":"dcent.k230.release-manifest.v5","unknown":1}\n',
        b'{"schema":"dcent.k230.release-manifest.v5","version":5}\n',
        b'{"schema":1}\n',
        b'{"schema":true}\n',
        b'{"schema":null}\n',
        b'["dcent.k230.release-manifest.v5"]\n',
        b'"dcent.k230.release-manifest.v5"\n',
        b'{"schema":"dcent.k230.release-manifest.v5"}',
        b'{ "schema": "dcent.k230.release-manifest.v5" }\n',
        b'{"schema":"dcent.k230.release-manifest.v5"}\r\n',
        rb'{"schema":"dcent.k230.release\u002dmanifest.v5"}' + b"\n",
        b'{"schema":"dcent.k230.release-manifest.v5","x":1.0}\n',
        b'{"schema":"dcent.k230.release-manifest.v5","x":NaN}\n',
        b"\xff\n",
        b"",
    ),
)
def test_duplicate_unknown_noncanonical_noninteger_and_nonascii_inputs_fail(
    raw: bytes,
) -> None:
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError):
        policy.parse_nano3_runtime_schema_selector(raw)


def test_oversize_and_non_bytes_fail_before_json() -> None:
    raw = b"{" + b" " * policy.NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_BYTES + b"}"
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="bounded immutable"):
        policy.parse_nano3_runtime_schema_selector(raw)
    for value in (bytearray(b"{}\n"), memoryview(b"{}\n"), "{}\n"):
        with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="immutable bytes"):
            policy.parse_nano3_runtime_schema_selector(value)  # type: ignore[arg-type]


def test_depth_bombs_fail_closed() -> None:
    for raw in (
        b'{"schema":["dcent.k230.release-manifest.v5"]}\n',
        b'{"schema":{"value":"dcent.k230.release-manifest.v5"}}\n',
    ):
        with pytest.raises(policy.Nano3RuntimeSchemaPolicyError, match="nesting"):
            policy.parse_nano3_runtime_schema_selector(raw)


def test_selector_round_trip_is_exact_and_deterministic() -> None:
    raw = _selector("dcent.k230.release-manifest.v5")
    assert raw == b'{"schema":"dcent.k230.release-manifest.v5"}\n'
    assert policy.parse_nano3_runtime_schema_selector(raw) == (
        policy.Nano3RuntimeSchemaSelector("dcent.k230.release-manifest.v5")
    )


def test_string_subclasses_are_rejected_for_schema_and_role() -> None:
    class ConfusableText(str):
        pass

    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError):
        policy.build_nano3_runtime_schema_selector(
            schema=ConfusableText("dcent.k230.release-manifest.v5")
        )
    with pytest.raises(policy.Nano3RuntimeSchemaPolicyError):
        policy.classify_nano3_runtime_schema(
            record_bytes=_selector("dcent.k230.release-manifest.v5"),
            intended_role=ConfusableText("release-manifest"),
        )
