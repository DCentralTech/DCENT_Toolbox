# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Closed Nano 3 runtime schema-generation policy.

This module classifies a canonical schema selector; it does not verify an
artifact and cannot turn a file or Python object into a capability.  The
compile-time destructive-runtime table is intentionally empty until the next
production schema generation and its full composite verifier exist.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, Iterable, Mapping, Tuple


NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_BYTES = 256
NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_DEPTH = 1

NANO3_RUNTIME_DISPOSITION_HISTORICAL = "runtime-rejected-historical-only"
NANO3_RUNTIME_DISPOSITION_STRUCTURAL = "structurally-admissible-input-only"
NANO3_RUNTIME_DISPOSITION_REQUIRED = "required-but-not-yet-implemented"

NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES: Mapping[str, str] = MappingProxyType(
    {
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
)

NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES: Mapping[str, str] = MappingProxyType(
    {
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
)
# Legacy recovery-capsule/medium-receipt v1 are intentionally absent: their
# whole-medium semantics are ambiguous beside immutable-prefix+journal policy.
# Recovery-medium v2 is structural evidence only; it cannot authorize runtime.

NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES: Mapping[str, str] = MappingProxyType(
    {
        "dcent.nano3.fixture-erase-boundary.v2": "fixture-erase-boundary",
    }
)

# A schema enters this table only with an implemented full composite verifier.
# Keeping the table immutable and empty is the current production safety gate.
NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES: Mapping[str, str] = MappingProxyType({})
NANO3_RUNTIME_DESTRUCTIVE_SCHEMAS = frozenset(NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES)

_POLICY_SCHEMA_SETS = (
    frozenset(NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES),
    frozenset(NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES),
    frozenset(NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES),
)
NANO3_RUNTIME_POLICY_SCHEMA_COUNT = sum(len(item) for item in _POLICY_SCHEMA_SETS)
if len(frozenset().union(*_POLICY_SCHEMA_SETS)) != NANO3_RUNTIME_POLICY_SCHEMA_COUNT:
    raise RuntimeError("Nano 3 runtime schema policy tables must be pairwise disjoint")

_ALL_POLICY_TABLES: Tuple[Tuple[Mapping[str, str], str, str], ...] = (
    (
        NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES,
        NANO3_RUNTIME_DISPOSITION_HISTORICAL,
        "schema generation is retained only for historical/offline audit and is rejected at runtime",
    ),
    (
        NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES,
        NANO3_RUNTIME_DISPOSITION_STRUCTURAL,
        "schema is an exact structurally admissible input but never a destructive-runtime authorization",
    ),
    (
        NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES,
        NANO3_RUNTIME_DISPOSITION_REQUIRED,
        "schema generation is required by policy but its production verifier is not implemented",
    ),
)


class Nano3RuntimeSchemaPolicyError(RuntimeError):
    """A schema selector or runtime policy request failed closed."""


@dataclass(frozen=True)
class Nano3RuntimeSchemaSelector:
    schema: str


@dataclass(frozen=True)
class Nano3RuntimeSchemaClassification:
    schema: str
    intended_role: str
    disposition: str
    reason: str
    runtime_effect: str = field(default="none", init=False)
    full_artifact_verified: bool = field(default=False, init=False)
    schema_implemented_for_runtime: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical_selector(schema: str) -> bytes:
    return (
        json.dumps(
            {"schema": schema},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3RuntimeSchemaPolicyError(f"runtime schema selector repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3RuntimeSchemaPolicyError(
        f"runtime schema selector contains non-integer number {value!r}"
    )


def _depth_guard(raw: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_DEPTH:
                raise Nano3RuntimeSchemaPolicyError("runtime schema selector nesting is excessive")
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _require_schema_token(value: object) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for character in value)
        or value.startswith(".")
        or value.endswith(".")
        or ".." in value
    ):
        raise Nano3RuntimeSchemaPolicyError(
            "runtime schema must be bounded lowercase ASCII in the exact dotted form"
        )
    return value


def _require_role(value: object) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 64
        or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789-" for character in value)
        or value.startswith("-")
        or value.endswith("-")
        or "--" in value
    ):
        raise Nano3RuntimeSchemaPolicyError(
            "intended role must be bounded lowercase ASCII in exact kebab-case"
        )
    return value


def build_nano3_runtime_schema_selector(*, schema: str) -> bytes:
    """Build inert canonical selector bytes; this does not classify or verify."""

    return _canonical_selector(_require_schema_token(schema))


def parse_nano3_runtime_schema_selector(
    record_bytes: bytes,
) -> Nano3RuntimeSchemaSelector:
    """Parse only an exact one-field canonical schema selector."""

    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_BYTES
    ):
        raise Nano3RuntimeSchemaPolicyError(
            "runtime schema selector must be bounded immutable bytes"
        )
    _depth_guard(record_bytes)
    try:
        decoded = record_bytes.decode("ascii")
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3RuntimeSchemaPolicyError:
        raise
    except (
        UnicodeDecodeError,
        RecursionError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise Nano3RuntimeSchemaPolicyError(
            f"runtime schema selector is invalid JSON: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise Nano3RuntimeSchemaPolicyError("runtime schema selector root must be an object")
    if set(value) != {"schema"}:
        raise Nano3RuntimeSchemaPolicyError(
            "runtime schema selector requires exactly the known root key 'schema'"
        )
    schema = _require_schema_token(value["schema"])
    if _canonical_selector(schema) != record_bytes:
        raise Nano3RuntimeSchemaPolicyError(
            "runtime schema selector is not canonical deterministic ASCII JSON"
        )
    return Nano3RuntimeSchemaSelector(schema=schema)


def classify_nano3_runtime_schema(
    *, record_bytes: bytes, intended_role: str
) -> Nano3RuntimeSchemaClassification:
    """Classify an exact schema/role pair without granting runtime authority."""

    selector = parse_nano3_runtime_schema_selector(record_bytes)
    role = _require_role(intended_role)
    matches = tuple(
        (table[selector.schema], disposition, reason)
        for table, disposition, reason in _ALL_POLICY_TABLES
        if selector.schema in table
    )
    if len(matches) != 1:
        raise Nano3RuntimeSchemaPolicyError(
            "runtime schema is unsupported or ambiguously present in the compile-time policy"
        )
    expected_role, disposition, reason = matches[0]
    if role != expected_role:
        raise Nano3RuntimeSchemaPolicyError("runtime schema does not match the exact intended role")
    return Nano3RuntimeSchemaClassification(
        schema=selector.schema,
        intended_role=role,
        disposition=disposition,
        reason=reason,
    )


def require_nano3_runtime_schema(
    *, record_bytes: bytes, intended_role: str
) -> Nano3RuntimeSchemaClassification:
    """Require an implemented runtime generation; currently always fails closed."""

    classification = classify_nano3_runtime_schema(
        record_bytes=record_bytes, intended_role=intended_role
    )
    implemented_schema = NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES.get(
        classification.schema
    )
    if (
        implemented_schema is None
        or implemented_schema != classification.intended_role
        or classification.disposition != NANO3_RUNTIME_DISPOSITION_REQUIRED
    ):
        raise Nano3RuntimeSchemaPolicyError(
            "Nano 3 destructive runtime schema set is empty; generation is not implemented"
        )
    # The compile-time table is intentionally empty. This branch exists only
    # to make the future policy transition explicit and reviewable.
    return classification


__all__ = [
    "NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_BYTES",
    "NANO3_RUNTIME_SCHEMA_SELECTOR_MAX_DEPTH",
    "NANO3_RUNTIME_DISPOSITION_HISTORICAL",
    "NANO3_RUNTIME_DISPOSITION_STRUCTURAL",
    "NANO3_RUNTIME_DISPOSITION_REQUIRED",
    "NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES",
    "NANO3_RUNTIME_STRUCTURAL_SCHEMA_ROLES",
    "NANO3_RUNTIME_REQUIRED_SCHEMA_ROLES",
    "NANO3_RUNTIME_IMPLEMENTED_DESTRUCTIVE_SCHEMA_ROLES",
    "NANO3_RUNTIME_DESTRUCTIVE_SCHEMAS",
    "NANO3_RUNTIME_POLICY_SCHEMA_COUNT",
    "Nano3RuntimeSchemaPolicyError",
    "Nano3RuntimeSchemaSelector",
    "Nano3RuntimeSchemaClassification",
    "build_nano3_runtime_schema_selector",
    "parse_nano3_runtime_schema_selector",
    "classify_nano3_runtime_schema",
    "require_nano3_runtime_schema",
]
