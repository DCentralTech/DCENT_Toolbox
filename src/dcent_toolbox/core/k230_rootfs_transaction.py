# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline Nano 3 rootfs update and donor-recovery transaction rehearsal.

The non-S Nano 3 has two physical rootfs partitions, but held factory
environment bytes expose no slot selector, boot counter, boot limit, or
health-commit variable.  Live evidence has observed only ``rootfs_ubi_a`` as
the mounted root.  Consequently this module does **not** authorize a live A/B
activation transaction.  It rehearses the signed, implemented executor order
and proves the desk-solvable subset instead:

* a signed, donor-bound release changes exactly rootfs A and B;
* persistent data is outside every proposed operation;
* recovery B is completely written and byte-exactly read back before A is
  disturbed;
* every conservative cut point retains either bootable A or verified B plus
  the signed, byte-exact BROM rollback artifact;
* the lack of a proven automatic selector remains a machine-readable blocker.

No USB transport or device API is imported here.  The rehearsal is pure and
deterministic; it is not evidence of NAND, bootloader, or live power-loss
behavior.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence, Tuple

from dcent_toolbox.core.k230_execution_contract import (
    K230_EXECUTION_MAX_READ_BYTES,
    NANO3_ROOTFS_EXECUTION_PROFILE,
)
from dcent_toolbox.core.k230_release_manifest import (
    K230_PRESERVE_DATA_POLICY,
    K230ReleaseVerification,
)


NANO3_ROOTFS_TRANSACTION_SCHEMA = "dcent.k230.rootfs-transaction-rehearsal.v2"
NANO3_ROOTFS_TRANSACTION_PROFILE = NANO3_ROOTFS_EXECUTION_PROFILE
NANO3_SELECTOR_EVIDENCE = "unproven-factory-auto-boot-observed-rootfs-a-only"
NANO3_LIVE_ATOMICITY_AUTHORIZED = False
NANO3_ERASE_SIZE = 0x00020000
NANO3_DATA_OFFSET = 0x06400000


class K230RootfsTransactionError(RuntimeError):
    """A release cannot enter the bounded offline transaction rehearsal."""


@dataclass(frozen=True)
class RootfsSlot:
    name: str
    role: str
    offset: int
    size: int

    @property
    def erase_blocks(self) -> int:
        return self.size // NANO3_ERASE_SIZE


NANO3_ROOTFS_SLOTS: Tuple[RootfsSlot, ...] = (
    RootfsSlot("rootfs_2", "recovery", 0x02C00000, 0x01800000),
    RootfsSlot("rootfs_1", "active", 0x01400000, 0x01800000),
)


@dataclass(frozen=True)
class RootfsOperation:
    sequence: int
    slot: str
    action: str
    block_index: int | None = None

    @property
    def operation_id(self) -> str:
        suffix = "" if self.block_index is None else f"[{self.block_index}]"
        return f"{self.slot}.{self.action}{suffix}"


def nano3_rootfs_operations() -> Tuple[RootfsOperation, ...]:
    """Return a conservative expansion of the implemented executor order."""

    operations = []
    for slot in NANO3_ROOTFS_SLOTS:
        operations.append(
            RootfsOperation(len(operations), slot.name, "erase")
        )
        for block_index in range(slot.erase_blocks):
            operations.append(
                RootfsOperation(
                    len(operations), slot.name, "write-block", block_index
                )
            )
        operations.append(
            RootfsOperation(len(operations), slot.name, "verify")
        )
    return tuple(operations)


def _apply_operation(states: dict[str, str], operation: RootfsOperation) -> None:
    if operation.action == "erase":
        states[operation.slot] = "invalid-erased-or-interrupted"
    elif operation.action == "write-block":
        states[operation.slot] = "invalid-partial-or-unverified-write"
    elif operation.action == "verify":
        if states[operation.slot] != "invalid-partial-or-unverified-write":
            raise K230RootfsTransactionError(
                f"{operation.operation_id} did not follow a complete write"
            )
        states[operation.slot] = "new-verified"
    else:
        raise K230RootfsTransactionError(
            f"unknown rootfs transaction action {operation.action!r}"
        )


def _fault_case(
    *,
    cut_after: str,
    states: Mapping[str, str],
    rollback_slots: frozenset[str],
) -> dict:
    active = states["rootfs_1"]
    recovery = states["rootfs_2"]
    if active == "old-verified":
        boot_outcome = "factory-default-a-retains-old-rootfs"
    elif active == "new-verified":
        boot_outcome = "factory-default-a-has-new-rootfs"
    else:
        boot_outcome = "automatic-boot-unproven-manual-brom-recovery-required"

    rollback_complete = rollback_slots == {"rootfs_1", "rootfs_2"}
    recovery_verified_before_active_loss = (
        not active.startswith("invalid") or recovery == "new-verified"
    )
    if not rollback_complete or not recovery_verified_before_active_loss:
        raise K230RootfsTransactionError(
            f"unsafe simulated cut after {cut_after}: active={active}, recovery={recovery}"
        )
    return {
        "cut_after": cut_after,
        "active_a_state": active,
        "recovery_b_state": recovery,
        "boot_outcome": boot_outcome,
        "persistent_data_untouched": True,
        "signed_brom_rollback_restores_both_rootfs_slots": True,
        "automatic_slot_fallback_proven": False,
    }


def enumerate_nano3_rootfs_fault_cases(
    rollback_slots: Iterable[str],
) -> Tuple[dict, ...]:
    """Conservatively inject a cut after every candidate operation.

    Erase and each erase-block-sized write are treated as destructive before
    completion.  A slot is not usable until the later explicit verify step.
    This deliberately over-approximates interruption damage.
    """

    admitted_rollback = frozenset(rollback_slots)
    if admitted_rollback != {"rootfs_1", "rootfs_2"}:
        raise K230RootfsTransactionError(
            "signed rollback must restore donor-exact rootfs_1 and rootfs_2"
        )
    states = {"rootfs_1": "old-verified", "rootfs_2": "old-verified"}
    cases = [
        _fault_case(
            cut_after="before-first-operation",
            states=states,
            rollback_slots=admitted_rollback,
        )
    ]
    for operation in nano3_rootfs_operations():
        _apply_operation(states, operation)
        cases.append(
            _fault_case(
                cut_after=operation.operation_id,
                states=states,
                rollback_slots=admitted_rollback,
            )
        )
    return tuple(cases)


def canonical_nano3_rootfs_rehearsal_bytes(report: Mapping[str, object]) -> bytes:
    return (
        json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def rehearse_nano3_rootfs_transaction(
    verification: K230ReleaseVerification,
) -> dict:
    """Build a deterministic offline report from a verified signed bundle."""

    if not verification.signature_verified or verification.device_contact != "none":
        raise K230RootfsTransactionError(
            "rehearsal requires an offline-verified signed release bundle"
        )
    if verification.model != "nano3":
        raise K230RootfsTransactionError(
            f"rootfs transaction profile is model-bound to nano3, got {verification.model!r}"
        )
    if verification.persistent_data_policy != K230_PRESERVE_DATA_POLICY:
        raise K230RootfsTransactionError(
            "rootfs transaction requires exact persistent-data preservation"
        )
    if verification.execution_profile != NANO3_ROOTFS_EXECUTION_PROFILE:
        raise K230RootfsTransactionError(
            "signed release is not bound to the Nano 3 recovery-first executor"
        )
    mutation_slots = tuple(verification.mutation_slots)
    if mutation_slots != ("rootfs_1", "rootfs_2"):
        raise K230RootfsTransactionError(
            "rootfs transaction requires exactly rootfs_1 and rootfs_2 mutations"
        )
    for slot in NANO3_ROOTFS_SLOTS:
        if slot.offset < 0 or slot.size <= 0 or slot.offset + slot.size > NANO3_DATA_OFFSET:
            raise K230RootfsTransactionError(
                f"rootfs slot {slot.name} overlaps persistent data"
            )
        if slot.offset % NANO3_ERASE_SIZE or slot.size % NANO3_ERASE_SIZE:
            raise K230RootfsTransactionError(
                f"rootfs slot {slot.name} is not erase-block aligned"
            )

    cases = enumerate_nano3_rootfs_fault_cases(mutation_slots)
    outcome_counts = Counter(case["boot_outcome"] for case in cases)
    ledger_bytes = canonical_nano3_rootfs_rehearsal_bytes({"cases": list(cases)})
    operations = nano3_rootfs_operations()
    return {
        "schema": NANO3_ROOTFS_TRANSACTION_SCHEMA,
        "profile_revision": NANO3_ROOTFS_TRANSACTION_PROFILE,
        "model": verification.model,
        "model_profile_revision": verification.model_profile_revision,
        "fingerprint_profile_revision": verification.fingerprint_profile_revision,
        "release_generation": verification.release_generation,
        "release_image_sha256": verification.image_sha256,
        "release_manifest_sha256": verification.manifest_sha256,
        "rollback_artifact_sha256": verification.rollback_sha256,
        "persistent_data": {
            "policy": verification.persistent_data_policy,
            "offset": NANO3_DATA_OFFSET,
            "touched_by_candidate_operations": False,
        },
        "executor": {
            "profile": verification.execution_profile,
            "actual_executor_bound_by_signed_manifest": True,
            "readback_required": True,
            "readback_comparison": "byte-exact-full-padded-slot",
            "maximum_read_request_bytes": K230_EXECUTION_MAX_READ_BYTES,
            "active_a_disturbance_gate": (
                "rootfs_2-byte-exact-readback-complete"
            ),
        },
        "candidate_sequence": {
            "order": [slot.name for slot in NANO3_ROOTFS_SLOTS],
            "policy": "recovery-b-erase-write-verify-before-active-a-disturbance",
            "erase_block_bytes": NANO3_ERASE_SIZE,
            "operation_count": len(operations),
            "selector_commit_operation": None,
        },
        "fault_injection": {
            "conservative_cut_cases": len(cases),
            "ledger_sha256": hashlib.sha256(ledger_bytes).hexdigest(),
            "outcomes": dict(sorted(outcome_counts.items())),
            "all_cases_preserve_persistent_data": all(
                case["persistent_data_untouched"] for case in cases
            ),
            "all_cases_have_signed_brom_rollback": all(
                case["signed_brom_rollback_restores_both_rootfs_slots"]
                for case in cases
            ),
        },
        "selector": {
            "evidence": NANO3_SELECTOR_EVIDENCE,
            "automatic_fallback_proven": False,
            "boot_health_commit_proven": False,
            "on_device_monotonic_counter": False,
        },
        "authorization": {
            "offline_recovery_coverage_proven": True,
            "live_atomic_update_authorized": NANO3_LIVE_ATOMICITY_AUTHORIZED,
            "production_claim": "blocked-pending-boot-selector-health-commit-and-live-power-cut-campaign",
        },
    }


__all__ = [
    "NANO3_ROOTFS_TRANSACTION_SCHEMA",
    "NANO3_ROOTFS_TRANSACTION_PROFILE",
    "NANO3_SELECTOR_EVIDENCE",
    "NANO3_LIVE_ATOMICITY_AUTHORIZED",
    "NANO3_ROOTFS_SLOTS",
    "K230RootfsTransactionError",
    "RootfsSlot",
    "RootfsOperation",
    "nano3_rootfs_operations",
    "enumerate_nano3_rootfs_fault_cases",
    "canonical_nano3_rootfs_rehearsal_bytes",
    "rehearse_nano3_rootfs_transaction",
]
