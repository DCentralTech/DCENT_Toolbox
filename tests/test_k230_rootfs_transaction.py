# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Executable offline fault campaign for the Nano 3 rootfs transaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core.k230_release_manifest import (
    K230_PRESERVE_DATA_POLICY,
    K230ReleaseVerification,
)
from dcent_toolbox.core.k230_rootfs_transaction import (
    K230RootfsTransactionError,
    canonical_nano3_rootfs_rehearsal_bytes,
    enumerate_nano3_rootfs_fault_cases,
    nano3_rootfs_operations,
    rehearse_nano3_rootfs_transaction,
)


def _verification(**changes) -> K230ReleaseVerification:
    fields = {
        "model": "nano3",
        "model_profile_revision": "nano3-kdimg-release-r1-recovery-master",
        "fingerprint_profile_revision": "nano3-r1-stock-chain",
        "donor_revision": "heater-nano3-master-b99a2358",
        "image_sha256": "1" * 64,
        "manifest_sha256": "2" * 64,
        "rollback_sha256": "3" * 64,
        "rollback_path": Path("STOCK_NANO3_RESTORE.kdimg"),
        "rollback_size_bytes": 1024,
        "release_generation": 1,
        "mutation_slots": ("rootfs_1", "rootfs_2"),
        "persistent_data_policy": K230_PRESERVE_DATA_POLICY,
        "proof_level": "bench-stock-hashing-observed",
        "release_phase": "production",
        "live_proof_id": "nano3-live-proof.json",
        "live_proof_sha256": "6" * 64,
        "live_proof_signature_sha256": "7" * 64,
        "live_proof_unit_asset_id": "nano3-unit-test-0001",
        "promotion_scope": "exact-unit",
        "predecessor_manifest_sha256": "8" * 64,
        "predecessor_deployment_permit_sha256": "9" * 64,
        "promotion_operation_nonce": "a" * 64,
        "execution_profile": "nano3-rootfs-recovery-first-r1",
        "authorization_class": "nano3-protected-coexistence",
        "qualification_record_id": "nano3-production-qualification-test",
        "qualification_record_sha256": "4" * 64,
        "safety_trust_anchor_id": "ed25519-sha256:" + "5" * 64,
        "safety_public_key_sha256": "5" * 64,
        "safety_public_key": b"S" * 32,
        "safety_verification_time_utc": 1_788_000_000,
        "hardware_revision": "nano3-test-hw-r1",
        "fixture_asset_id": "fixture-test-0001",
        "charger_asset_id": "charger-test-0001",
        "cable_asset_id": "cable-test-0001",
        "authorizes_device_contact": True,
    }
    fields.update(changes)
    return K230ReleaseVerification(**fields)


def test_recovery_slot_is_fully_verified_before_active_slot_is_disturbed():
    operations = nano3_rootfs_operations()
    first_active = next(i for i, op in enumerate(operations) if op.slot == "rootfs_1")
    assert operations[first_active - 1].operation_id == "rootfs_2.verify"
    assert operations[first_active].operation_id == "rootfs_1.erase"
    assert len(operations) == 388


def test_exhaustive_conservative_fault_campaign_has_no_uncovered_cut():
    cases = enumerate_nano3_rootfs_fault_cases(("rootfs_1", "rootfs_2"))
    assert len(cases) == 389
    assert all(case["persistent_data_untouched"] for case in cases)
    assert all(
        case["signed_brom_rollback_restores_both_rootfs_slots"] for case in cases
    )
    active_invalid = [
        case for case in cases if case["active_a_state"].startswith("invalid")
    ]
    assert len(active_invalid) == 193
    assert all(case["recovery_b_state"] == "new-verified" for case in active_invalid)
    assert all(case["automatic_slot_fallback_proven"] is False for case in cases)


def test_report_is_deterministic_and_refuses_atomicity_overclaim():
    first = rehearse_nano3_rootfs_transaction(_verification())
    second = rehearse_nano3_rootfs_transaction(_verification())
    assert canonical_nano3_rootfs_rehearsal_bytes(first) == (
        canonical_nano3_rootfs_rehearsal_bytes(second)
    )
    assert first["candidate_sequence"]["order"] == ["rootfs_2", "rootfs_1"]
    assert first["candidate_sequence"]["selector_commit_operation"] is None
    assert first["executor"] == {
        "profile": "nano3-rootfs-recovery-first-r1",
        "actual_executor_bound_by_signed_manifest": True,
        "readback_required": True,
        "readback_comparison": "byte-exact-full-padded-slot",
        "maximum_read_request_bytes": 256 * 1024,
        "active_a_disturbance_gate": "rootfs_2-byte-exact-readback-complete",
    }
    assert first["fault_injection"]["conservative_cut_cases"] == 389
    assert first["fault_injection"]["outcomes"] == {
        "automatic-boot-unproven-manual-brom-recovery-required": 193,
        "factory-default-a-has-new-rootfs": 1,
        "factory-default-a-retains-old-rootfs": 195,
    }
    assert first["authorization"]["offline_recovery_coverage_proven"] is True
    assert first["authorization"]["live_atomic_update_authorized"] is False
    assert first["selector"]["on_device_monotonic_counter"] is False
    json.loads(canonical_nano3_rootfs_rehearsal_bytes(first))


@pytest.mark.parametrize(
    ("changes", "match"),
    [
        ({"model": "nano3s"}, "model-bound"),
        ({"mutation_slots": ("rootfs_1",)}, "exactly rootfs_1 and rootfs_2"),
        ({"signature_verified": False}, "offline-verified signed"),
        ({"device_contact": "usb"}, "offline-verified signed"),
        ({"persistent_data_policy": "erase"}, "persistent-data preservation"),
        (
            {"execution_profile": "k230-erase-set-then-write-set-r1"},
            "recovery-first executor",
        ),
    ],
)
def test_rehearsal_fails_closed_on_wrong_release_contract(changes, match):
    with pytest.raises(K230RootfsTransactionError, match=match):
        rehearse_nano3_rootfs_transaction(_verification(**changes))


def test_rollback_must_cover_both_slots():
    with pytest.raises(K230RootfsTransactionError, match="rootfs_1 and rootfs_2"):
        enumerate_nano3_rootfs_fault_cases(("rootfs_1",))
