# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the signed, donor-bound K230 release sidecar."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands import flash as flash_cmd
from dcent_toolbox.core import k230_release_manifest as release
from dcent_toolbox.core.k230_release_manifest import (
    K230BuildProvenance,
    K230ReleaseManifestError,
    K230ReleaseProfile,
    K230ReleaseSlot,
    build_k230_release_manifest,
    canonical_k230_release_manifest_bytes,
    verify_k230_release_bundle,
)
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
from dcent_toolbox.core.nano3_deployment_permit import (
    NANO3_DEPLOYMENT_PERMIT_SCHEMA,
    canonical_nano3_deployment_permit_bytes,
)
from dcent_toolbox.core.nano3_protected_coexistence_proof import (
    NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA,
    NANO3_PROTECTED_EVIDENCE_SCHEMA,
    NANO3_PROTECTED_PROOF_EVIDENCE_TYPES,
    canonical_nano3_protected_coexistence_proof_bytes,
    canonical_nano3_protected_evidence_bytes,
)


_REAL_VERIFY_NANO3_SAFETY_BUNDLE = release._verify_nano3_safety_bundle


TEST_BUILD_PROVENANCE = K230BuildProvenance(
    source_revision="1" * 40,
    clean_tree=True,
    builder_id="projects/dcentos-avalon/scripts/build-test.sh",
    builder_sha256="2" * 64,
    image_tool_id="dcent_toolbox.core.k230_image_build",
    image_tool_sha256="3" * 64,
    container_image="dcent/k230-sdk:2026-08-22",
    container_digest=f"sha256:{'4' * 64}",
)


@pytest.fixture
def release_bundle(tmp_path: Path, monkeypatch):
    safety_private_key = Ed25519PrivateKey.generate()
    safety_public_key = safety_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    safety_key_id = "ed25519-sha256:" + hashlib.sha256(
        safety_public_key
    ).hexdigest()
    safety_qualification = SimpleNamespace(
        record_id="nano3-test-qualified-chain-1",
        target=SimpleNamespace(
            model="nano3",
            model_profile_revision="tiny-release-r1",
            hardware_revision="nano3-test-hw-r1",
        ),
        power_chain=SimpleNamespace(
            fixture=SimpleNamespace(asset_id="fixture-test-0001"),
            charger=SimpleNamespace(asset_id="charger-test-0001"),
            output_cable=SimpleNamespace(asset_id="cable-test-0001"),
        ),
        safety_approval=SimpleNamespace(
            trust_anchor_id=safety_key_id
        ),
        operating_envelope=SimpleNamespace(
            minimum_fan_rpm=1_500,
            maximum_inlet_temperature_millic=90_000,
            maximum_outlet_temperature_millic=110_000,
        ),
    )
    safety_verification = SimpleNamespace(
        scope="nano3-protected-coexistence",
        qualification=safety_qualification,
        record_sha256="6" * 64,
        safety_public_key_sha256=hashlib.sha256(safety_public_key).hexdigest(),
    )
    safety_fact = {
        "authorization_class": "nano3-protected-coexistence",
        "synthetic_test_fact": "verified-without-device-contact",
    }
    monkeypatch.setattr(
        release,
        "_verify_nano3_safety_bundle",
        lambda **_kwargs: (safety_fact, safety_verification, safety_public_key),
    )
    monkeypatch.setattr(
        release,
        "_protected_runtime_fact",
        lambda **_kwargs: {
            "profile_revision": "synthetic-protected-runtime-r1",
            "image_sha256": "7" * 64,
        },
    )
    capacity = 0x10000
    donor = bytearray(b"\xff" * capacity)
    donor[0x0000:0x1000] = b"B" * 0x1000
    donor[0x2000:0x4000] = b"R" * 0x2000
    donor_path = tmp_path / "factory-master.img"
    donor_path.write_bytes(donor)

    profile = K230ReleaseProfile(
        model="tiny",
        display_name="Synthetic K230",
        model_profile_revision="tiny-release-r1",
        fingerprint_profile_revision="tiny-fingerprint-r1",
        donor_revision="tiny-factory-r1",
        donor_sha256=hashlib.sha256(donor).hexdigest(),
        donor_description="synthetic factory donor",
        capacity=capacity,
        block_size=0x100,
        erase_size=0x100,
        data_offset=0x8000,
        data_size=0x8000,
        slots=(
            K230ReleaseSlot("boot_1", "boot", 0x0000, 0x1000, 0),
            K230ReleaseSlot("rootfs_1", "rootfs", 0x2000, 0x2000, 0x100),
        ),
    )
    monkeypatch.setitem(release.K230_RELEASE_PROFILES, "tiny", profile)

    image = build_kdimg(
        [
            KdimgPartSpec("boot_1", b"B" * 0x1000, 0x0000, 0x1000),
            KdimgPartSpec(
                "rootfs_1",
                b"D" * 0x1800,
                0x2000,
                0x2000,
                erase_size=0x100,
            ),
        ],
        image_info="DCENT tiny release",
        chip_info="k230",
        board_info="DCENT_OS tiny",
    )
    image_path = tmp_path / "DCENT_TINY.kdimg"
    image_path.write_bytes(image.data)
    image_sha256 = hashlib.sha256(image.data).hexdigest()
    monkeypatch.setitem(
        release._NANO3_PROTECTED_RUNTIME_PROFILES,
        image_sha256,
        {
            "stock_btcminer_sha256": "9" * 64,
            "stock_btcminer_process_owner": "root",
            "kernel_release": "5.10.4-test",
            "rootfs_slot": "rootfs_1",
        },
    )

    rollback = build_kdimg(
        [
            KdimgPartSpec("boot_1", b"B" * 0x1000, 0x0000, 0x1000),
            KdimgPartSpec(
                "rootfs_1",
                b"R" * 0x2000,
                0x2000,
                0x2000,
                erase_size=0x100,
            ),
        ],
        image_info="factory restore",
        chip_info="k230",
        board_info="stock tiny",
    )
    rollback_path = tmp_path / "STOCK_TINY_RESTORE.kdimg"
    rollback_path.write_bytes(rollback.data)

    evidence_path = tmp_path / "bench-proof.txt"
    evidence_path.write_text("bounded external observation\n", encoding="ascii")
    manifest_bytes = build_k230_release_manifest(
        image_path=image_path,
        donor_path=donor_path,
        rollback_path=rollback_path,
        model="tiny",
        expected_mutation_slots=("rootfs_1",),
        build_provenance=TEST_BUILD_PROVENANCE,
        release_generation=7,
        release_phase=release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT,
        proof_level=release.K230_FIRST_DEPLOYMENT_PROOF_LEVEL,
        rollback_proof_level="bench-factory-restore-boot-observed",
        proof_evidence_paths=(evidence_path,),
        rollback_evidence_paths=(evidence_path,),
    )
    manifest_path = release.default_k230_release_manifest_path(image_path)
    manifest_path.write_bytes(manifest_bytes)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    monkeypatch.setattr(release, "K230_RELEASE_PUBLIC_KEY_HEX", public_key.hex())
    signature_path = release.default_k230_release_signature_path(manifest_path)
    signature_path.write_bytes(private_key.sign(manifest_bytes))

    return {
        "profile": profile,
        "image": image_path,
        "donor": donor_path,
        "rollback": rollback_path,
        "manifest": manifest_path,
        "signature": signature_path,
        "private_key": private_key,
        "safety_private_key": safety_private_key,
        "safety_public_key": safety_public_key,
        "safety_key_id": safety_key_id,
        "safety_verification": safety_verification,
    }


def _resign(bundle: dict, mutate) -> None:
    manifest = json.loads(bundle["manifest"].read_text(encoding="ascii"))
    mutate(manifest)
    raw = canonical_k230_release_manifest_bytes(manifest)
    bundle["manifest"].write_bytes(raw)
    bundle["signature"].write_bytes(bundle["private_key"].sign(raw))


def test_build_is_deterministic_and_binds_required_release_facts(release_bundle):
    first = release_bundle["manifest"].read_bytes()
    second = build_k230_release_manifest(
        image_path=release_bundle["image"],
        donor_path=release_bundle["donor"],
        rollback_path=release_bundle["rollback"],
        model="tiny",
        expected_mutation_slots=("rootfs_1",),
        build_provenance=TEST_BUILD_PROVENANCE,
        release_generation=7,
        release_phase=release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT,
        proof_level=release.K230_FIRST_DEPLOYMENT_PROOF_LEVEL,
        rollback_proof_level="bench-factory-restore-boot-observed",
        proof_evidence_paths=(release_bundle["manifest"].parent / "bench-proof.txt",),
        rollback_evidence_paths=(release_bundle["manifest"].parent / "bench-proof.txt",),
    )
    assert first == second
    manifest = json.loads(first)
    assert manifest["target"]["model_profile_revision"] == "tiny-release-r1"
    assert manifest["target"]["installer_fingerprint_profile_revision"] == (
        "tiny-fingerprint-r1"
    )
    assert manifest["schema"] == "dcent.k230.release-manifest.v5"
    assert manifest["build_provenance"]["source"] == {
        "revision": "1" * 40,
        "clean_tree": True,
    }
    assert manifest["build_provenance"]["builder"]["sha256"] == "2" * 64
    assert manifest["build_provenance"]["image_tool"]["sha256"] == "3" * 64
    assert manifest["build_provenance"]["container"]["digest"] == (
        f"sha256:{'4' * 64}"
    )
    assert manifest["generation"] == {
        "release": 7,
        "ordering_scope": "tiny/tiny-release-r1",
        "semantics": release.K230_GENERATION_SEMANTICS,
        "device_counter_backend": "none",
        "device_counter_enforced": False,
        "anti_rollback_authorized": False,
        "downgrade_policy": release.K230_GENERATION_DOWNGRADE_POLICY,
    }
    assert manifest["donor"]["sha256"] == release_bundle["profile"].donor_sha256
    assert manifest["donor"]["bytes_embedded"] is False
    assert manifest["geometry"]["capacity_bytes"] == 0x10000
    assert manifest["persistent_data"]["policy"] == (
        release.K230_PRESERVE_DATA_POLICY
    )
    assert manifest["execution"] == {
        "profile": "k230-erase-set-then-write-set-r1",
        "model": "tiny",
        "destructive_order": "all-selected-erases-before-all-selected-writes",
        "write_order": ["boot_1", "rootfs_1"],
        "readback": {
            "required": False,
            "comparison": "none",
            "maximum_request_bytes": None,
        },
        "active_slot_disturbance_gate": None,
        "selector_commit": "none",
        "automatic_fallback_proven": False,
        "live_power_loss_atomicity_proven": False,
    }
    assert manifest["mutation_slots"] == ["rootfs_1"]
    assert manifest["writes"][0]["source"] == "pinned-donor-identical"
    assert manifest["writes"][1]["source"] == "dcent-mutation"
    assert manifest["rollback"]["verified_donor_exact_slots"] == ["rootfs_1"]
    assert manifest["release_phase"] == release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT
    assert manifest["proof"]["level"] == release.K230_FIRST_DEPLOYMENT_PROOF_LEVEL
    assert manifest["proof"]["typed_live_proof"] is None
    assert manifest["release_signature"]["required"] is True


def test_valid_signed_bundle_verifies_offline(release_bundle):
    result = verify_k230_release_bundle(
        image_path=release_bundle["image"],
        model="tiny",
        erase_data=False,
    )
    assert result.signature_verified is True
    assert result.authorizes_device_contact is True
    assert result.device_contact == "none"
    assert result.mutation_slots == ("rootfs_1",)
    assert result.donor_revision == "tiny-factory-r1"
    assert result.release_generation == 7
    assert result.persistent_data_policy == release.K230_PRESERVE_DATA_POLICY
    assert result.execution_profile == "k230-erase-set-then-write-set-r1"
    assert result.rollback_path == release_bundle["rollback"].resolve()
    assert result.rollback_size_bytes == release_bundle["rollback"].stat().st_size


def test_production_promotion_binds_and_reverifies_typed_live_proof(
    release_bundle, monkeypatch
):
    real_live_proof_fact = release._protected_live_proof_fact
    observed_live_facts = []

    def capture_live_proof_fact(**kwargs):
        fact = real_live_proof_fact(**kwargs)
        if observed_live_facts and fact != observed_live_facts[0]:
            raise AssertionError((observed_live_facts[0], fact))
        observed_live_facts.append(fact)
        return fact

    monkeypatch.setattr(release, "_protected_live_proof_fact", capture_live_proof_fact)
    profile = release_bundle["profile"]
    nano3_profile = K230ReleaseProfile(
        model="nano3",
        display_name=profile.display_name,
        model_profile_revision=profile.model_profile_revision,
        fingerprint_profile_revision=profile.fingerprint_profile_revision,
        donor_revision=profile.donor_revision,
        donor_sha256=profile.donor_sha256,
        donor_description=profile.donor_description,
        capacity=profile.capacity,
        block_size=profile.block_size,
        erase_size=profile.erase_size,
        data_offset=profile.data_offset,
        data_size=profile.data_size,
        slots=profile.slots,
    )
    monkeypatch.setitem(release.K230_RELEASE_PROFILES, "nano3", nano3_profile)
    monkeypatch.delitem(release.K230_FINGERPRINT_PROFILES, "nano3")
    evidence_path = release_bundle["manifest"].parent / "bench-proof.txt"
    candidate_bytes = build_k230_release_manifest(
        image_path=release_bundle["image"],
        donor_path=release_bundle["donor"],
        rollback_path=release_bundle["rollback"],
        model="nano3",
        expected_mutation_slots=("rootfs_1",),
        build_provenance=TEST_BUILD_PROVENANCE,
        release_generation=7,
        release_phase=release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT,
        proof_level=release.K230_FIRST_DEPLOYMENT_PROOF_LEVEL,
        rollback_proof_level="bench-factory-restore-boot-observed",
        proof_evidence_paths=(evidence_path,),
        rollback_evidence_paths=(evidence_path,),
    )
    candidate_path = release_bundle["manifest"].parent / "candidate.release.json"
    candidate_signature_path = candidate_path.with_suffix(".json.sig")
    candidate_path.write_bytes(candidate_bytes)
    candidate_signature_path.write_bytes(
        release_bundle["private_key"].sign(candidate_bytes)
    )
    candidate_sha256 = hashlib.sha256(candidate_bytes).hexdigest()
    image_sha256 = hashlib.sha256(release_bundle["image"].read_bytes()).hexdigest()
    boot_time = 1_999_998_000
    capture_challenge = "a" * 64
    permit = {
        "schema": NANO3_DEPLOYMENT_PERMIT_SCHEMA,
        "permit_id": "nano3-deploy-test-0001",
        "operation_nonce": capture_challenge,
        "authorization_class": "nano3-protected-coexistence",
        "release": {
            "manifest_sha256": candidate_sha256,
            "image_sha256": image_sha256,
            "qualification_record_sha256": "6" * 64,
        },
        "target": {
            "model": "nano3",
            "model_profile_revision": profile.model_profile_revision,
            "hardware_revision": "nano3-test-hw-r1",
            "unit_asset_id": "nano3-unit-test-0001",
        },
        "assets": {
            "fixture_asset_id": "fixture-test-0001",
            "charger_asset_id": "charger-test-0001",
            "cable_asset_id": "cable-test-0001",
        },
        "validity": {
            "issued_at_utc": boot_time - 10,
            "expires_at_utc": boot_time + 600,
        },
        "preflight": {
            "attended": True,
            "exact_assets_confirmed": True,
            "independent_interlock_armed": True,
            "normally_open_deenergized_test_passed": True,
            "edm_healthy": True,
            "e_stop_tested": True,
            "hashing_disabled_at_issue": True,
        },
        "safety_approval": {
            "algorithm": "ed25519",
            "safety_key_id": release_bundle["safety_key_id"],
            "detached": True,
        },
    }
    permit_bytes = canonical_nano3_deployment_permit_bytes(permit)
    permit_path = release_bundle["manifest"].parent / "candidate.permit.json"
    permit_signature_path = permit_path.with_suffix(".json.sig")
    permit_path.write_bytes(permit_bytes)
    permit_signature_path.write_bytes(
        release_bundle["safety_private_key"].sign(permit_bytes)
    )
    permit_sha256 = hashlib.sha256(permit_bytes).hexdigest()

    proof = {
        "schema": NANO3_PROTECTED_COEXISTENCE_PROOF_SCHEMA,
        "proof_id": "nano3-protected-live-proof-test-0001",
        "bindings": {
            "image_sha256": image_sha256,
            "qualification_sha256": "6" * 64,
            "candidate_manifest_sha256": candidate_sha256,
            "candidate_release_generation": 7,
            "candidate_release_phase": release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT,
            "deployment_permit_id": permit["permit_id"],
            "deployment_permit_sha256": permit_sha256,
            "model": "nano3",
            "model_profile_revision": profile.model_profile_revision,
            "hardware_revision": "nano3-test-hw-r1",
            "unit_asset_id": "nano3-unit-test-0001",
            "capture_challenge": capture_challenge,
        },
        "boot": {
            "boot_id": "12345678-1234-5678-9234-567812345678",
            "observed_at_utc": boot_time,
            "kernel_release": "5.10.4-test",
            "rootfs_slot": "rootfs_1",
        },
        "stock_runtime": {
            "observed_at_utc": boot_time + 1,
            "btcminer_executable_sha256": "9" * 64,
            "btcminer_process_owner": "root",
            "stock_btcminer_owner_confirmed": True,
            "dcentrald_autostart_disabled": True,
        },
        "mining": {
            "observation_started_at_utc": boot_time + 2,
            "observation_ended_at_utc": boot_time + 1_802,
            "payout_address_valid": True,
            "accepted_shares_start": 10,
            "accepted_shares_end": 13,
            "rejected_shares": 0,
            "hardware_errors": 0,
            "hashrate_hs": 2_000_000_000_000,
        },
        "management": {
            "observed_at_utc": boot_time + 1_803,
            "ssh_responsive_after_hashing": True,
            "fan_rpm": 2_200,
            "inlet_temperature_millic": 70_000,
            "outlet_temperature_millic": 85_000,
        },
        "evidence": [],
    }
    evidence_observations = {
        "boot-identity": {
            "bindings": dict(proof["bindings"]),
            "boot": dict(proof["boot"]),
        },
        "mining-share-window": {
            key: value
            for key, value in proof["mining"].items()
            if key != "payout_address_valid"
        },
        "payout-address-validation": {"payout_address_valid": True},
        "post-hash-ssh-management": {
            "observed_at_utc": proof["management"]["observed_at_utc"],
            "ssh_responsive_after_hashing": True,
        },
        "stock-btcminer-runtime": dict(proof["stock_runtime"]),
        "thermal-fan-snapshot": {
            key: proof["management"][key]
            for key in (
                "fan_rpm",
                "inlet_temperature_millic",
                "observed_at_utc",
                "outlet_temperature_millic",
            )
        },
    }
    for evidence_type in sorted(NANO3_PROTECTED_PROOF_EVIDENCE_TYPES):
        evidence_id = f"nano3-{evidence_type}-test-0001"
        filename = f"{evidence_type}.evidence.json"
        content = canonical_nano3_protected_evidence_bytes(
            {
                "schema": NANO3_PROTECTED_EVIDENCE_SCHEMA,
                "evidence_type": evidence_type,
                "evidence_id": evidence_id,
                "capture_challenge": capture_challenge,
                "boot_id": proof["boot"]["boot_id"],
                "observation": evidence_observations[evidence_type],
            }
        )
        (release_bundle["manifest"].parent / filename).write_bytes(content)
        proof["evidence"].append(
            {
                "evidence_type": evidence_type,
                "evidence_id": evidence_id,
                "filename": filename,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }
        )
    live_proof_bytes = canonical_nano3_protected_coexistence_proof_bytes(proof)
    live_proof_path = release_bundle["manifest"].parent / "nano3-live-proof.json"
    live_proof_signature_path = live_proof_path.with_suffix(".json.sig")
    live_proof_path.write_bytes(live_proof_bytes)
    live_proof_signature_path.write_bytes(
        release_bundle["safety_private_key"].sign(live_proof_bytes)
    )

    manifest_bytes = build_k230_release_manifest(
        image_path=release_bundle["image"],
        donor_path=release_bundle["donor"],
        rollback_path=release_bundle["rollback"],
        model="nano3",
        expected_mutation_slots=("rootfs_1",),
        build_provenance=TEST_BUILD_PROVENANCE,
        release_generation=8,
        release_phase=release.K230_RELEASE_PHASE_PRODUCTION,
        protected_live_proof_path=live_proof_path,
        protected_live_proof_signature_path=live_proof_signature_path,
        protected_live_proof_evidence_root=live_proof_path.parent,
        predecessor_manifest_path=candidate_path,
        predecessor_signature_path=candidate_signature_path,
        predecessor_deployment_permit_path=permit_path,
        predecessor_deployment_permit_signature_path=permit_signature_path,
        proof_level="bench-stock-hashing-observed",
        rollback_proof_level="bench-factory-restore-boot-observed",
        rollback_evidence_paths=(evidence_path,),
        verification_time_utc=2_000_000_000,
    )
    production_manifest_path = (
        release_bundle["manifest"].parent / "production.release.json"
    )
    production_signature_path = production_manifest_path.with_suffix(".json.sig")
    production_manifest_path.write_bytes(manifest_bytes)
    production_signature_path.write_bytes(
        release_bundle["private_key"].sign(manifest_bytes)
    )

    result = verify_k230_release_bundle(
        image_path=release_bundle["image"],
        model="nano3",
        erase_data=False,
        manifest_path=production_manifest_path,
        signature_path=production_signature_path,
        protected_live_proof_evidence_root=live_proof_path.parent,
        verification_time_utc=2_000_000_000,
    )

    assert result.release_phase == release.K230_RELEASE_PHASE_PRODUCTION
    assert result.live_proof_id == live_proof_path.name
    assert result.live_proof_sha256 == hashlib.sha256(live_proof_bytes).hexdigest()
    assert result.live_proof_signature_sha256 == hashlib.sha256(
        live_proof_signature_path.read_bytes()
    ).hexdigest()
    assert result.live_proof_unit_asset_id == "nano3-unit-test-0001"
    assert result.promotion_scope == release.K230_PROMOTION_SCOPE_EXACT_UNIT
    assert result.predecessor_manifest_sha256 == candidate_sha256
    assert result.predecessor_deployment_permit_sha256 == permit_sha256
    assert result.promotion_operation_nonce == capture_challenge
    assert result.authorizes_device_contact is False
    assert len(observed_live_facts) == 2

    mining_evidence_path = (
        live_proof_path.parent / "mining-share-window.evidence.json"
    )
    original_mining_evidence = mining_evidence_path.read_bytes()
    tampered_mining_evidence = bytearray(original_mining_evidence)
    tampered_mining_evidence[-2] ^= 1
    mining_evidence_path.write_bytes(tampered_mining_evidence)
    with pytest.raises(K230ReleaseManifestError, match="evidence .* SHA-256 mismatch"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"],
            model="nano3",
            erase_data=False,
            manifest_path=production_manifest_path,
            signature_path=production_signature_path,
            protected_live_proof_evidence_root=live_proof_path.parent,
            verification_time_utc=2_000_000_000,
        )
    mining_evidence_path.write_bytes(original_mining_evidence)

    original_permit_signature = permit_signature_path.read_bytes()
    tampered_permit_signature = bytearray(original_permit_signature)
    tampered_permit_signature[0] ^= 1
    permit_signature_path.write_bytes(tampered_permit_signature)
    with pytest.raises(
        K230ReleaseManifestError,
        match="predecessor deployment permit rejected:.*signature is invalid",
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"],
            model="nano3",
            erase_data=False,
            manifest_path=production_manifest_path,
            signature_path=production_signature_path,
            protected_live_proof_evidence_root=live_proof_path.parent,
            verification_time_utc=2_000_000_000,
        )
    permit_signature_path.write_bytes(original_permit_signature)

    tampered_manifest = json.loads(manifest_bytes)
    tampered_manifest["promotion"]["deployment_permit"]["unit_asset_id"] = (
        "nano3-unit-test-9999"
    )
    tampered_manifest_bytes = release.canonical_k230_release_manifest_bytes(
        tampered_manifest
    )
    production_manifest_path.write_bytes(tampered_manifest_bytes)
    production_signature_path.write_bytes(
        release_bundle["private_key"].sign(tampered_manifest_bytes)
    )
    with pytest.raises(
        K230ReleaseManifestError,
        match="signed production promotion does not match",
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"],
            model="nano3",
            erase_data=False,
            manifest_path=production_manifest_path,
            signature_path=production_signature_path,
            protected_live_proof_evidence_root=live_proof_path.parent,
            verification_time_utc=2_000_000_000,
        )
    production_manifest_path.write_bytes(manifest_bytes)
    production_signature_path.write_bytes(
        release_bundle["private_key"].sign(manifest_bytes)
    )

    original_live_signature = live_proof_signature_path.read_bytes()
    tampered_live_signature = bytearray(original_live_signature)
    tampered_live_signature[0] ^= 1
    live_proof_signature_path.write_bytes(tampered_live_signature)
    with pytest.raises(K230ReleaseManifestError, match="safety signature is invalid"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"],
            model="nano3",
            erase_data=False,
            manifest_path=production_manifest_path,
            signature_path=production_signature_path,
            protected_live_proof_evidence_root=live_proof_path.parent,
            verification_time_utc=2_000_000_000,
        )
    live_proof_signature_path.write_bytes(original_live_signature)

    original_candidate_signature = candidate_signature_path.read_bytes()
    tampered_candidate_signature = bytearray(original_candidate_signature)
    tampered_candidate_signature[0] ^= 1
    candidate_signature_path.write_bytes(tampered_candidate_signature)
    with pytest.raises(K230ReleaseManifestError, match="release signature INVALID"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"],
            model="nano3",
            erase_data=False,
            manifest_path=production_manifest_path,
            signature_path=production_signature_path,
            protected_live_proof_evidence_root=live_proof_path.parent,
            verification_time_utc=2_000_000_000,
        )


def test_first_deployment_cannot_claim_live_proof(release_bundle):
    evidence_path = release_bundle["manifest"].parent / "bench-proof.txt"
    with pytest.raises(K230ReleaseManifestError, match="cannot claim a live proof"):
        build_k230_release_manifest(
            image_path=release_bundle["image"],
            donor_path=release_bundle["donor"],
            rollback_path=release_bundle["rollback"],
            model="tiny",
            expected_mutation_slots=("rootfs_1",),
            build_provenance=TEST_BUILD_PROVENANCE,
            release_generation=7,
            release_phase=release.K230_RELEASE_PHASE_FIRST_DEPLOYMENT,
            protected_live_proof_path=evidence_path,
            proof_level=release.K230_FIRST_DEPLOYMENT_PROOF_LEVEL,
            rollback_proof_level="bench-factory-restore-boot-observed",
            proof_evidence_paths=(evidence_path,),
            rollback_evidence_paths=(evidence_path,),
        )


def test_unsigned_manifest_is_explicitly_non_release(release_bundle):
    release_bundle["signature"].unlink()
    with pytest.raises(K230ReleaseManifestError, match="signature is required"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_bad_signature_is_rejected(release_bundle):
    signature = bytearray(release_bundle["signature"].read_bytes())
    signature[0] ^= 1
    release_bundle["signature"].write_bytes(signature)
    with pytest.raises(K230ReleaseManifestError, match="signature INVALID"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_image_tamper_is_rejected_even_with_original_signature(release_bundle):
    data = bytearray(release_bundle["image"].read_bytes())
    data[-1] ^= 1
    release_bundle["image"].write_bytes(data)
    with pytest.raises(K230ReleaseManifestError, match="invalid KDIMG|identity"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_model_profile_tamper_is_rejected(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["target"].__setitem__("model", "nano3"),
    )
    with pytest.raises(K230ReleaseManifestError, match="model/profile"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_v1_manifest_is_loudly_refused(release_bundle):
    def downgrade_to_v1(manifest):
        manifest["schema"] = "dcent.k230.release-manifest.v1"
        manifest.pop("build_provenance")
        manifest.pop("generation")

    _resign(
        release_bundle,
        downgrade_to_v1,
    )
    with pytest.raises(
        K230ReleaseManifestError, match="unsupported.*v1.*regenerate and re-sign"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_unsigned_v1_review_manifest_is_loudly_refused_before_signature(
    release_bundle,
):
    manifest = json.loads(release_bundle["manifest"].read_text(encoding="ascii"))
    manifest["schema"] = "dcent.k230.release-manifest.v1"
    manifest.pop("build_provenance")
    manifest.pop("generation")
    release_bundle["manifest"].write_bytes(
        canonical_k230_release_manifest_bytes(manifest)
    )
    release_bundle["signature"].unlink()

    with pytest.raises(
        K230ReleaseManifestError, match="unsupported.*v1.*regenerate and re-sign"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_signed_v2_manifest_without_executor_binding_is_loudly_refused(
    release_bundle,
):
    def downgrade_to_v2(manifest):
        manifest["schema"] = "dcent.k230.release-manifest.v2"
        manifest.pop("execution")

    _resign(release_bundle, downgrade_to_v2)
    with pytest.raises(
        K230ReleaseManifestError, match="unsupported.*v2.*regenerate and re-sign"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_unsigned_v2_review_manifest_is_refused_before_signature(release_bundle):
    manifest = json.loads(release_bundle["manifest"].read_text(encoding="ascii"))
    manifest["schema"] = "dcent.k230.release-manifest.v2"
    manifest.pop("execution")
    release_bundle["manifest"].write_bytes(
        canonical_k230_release_manifest_bytes(manifest)
    )
    release_bundle["signature"].unlink()

    with pytest.raises(
        K230ReleaseManifestError, match="unsupported.*v2.*regenerate and re-sign"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_unsigned_v3_review_manifest_is_refused_before_signature(release_bundle):
    manifest = json.loads(release_bundle["manifest"].read_text(encoding="ascii"))
    manifest["schema"] = "dcent.k230.release-manifest.v3"
    manifest.pop("production_safety")
    release_bundle["manifest"].write_bytes(
        canonical_k230_release_manifest_bytes(manifest)
    )
    release_bundle["signature"].unlink()

    with pytest.raises(
        K230ReleaseManifestError, match="unsupported.*v3.*regenerate and re-sign"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_v5_requires_separate_safety_inputs(release_bundle, monkeypatch):
    monkeypatch.setattr(
        release,
        "_verify_nano3_safety_bundle",
        _REAL_VERIFY_NANO3_SAFETY_BUNDLE,
    )
    with pytest.raises(
        K230ReleaseManifestError, match="requires --k230-safety-qualification"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_rogue_release_key_environment_override_is_rejected(
    release_bundle, monkeypatch
):
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "00" * 32)
    with pytest.raises(
        K230ReleaseManifestError, match="cannot replace the pinned K230 release key"
    ):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_production_safety_tamper_is_rejected(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["production_safety"].__setitem__(
            "authorization_class", "nano3-native-production"
        ),
    )
    with pytest.raises(K230ReleaseManifestError, match="production_safety fact"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_release_proof_evidence_is_rehashed(release_bundle):
    evidence = release_bundle["manifest"].parent / "bench-proof.txt"
    evidence.write_text("tampered after manifest signing\n", encoding="ascii")
    with pytest.raises(K230ReleaseManifestError, match="evidence file identity mismatch"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_native_scope_remains_closed_without_runtime_attestation():
    with pytest.raises(K230ReleaseManifestError, match="runtime qualification/latch"):
        _REAL_VERIFY_NANO3_SAFETY_BUNDLE(
            model="nano3",
            model_profile_revision="nano3-kdimg-release-r1-recovery-master",
            qualification_path="unused",
            qualification_signature_path="unused",
            safety_public_key_path="unused",
            safety_evidence_root="unused",
            authorization_class="nano3-native-production",
            verification_time_utc=1,
        )


def test_production_release_authority_is_intentionally_unprovisioned():
    with pytest.raises(K230ReleaseManifestError, match="release authority is not provisioned"):
        release._pinned_k230_release_public_key()


def test_safety_authority_is_independently_pinned_and_unprovisioned(
    tmp_path: Path,
):
    record = tmp_path / "qualification.json"
    signature = tmp_path / "qualification.sig"
    public_key = tmp_path / "safety.pub"
    record.write_bytes(b"{}\n")
    signature.write_bytes(b"S" * 64)
    public_key.write_text(bytes(range(32)).hex(), encoding="ascii")
    with pytest.raises(K230ReleaseManifestError, match="safety authority is not provisioned"):
        _REAL_VERIFY_NANO3_SAFETY_BUNDLE(
            model="nano3",
            model_profile_revision="nano3-kdimg-release-r1-recovery-master",
            qualification_path=record,
            qualification_signature_path=signature,
            safety_public_key_path=public_key,
            safety_evidence_root=tmp_path,
            authorization_class="nano3-protected-coexistence",
            verification_time_utc=1,
        )


def test_protected_runtime_allowlist_is_exact_and_rootfs_only():
    image_sha256, profile = next(iter(release._NANO3_PROTECTED_RUNTIME_PROFILES.items()))
    image = SimpleNamespace(
        image_info=profile["image_info"],
        board_info=profile["board_info"],
        partitions=(SimpleNamespace(name="rootfs_1"), SimpleNamespace(name="rootfs_2")),
    )
    writes = []
    for name in ("rootfs_1", "rootfs_2"):
        writes.append(
            {
                "name": name,
                "content_size": profile["writes"][name]["content_size"],
                "payload_sha256": profile["writes"][name]["payload_sha256"],
                "padded_write_sha256": profile["writes"][name]["padded_write_sha256"],
                "source": "dcent-mutation",
            }
        )
    fact = release._protected_runtime_fact(
        image_sha256=image_sha256,
        image=image,
        writes=writes,
        source_revision=profile["source_revision"],
    )
    assert fact["write_set"] == ["rootfs_1", "rootfs_2"]
    assert fact["required_stock_owner"] == "btcminer"
    assert fact["dcentrald_autostart_authorized"] is False
    assert fact["native_energization_authorized"] is False

    writes[0]["padded_write_sha256"] = "0" * 64
    with pytest.raises(K230ReleaseManifestError, match="differs from the reviewed runtime"):
        release._protected_runtime_fact(
            image_sha256=image_sha256,
            image=image,
            writes=writes,
            source_revision=profile["source_revision"],
        )


def test_resigned_execution_contract_tamper_is_rejected(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["execution"].__setitem__(
            "destructive_order", "all-selected-erases-before-all-selected-writes"
        ),
    )
    # The fixture already uses this generic order, so tamper the signed
    # read-back claim as well to ensure the exact current executor fact wins.
    _resign(
        release_bundle,
        lambda manifest: manifest["execution"]["readback"].__setitem__(
            "required", True
        ),
    )
    with pytest.raises(K230ReleaseManifestError, match="execution profile"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_dirty_tree_provenance_is_not_production_authorization(
    release_bundle,
):
    _resign(
        release_bundle,
        lambda manifest: manifest["build_provenance"]["source"].__setitem__(
            "clean_tree", False
        ),
    )
    with pytest.raises(K230ReleaseManifestError, match="dirty source tree"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_generation_cannot_claim_device_counter_enforcement(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["generation"].__setitem__(
            "device_counter_enforced", True
        ),
    )
    with pytest.raises(K230ReleaseManifestError, match="generation/counter"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_builder_rejects_mutable_or_malformed_build_provenance(release_bundle):
    mutable = K230BuildProvenance(
        source_revision="1" * 40,
        clean_tree=True,
        builder_id="builder.sh",
        builder_sha256="2" * 64,
        image_tool_id="k230_image_build.py",
        image_tool_sha256="3" * 64,
        container_image="dcent/k230-sdk:latest",
        container_digest=f"sha256:{'4' * 64}",
    )
    with pytest.raises(K230ReleaseManifestError, match="mutable :latest"):
        build_k230_release_manifest(
            image_path=release_bundle["image"],
            donor_path=release_bundle["donor"],
            rollback_path=release_bundle["rollback"],
            model="tiny",
            expected_mutation_slots=("rootfs_1",),
            build_provenance=mutable,
            release_generation=7,
        )


def test_resigned_donor_tamper_is_rejected(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["donor"].__setitem__("sha256", "0" * 64),
    )
    with pytest.raises(K230ReleaseManifestError, match="donor identity"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_resigned_slot_geometry_tamper_is_rejected(release_bundle):
    _resign(
        release_bundle,
        lambda manifest: manifest["writes"][1].__setitem__("offset", 0x3000),
    )
    with pytest.raises(K230ReleaseManifestError, match="write facts"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_data_erase_request_is_never_release_authorized(release_bundle):
    with pytest.raises(K230ReleaseManifestError, match="preserve-data policy"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=True
        )


def test_rollback_tamper_is_rejected(release_bundle):
    data = bytearray(release_bundle["rollback"].read_bytes())
    data[-1] ^= 1
    release_bundle["rollback"].write_bytes(data)
    with pytest.raises(K230ReleaseManifestError, match="invalid KDIMG|identity"):
        verify_k230_release_bundle(
            image_path=release_bundle["image"], model="tiny", erase_data=False
        )


def test_builder_rejects_wrong_donor_and_unexpected_mutation(release_bundle):
    donor = bytearray(release_bundle["donor"].read_bytes())
    donor[-1] ^= 1
    release_bundle["donor"].write_bytes(donor)
    with pytest.raises(K230ReleaseManifestError, match="donor mismatch"):
        build_k230_release_manifest(
            image_path=release_bundle["image"],
            donor_path=release_bundle["donor"],
            rollback_path=release_bundle["rollback"],
            model="tiny",
            expected_mutation_slots=("rootfs_1",),
            build_provenance=TEST_BUILD_PROVENANCE,
            release_generation=7,
        )

    release_bundle["donor"].write_bytes(donor[:-1] + bytes([donor[-1] ^ 1]))
    with pytest.raises(K230ReleaseManifestError, match="release intent"):
        build_k230_release_manifest(
            image_path=release_bundle["image"],
            donor_path=release_bundle["donor"],
            rollback_path=release_bundle["rollback"],
            model="tiny",
            expected_mutation_slots=("boot_1",),
            build_provenance=TEST_BUILD_PROVENANCE,
            release_generation=7,
        )


def test_cli_refuses_missing_signed_sidecar_before_usb(tmp_path, capsys, monkeypatch):
    image_path = tmp_path / "unsigned-nano3.kdimg"
    image_path.write_bytes(
        build_kdimg(
            [KdimgPartSpec("uboot_1", b"U", 0x00100000, 0x00100000)],
            chip_info="k230",
        ).data
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_first",
        lambda: (_ for _ in ()).throw(AssertionError("USB must not be opened")),
    )
    args = argparse.Namespace(
        firmware=str(image_path),
        output_format="json",
        yes=True,
        dry_run=False,
        k230="nano3",
        k230_probe_only=False,
        k230_loader=None,
        k230_release_manifest=None,
        k230_release_signature=None,
        k230_rollback_artifact=None,
        erase_data=False,
        no_data_erase=False,
    )
    flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "signed K230 release manifest is required" in row["detail"]
