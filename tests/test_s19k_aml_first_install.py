# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the S19k Pro Amlogic (A113D/AXG) NAND first-install
typed lane: capsule contract, fail-closed inspector verdicts (signature /
checksum / geometry), staged-plan honesty locks, the refuse-by-default
run-dry apply gate, and the geometry convergence pin against the canonical
dcentos contract modules (s19k_am3_install.rs + s19k_nand_env.rs).

Pins the same discipline as ``test_am3_bb_nand_first_install.py`` /
``test_k210_install_executor.py`` plus the S19k-specific invariants: the
mtd5 rootfs-window mechanism with the recovery-flag commit, the 6 MiB
hole (size-sum base refused), the nandrecovery_env sidecar rollback rail,
and CLEAR_FOR_FLASH=false mirrored from the dcentos contract.

Dev signing keys are generated into pytest ``tmp_path`` directories
(Python-created temp dirs; never Git-Bash mktemp) per the workspace DACL.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import re
import runpy
import sys
import tarfile
import zlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import s19k_aml_first_install as sfi
from dcent_toolbox.cli.commands import s19k_aml_first_install as cli


# --- fixture: a signing authority + capsule builder ----------------------------


@pytest.fixture()
def release_key(tmp_path: Path, monkeypatch) -> tuple[Ed25519PrivateKey, Path]:
    key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "release.pub"
    key_file.write_text(
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(key_file))
    # Each test gets a fresh, explicitly test-scoped stage1 review registry.
    # Production code ships with the registry empty.
    monkeypatch.setattr(sfi, "APPROVED_STAGE1_IMPLEMENTATIONS", {})
    monkeypatch.setattr(sfi, "APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS", {})
    monkeypatch.setattr(sfi, "APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS", {})
    return key, key_file


def _manifest(**overrides) -> dict:
    manifest = {
        "schema": sfi.CAPSULE_SCHEMA,
        "package_type": sfi.CAPSULE_PACKAGE_TYPE,
        "version": "v0.1.0-test",
        "board_target": sfi.S19K_AML_TARGET,
        "accepted_source_layouts": [sfi.SOURCE_BRAIINS_AML_S19K],
        "transition_mechanism": sfi.MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT,
        "nand_geometry": sfi.s19k_aml_geometry_pins(),
        "post_install_artifact": "sysupgrade-am3-s19k-20260828.tar",
        "migration_scope": "serial + pool config inventory",
        "checksums": {},
    }
    manifest.update(overrides)
    return manifest


def _tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _signed_capsule(
    path: Path,
    manifest: dict,
    members: dict[str, bytes] | None = None,
    *,
    key: Ed25519PrivateKey,
    hex_sig: bool = False,
    with_sig: bool = True,
    receipt_value: dict[str, object] | None = None,
    receipt_overrides: dict[str, object] | None = None,
    receipt_remove: tuple[str, ...] = (),
) -> bytes:
    members = dict(members or {})
    stage1 = members.get(sfi.STAGE1_MEMBER)
    stage1_authorizer = members.get(sfi.STAGE1_AUTHORIZER_MEMBER)
    rootfs = members.get(sfi.CANONICAL_ROOTFS_MEMBER)
    public_key = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    release_key_id = hashlib.sha256(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()
    release_key_sha256 = hashlib.sha256(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()
    manifest = dict(manifest)
    manifest.setdefault("artifact_class", "production")
    manifest.setdefault(
        "signing_identity",
        {
            "profile": "production-release",
            "key_id": release_key_id,
            "public_key_hex": public_key.hex(),
        },
    )
    if stage1 is not None:
        stage1_sha = hashlib.sha256(stage1).hexdigest()
        audit_sha = "a" * 64
        implementation_id = "pytest-reviewed-stage1-v1"
        sfi.APPROVED_STAGE1_IMPLEMENTATIONS[implementation_id] = (
            stage1_sha,
            len(stage1),
            audit_sha,
        )
        manifest.setdefault(
            "transition_stage1",
            {
                "schema": sfi.STAGE1_PROTOCOL_SCHEMA,
                "member": sfi.STAGE1_MEMBER,
                "sha256": stage1_sha,
                "bytes": len(stage1),
                "implementation_id": implementation_id,
                "audit_receipt_sha256": audit_sha,
            },
        )
    if rootfs is not None:
        image_sha = hashlib.sha256(rootfs).hexdigest()
        receipt = {
            "schema": sfi.PERSISTENT_IMAGE_VERIFICATION_SCHEMA,
            "phase_id": "persistent-image",
            "classification": "verified",
            "installable": True,
            "board": "am3-s19k",
            "image_sha256": image_sha,
            "image_bytes": len(rootfs),
            "package_sha256": "1" * 64,
            "package_bytes": 1234,
            "unsigned_package_sha256": "0" * 64,
            "unsigned_package_bytes": 1200,
            "a_b_unsigned_equality_verified": True,
            "private_key_excluded_from_builds": True,
            "isolated_post_ab_signing_verified": False,
            "post_ab_derivation_and_runtime_metadata_verified": True,
            "isolated_post_ab_signing_nonclaim": (
                sfi.PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM
            ),
            "post_ab_signing_id": "1" * 64,
            "post_ab_signing_receipt_sha256": "2" * 64,
            "host_preflight_id": "3" * 64,
            "host_preflight_receipt_sha256": "4" * 64,
            "host_preflight_component_sha256": "5" * 64,
            "isolated_signer_runtime_id": "6" * 64,
            "isolated_signer_runtime_receipt_sha256": "7" * 64,
            "isolated_signer_private_key_custody_id": "8" * 64,
            "source_commit": "2" * 40,
            "source_date_epoch": 1,
            "release_key_sha256": release_key_sha256,
            "release_key_id": release_key_id,
            "release_manifest_public_key_hex": public_key.hex(),
            "signed_manifest_sha256": "2" * 64,
            "persistent_image_contract_sha256": "3" * 64,
            "native_owner_verification_id": "4" * 64,
            "native_owner_receipt_sha256": "5" * 64,
            "native_owner_artifact_sha256": "6" * 64,
            "native_owner_source_files_sha256": "7" * 64,
            "native_owner_aarch64_compile_contract_bound": True,
            "native_owner_source_artifact_build_binding_verified": True,
            "native_owner_clean_source_commit_bound": True,
            "stock_recovery_verification_id": "8" * 64,
            "stock_recovery_receipt_sha256": "9" * 64,
            "stock_recovery_device_id": "a" * 64,
            "aml_rootfs_geometry": {
                "mtd": "/dev/mtd5",
                "offset_hex": "0x05100000",
                "offset_bytes": 0x05100000,
                "window_hex": "0x02800000",
                "window_bytes": 0x02800000,
                "erase_size_bytes": 131072,
                "erase_count": 320,
            },
            "safeoff_boot_baseline": {
                "platform": "am3-aml-s19k",
                "board_target": "am3-s19k",
                "rail_gpio": 437,
                "safeoff_value": 1,
                "mining_enabled_at_boot": False,
                "board_setup_sha256": "b" * 64,
                "daemon_init_sha256": "c" * 64,
                "mutation_policy_sha256": "d" * 64,
                "embedded_release_key_sha256": "e" * 64,
                "release_image_marker_sha256": "f" * 64,
            },
            "reproducible_builds_verified": True,
            "signed_manifest_verified": True,
            "native_owner_artifact_bound": True,
            "stock_recovery_receipt_bound": True,
            "install_authority_granted": False,
            "mutation_authority_granted": False,
            "nand_write_authorized": False,
            "live_hardware_contacted": False,
            "network_used": False,
        }
        if receipt_value is not None:
            receipt = dict(receipt_value)
        receipt.update(receipt_overrides or {})
        for field_name in receipt_remove:
            receipt.pop(field_name, None)
        receipt.pop("verification_id", None)
        receipt["verification_id"] = hashlib.sha256(
            (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        ).hexdigest()
        receipt_bytes = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "ascii"
        )
        members.setdefault(sfi.PERSISTENT_IMAGE_VERIFICATION_MEMBER, receipt_bytes)
        manifest.setdefault(
            "production_image_attestation",
            {
                "member": sfi.PERSISTENT_IMAGE_VERIFICATION_MEMBER,
                "verification_id": receipt["verification_id"],
                "image_member": sfi.CANONICAL_ROOTFS_MEMBER,
                "image_sha256": image_sha,
                "image_bytes": len(rootfs),
                "release_key_sha256": receipt["release_key_sha256"],
                "release_manifest_public_key_hex": public_key.hex(),
            },
        )
        manifest.setdefault(
            "source_snapshot",
            {
                "schema": "dcentos.s19k-source-snapshot/v1",
                "commit": receipt["source_commit"],
                "tree": "3" * 40,
                "commit_signature_verified": True,
                "clean_worktree_verified": True,
            },
        )
        if stage1_authorizer is not None:
            authorizer_sha = hashlib.sha256(stage1_authorizer).hexdigest()
            authorizer_implementation_id = "pytest-reviewed-stage1-authorizer-v1"
            sfi.APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS[authorizer_implementation_id] = (
                authorizer_sha,
                len(stage1_authorizer),
            )
            manifest.setdefault(
                "transition_stage1_authorizer",
                {
                    "schema": sfi.STAGE1_AUTHORIZER_SCHEMA,
                    "member": sfi.STAGE1_AUTHORIZER_MEMBER,
                    "sha256": authorizer_sha,
                    "bytes": len(stage1_authorizer),
                    "implementation_id": authorizer_implementation_id,
                    "target_kat_verified": True,
                    "source_snapshot_commit": receipt["source_commit"],
                },
            )
    custody_descriptors = {}
    for role, member in sfi.INSTALL_CUSTODY_MEMBERS.items():
        if member in members:
            custody_descriptors[role] = {
                "member": member,
                "sha256": hashlib.sha256(members[member]).hexdigest(),
                "bytes": len(members[member]),
            }
    if len(custody_descriptors) == len(sfi.INSTALL_CUSTODY_MEMBERS):
        approved_custody = tuple(
            (
                str(descriptor["member"]),
                str(descriptor["sha256"]),
                int(descriptor["bytes"]),
            )
            for descriptor in sorted(
                custody_descriptors.values(), key=lambda item: str(item["member"])
            )
        )
        sfi.APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS[
            sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
        ] = approved_custody
        manifest.setdefault(
            "install_custody",
            {
                "schema": sfi.INSTALL_CUSTODY_SCHEMA,
                "implementation_id": sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID,
                "protocol": sfi.INSTALL_CUSTODY_PROTOCOL,
                "mode": sfi.INSTALL_CUSTODY_MODE,
                "daemon_flag": sfi.INSTALL_CUSTODY_DAEMON_FLAG,
                "physical_safeoff_contract": (
                    sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT
                ),
                "reset_contract": sfi.INSTALL_CUSTODY_RESET_CONTRACT,
                "transcript_schema": sfi.INSTALL_CUSTODY_TRANSCRIPT_SCHEMA,
                "terminal_receipt_schema": (
                    sfi.INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA
                ),
                "safeoff_receipt_schema": (
                    sfi.INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA
                ),
                "pending_receipt_schema": (
                    sfi.INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA
                ),
                "target_reference_config_path": (
                    sfi.INSTALL_CUSTODY_TARGET_REFERENCE_CONFIG_PATH
                ),
                "staged_config_basename": sfi.INSTALL_CUSTODY_STAGED_CONFIG_BASENAME,
                "source_layouts": [sfi.SOURCE_BRAIINS_AML_S19K],
                "target_identity_profiles": ["live88_two_bhb56903_slots_2_3"],
                **custody_descriptors,
            },
        )
        counted = [
            {
                "member": member,
                "sha256": hashlib.sha256(members[member]).hexdigest(),
                "bytes": len(members[member]),
            }
            for member in sorted(
                {
                    sfi.CANONICAL_ROOTFS_MEMBER,
                    sfi.STAGE1_MEMBER,
                    sfi.STAGE1_AUTHORIZER_MEMBER,
                    *sfi.INSTALL_CUSTODY_MEMBERS.values(),
                }
            )
        ]
        coexisting = sum(item["bytes"] for item in counted)
        manifest.setdefault(
            "target_staging_budget",
            {
                "schema": sfi.TARGET_STAGING_BUDGET_SCHEMA,
                "rootfs_readback_mode": sfi.TARGET_STAGING_ROOTFS_READBACK_MODE,
                "counted_members": counted,
                "coexisting_capsule_member_bytes": coexisting,
                "per_unit_inputs_budget_bytes": (sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES),
                "working_free_reserve_bytes": (sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES),
                "required_tmp_free_bytes": (
                    coexisting
                    + sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
                    + sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES
                ),
            },
        )
    checksums = dict(manifest.get("checksums") or {})
    for name, data in members.items():
        checksums.setdefault(name, hashlib.sha256(data).hexdigest())
    manifest = {**manifest, "checksums": checksums}
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    files: dict[str, bytes] = {"manifest.json": manifest_bytes, **members}
    if with_sig:
        sig = key.sign(manifest_bytes)
        files["MANIFEST.sig"] = sig.hex().encode() if hex_sig else sig
    raw = _tar(files)
    path.write_bytes(raw)
    return raw


def _transition_members() -> dict[str, bytes]:
    members = {
        "transition/stage1.sh": b"#!/bin/sh\n# on-target mtd5 window transition (test)\n",
        "transition/s19k-stage1-authorizer": (b"ELF-ARMV7-STAGE1-AUTHORIZER-TEST-BYTES"),
        "payload/dcent-rootfs.img": b"S19K-AML-ROOTFS-TEST-BYTES" * 16,
    }
    members.update(
        {
            member: ("fixture-" + role).encode("ascii")
            for role, member in sfi.INSTALL_CUSTODY_MEMBERS.items()
        }
    )
    return members


# --- the typed contract ---------------------------------------------------------


def test_contract_pins_schema_package_type_and_mechanism():
    contract = sfi.s19k_aml_first_install_contract()
    assert contract["schema"] == "dcentos.s19k_aml_first_install.v1"
    assert contract["package_type"] == "s19k_aml_transition"
    assert sfi.MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT in contract["transition_mechanism"]
    # every known source layout is named in the accepted_source_layouts rule
    for layout in sorted(sfi.SOURCE_LAYOUTS):
        assert layout in contract["manifest_fields"]["accepted_source_layouts"]
    # the rollback rail (flag 0x02 -> recover_to_stock) is part of the contract
    assert "recover_to_stock" in contract["rollback_rail"]
    assert "0x02" in contract["rollback_rail"]
    # the geometry authority names the dcentos contract modules
    assert "s19k_am3_install.rs" in contract["geometry_authority"]
    assert "s19k_nand_env.rs" in contract["geometry_authority"]
    # CLEAR_FOR_FLASH is part of the contract text (0.11.0 Wave-2: true)
    assert "CLEAR_FOR_FLASH=true" in contract["clear_for_flash"]
    # the Track-1 share is precedent, never authority
    assert "precedent" in contract["precedent_not_authority"]


def test_geometry_pins_are_internally_consistent():
    geo = sfi.S19K_AML_GEOMETRY
    pins = sfi.s19k_aml_geometry_pins()
    # 6-row /proc/mtd table
    assert len(geo.proc_mtd_names) == 6
    assert len(geo.proc_mtd_sizes) == 6
    # the 6 MiB hole: the size sum is NOT the physical mtd5 base
    size_sum = sum(geo.proc_mtd_sizes[:5])
    assert size_sum == geo.mtd5_size_sum_refused
    assert geo.mtd5_base == size_sum + 0x600000
    # local = global - physical mtd5 base (the trap the pins exist for:
    # U-Boot nandrootfs global 0x0B800000 - 0x06700000 = 0x05100000)
    assert 0x0B800000 - geo.mtd5_base == geo.rootfs_local_offset
    assert geo.recovery_flag_local_offset == geo.recovery_flag_global - geo.mtd5_base
    assert geo.nandrecovery_env_local_offset == geo.nandrecovery_env_global - geo.mtd5_base
    # the rootfs window fits inside mtd5 with eraseblock alignment
    assert geo.rootfs_local_offset + geo.rootfs_window <= geo.mtd5_len
    assert geo.rootfs_window == geo.rootfs_erase_count * geo.eraseblock_size
    # recovery windows are covered by a full mtd5 dump
    assert geo.recovery_flag_local_offset + geo.erase_size <= geo.mtd5_len
    assert geo.nandrecovery_env_local_offset + geo.nandrecovery_env_len <= geo.mtd5_len
    # pin dict shape
    assert pins["mtd5_base_hex"] == "0x06700000"
    assert pins["rootfs_local_offset_hex"] == "0x05100000"
    assert pins["recovery_flag_values"] == {
        "installed": 1,
        "first_boot": 2,
        "successful": 3,
    }


def test_board_target_aliases_canonicalize_and_stock_source_refused():
    assert sfi.canonical_s19k_aml_target("am3-s19kpro") == "am3-s19kpro"
    assert sfi.canonical_s19k_aml_target("am3-s19k") == "am3-s19kpro"
    assert sfi.canonical_s19k_aml_target("am3-aml-s19kpro") == "am3-s19kpro"
    with pytest.raises(ValueError):
        sfi.canonical_s19k_aml_target("amlogic-s21")
    with pytest.raises(ValueError):
        sfi.canonical_s19k_aml_target("am3-s19jpro-aml")
    # Bitmain stock is the Track-2 evidence gap, never an accepted source
    with pytest.raises(ValueError, match="stock"):
        sfi.canonical_s19k_aml_source("stock")
    with pytest.raises(ValueError):
        sfi.canonical_s19k_aml_source("stock-aml-s19k")


# --- offline capsule verifier ----------------------------------------------------


def test_inspect_ready_capsule(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "DCENT_FIRSTINSTALL_AM3_S19kPro_v0.1.0-test.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert not report.failures
    assert report.board_target == sfi.S19K_AML_TARGET
    assert report.signature_state == ("verified against the pinned D-Central release key")
    assert report.geometry_state.startswith("agrees")
    assert report.accepted_source_layouts == (sfi.SOURCE_BRAIINS_AML_S19K,)
    assert report.payload_bytes > sum(len(v) for v in _transition_members().values())
    assert report.persistent_image_state == "verified"
    assert report.stage1_state == "approved"
    assert report.stage1_authorizer_state == "approved"
    assert report.stage1_authorizer_sha256
    assert report.stage1_authorizer_bytes > 0
    assert report.install_custody_state == "verified"
    assert report.install_custody_implementation_id == sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
    assert report.install_custody_protocol == sfi.INSTALL_CUSTODY_PROTOCOL
    assert report.target_staging_budget_state == "verified"
    assert report.target_staging_per_unit_inputs_budget_bytes == 512 * 1024
    assert report.target_staging_working_free_reserve_bytes == 8 * 1024 * 1024
    assert report.target_staging_required_tmp_free_bytes == (
        report.target_staging_coexisting_capsule_member_bytes
        + report.target_staging_per_unit_inputs_budget_bytes
        + report.target_staging_working_free_reserve_bytes
    )
    assert report.rootfs_readback_mode == "streaming_sha256_no_rootfs_copy"
    assert report.persistent_write_authorized is False
    assert report.device_contact == "none"


def test_genuine_dcentos_v4_verifier_result_flows_into_capsule_inspection(
    tmp_path: Path, monkeypatch
):
    root = sfi.find_workspace_root()
    if root is None:
        pytest.skip("workspace root with the dcentos verifier not found")
    fixture_path = (
        root / "projects/dcentos/scripts/test_s19k_persistent_image_verify.py"
    )
    if not fixture_path.is_file():
        pytest.skip("dcentos persistent-image verifier fixture not present")
    spec = importlib.util.spec_from_file_location(
        "dcentos_s19k_persistent_image_v4_fixture", fixture_path
    )
    assert spec is not None and spec.loader is not None
    fixture_module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = fixture_module
    spec.loader.exec_module(fixture_module)

    evidence = tmp_path / "persistent-image-evidence"
    evidence.mkdir()
    fixture = fixture_module.Fixture(evidence)
    receipt = fixture_module.image.verify_evidence(
        evidence,
        expected_release_key_sha256=fixture.expected_key_sha,
    )
    assert receipt["schema"] == sfi.PERSISTENT_IMAGE_VERIFICATION_SCHEMA
    assert set(receipt) == sfi._PERSISTENT_IMAGE_RECEIPT_KEYS

    trusted_key = tmp_path / "release.pem"
    trusted_key.write_bytes(fixture.public_key)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(trusted_key))
    monkeypatch.setattr(sfi, "APPROVED_STAGE1_IMPLEMENTATIONS", {})
    monkeypatch.setattr(sfi, "APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS", {})
    monkeypatch.setattr(sfi, "APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS", {})

    members = _transition_members()
    members[sfi.CANONICAL_ROOTFS_MEMBER] = fixture.root_uimage
    capsule = tmp_path / "genuine-v4-verifier-result.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(
            signing_identity={
                "profile": "production-release",
                "key_id": receipt["release_key_id"],
                "public_key_hex": fixture.raw_public_key_hex,
            }
        ),
        members,
        key=fixture.private_key,
        receipt_value=receipt,
    )

    report = sfi.inspect_s19k_aml_capsule(capsule)

    assert report.verdict == "capsule_ready", report.failures
    assert report.persistent_image_state == "verified"
    assert report.persistent_image_verification_id == receipt["verification_id"]
    assert report.persistent_write_authorized is False


def test_inspect_rejects_stale_v3_persistent_image_receipt(
    tmp_path: Path, release_key
):
    key, _ = release_key
    capsule = tmp_path / "stale-v3-image-receipt.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(),
        _transition_members(),
        key=key,
        receipt_overrides={
            "schema": "dcentos.s19k-persistent-image-verification/v3"
        },
    )

    report = sfi.inspect_s19k_aml_capsule(capsule)

    assert report.verdict == "capsule_production_image_unverified"
    assert report.persistent_image_state == "unverified"
    assert any("S19k v4" in failure for failure in report.failures)


def test_inspect_rejects_missing_v4_persistent_image_field(
    tmp_path: Path, release_key
):
    key, _ = release_key
    capsule = tmp_path / "missing-v4-image-field.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(),
        _transition_members(),
        key=key,
        receipt_remove=("host_preflight_component_sha256",),
    )

    report = sfi.inspect_s19k_aml_capsule(capsule)

    assert report.verdict == "capsule_production_image_unverified"
    assert report.persistent_image_state == "unverified"
    assert any("key set is not exact v4" in failure for failure in report.failures)


@pytest.mark.parametrize(
    ("receipt_overrides", "failure_fragment"),
    (
        (
            {"isolated_post_ab_signing_verified": True},
            "improperly claims isolated post-A/B signing",
        ),
        (
            {"isolated_post_ab_signing_nonclaim": "isolation-proven"},
            "signing-isolation nonclaim is not exact",
        ),
    ),
)
def test_inspect_preserves_v4_signing_isolation_nonclaim(
    tmp_path: Path,
    release_key,
    receipt_overrides: dict[str, object],
    failure_fragment: str,
):
    key, _ = release_key
    capsule = tmp_path / f"bad-isolation-{failure_fragment[:8]}.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(),
        _transition_members(),
        key=key,
        receipt_overrides=receipt_overrides,
    )

    report = sfi.inspect_s19k_aml_capsule(capsule)

    assert report.verdict == "capsule_production_image_unverified"
    assert report.persistent_image_state == "unverified"
    assert any(failure_fragment in failure for failure in report.failures)


def test_inspect_exact_joins_v4_release_key_id(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "mismatched-v4-release-key-id.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(),
        _transition_members(),
        key=key,
        receipt_overrides={"release_key_id": "0" * 64},
    )

    report = sfi.inspect_s19k_aml_capsule(capsule)

    assert report.verdict == "capsule_production_image_unverified"
    assert report.persistent_image_state == "unverified"
    assert any(
        "signing_identity does not exact-join" in failure
        for failure in report.failures
    )


def test_inspect_hex_signature_accepted(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "hexsig.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key, hex_sig=True)
    assert sfi.inspect_s19k_aml_capsule(capsule).verdict == "capsule_ready"


@pytest.mark.parametrize(
    "source_snapshot",
    (
        None,
        {
            "schema": "dcentos.s19k-source-snapshot/v1",
            "commit": "4" * 40,
            "tree": "3" * 40,
            "commit_signature_verified": True,
            "clean_worktree_verified": True,
        },
    ),
)
def test_inspect_production_requires_exact_source_snapshot_join(
    tmp_path: Path, release_key, source_snapshot
):
    key, _ = release_key
    capsule = tmp_path / "source-snapshot-invalid.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(source_snapshot=source_snapshot),
        _transition_members(),
        key=key,
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_production_image_unverified"
    assert report.production_execution_candidate is False
    assert report.source_snapshot_state == "invalid"
    assert any("source_snapshot" in failure for failure in report.failures)


def test_inspect_stage1_authorizer_requires_target_kat(tmp_path: Path, release_key):
    key, _ = release_key
    members = _transition_members()
    authorizer = members[sfi.STAGE1_AUTHORIZER_MEMBER]
    capsule = tmp_path / "authorizer-without-target-kat.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(
            transition_stage1_authorizer={
                "schema": sfi.STAGE1_AUTHORIZER_SCHEMA,
                "member": sfi.STAGE1_AUTHORIZER_MEMBER,
                "sha256": hashlib.sha256(authorizer).hexdigest(),
                "bytes": len(authorizer),
                "implementation_id": "pytest-reviewed-stage1-authorizer-v1",
                "target_kat_verified": False,
                "source_snapshot_commit": "2" * 40,
            }
        ),
        members,
        key=key,
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_stage1_unapproved"
    assert report.stage1_authorizer_state == "unapproved"
    assert any("target_kat_verified" in failure for failure in report.failures)


@pytest.mark.parametrize("field", ("install_custody", "target_staging_budget"))
def test_inspect_requires_exact_custody_and_staging_contract(tmp_path: Path, release_key, field):
    key, _ = release_key
    capsule = tmp_path / f"bad-{field}.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(**{field: {}}),
        _transition_members(),
        key=key,
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert report.production_execution_candidate is False
    assert any(field in failure for failure in report.failures)


def test_production_custody_bundle_requires_reviewed_exact_pins(
    tmp_path: Path, release_key, monkeypatch
):
    key, _ = release_key
    capsule = tmp_path / "custody-unapproved.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    monkeypatch.setattr(sfi, "APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS", {})
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert report.production_execution_candidate is False
    assert any("custody bundle is not in the reviewed allowlist" in item for item in report.failures)


def test_production_custody_bundle_refuses_allowlist_drift(
    tmp_path: Path, release_key, monkeypatch
):
    key, _ = release_key
    capsule = tmp_path / "custody-drifted.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    approved = list(
        sfi.APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS[
            sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
        ]
    )
    member, digest, size = approved[0]
    approved[0] = (member, "0" * 64 if digest != "0" * 64 else "1" * 64, size)
    monkeypatch.setattr(
        sfi,
        "APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS",
        {sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID: tuple(approved)},
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert report.production_execution_candidate is False
    assert any("differs from its reviewed allowlist" in item for item in report.failures)


def test_inspect_missing_capsule(tmp_path: Path):
    report = sfi.inspect_s19k_aml_capsule(tmp_path / "nope.tar.gz")
    assert report.verdict == "capsule_missing"


def test_inspect_unreadable_capsule_absolute_member(tmp_path: Path, release_key):
    key, _ = release_key
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("/etc/passwd")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"root"))
    capsule = tmp_path / "evil.tar.gz"
    capsule.write_bytes(buf.getvalue())
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_inspect_tampered_member_is_checksum_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "tampered.tar.gz"
    members = _transition_members()
    _signed_capsule(capsule, _manifest(), members, key=key)
    # rebuild with the same manifest checksums but altered payload bytes
    manifest = _manifest()
    manifest["checksums"] = {
        name: hashlib.sha256(data).hexdigest() for name, data in members.items()
    }
    tampered = dict(members)
    tampered["payload/dcent-rootfs.img"] = members["payload/dcent-rootfs.img"] + b"X"
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    files = {
        "manifest.json": manifest_bytes,
        **tampered,
        "MANIFEST.sig": key.sign(manifest_bytes),
    }
    capsule.write_bytes(_tar(files))
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_checksum_mismatch"
    assert any("payload/dcent-rootfs.img" in f for f in report.failures)


def test_inspect_bad_signature_is_untrusted(tmp_path: Path, release_key):
    _, _pub = release_key
    other = Ed25519PrivateKey.generate()
    capsule = tmp_path / "wrongkey.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=other)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"


def test_inspect_missing_signature_is_untrusted(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "unsigned.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key, with_sig=False)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"
    assert any("MANIFEST.sig member is missing" in f for f in report.failures)


def test_inspect_self_certifying_key_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "selfcert.tar.gz"
    embedded = Ed25519PrivateKey.generate()
    embedded_hex = (
        embedded.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    _signed_capsule(
        capsule,
        _manifest(release_pubkey=embedded_hex),
        _transition_members(),
        key=key,
    )
    # the capsule signature IS by the trusted dev key, but the embedded
    # pubkey claims a different key -> mismatch refused
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"


def test_inspect_wrong_geometry_is_geometry_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    # the 6 MiB hole trap: mtd5 base computed as the naive size sum
    wrong = sfi.s19k_aml_geometry_pins()
    wrong["mtd5_base_hex"] = "0x06100000"
    capsule = tmp_path / "holesum.tar.gz"
    _signed_capsule(capsule, _manifest(nand_geometry=wrong), _transition_members(), key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_geometry_mismatch"
    assert any("mtd5_base_hex" in f for f in report.failures)


def test_inspect_foreign_proc_mtd_table_is_geometry_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    wrong = sfi.s19k_aml_geometry_pins()
    wrong["proc_mtd_names"] = ["bootloader", "tpl", "system"]
    wrong["proc_mtd_sizes_hex"] = ["0x00200000", "0x00800000", "0x09900000"]
    capsule = tmp_path / "foreign.tar.gz"
    _signed_capsule(capsule, _manifest(nand_geometry=wrong), _transition_members(), key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_geometry_mismatch"
    assert any("proc_mtd_names" in f for f in report.failures)


def test_inspect_missing_geometry_block_is_geometry_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "nogeo.tar.gz"
    _signed_capsule(capsule, _manifest(nand_geometry=None), _transition_members(), key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_geometry_mismatch"


def test_inspect_contract_mismatches(tmp_path: Path, release_key):
    key, _ = release_key
    # wrong board target
    capsule = tmp_path / "wrongboard.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(board_target="am3-s21"),
        _transition_members(),
        key=key,
    )
    assert sfi.inspect_s19k_aml_capsule(capsule).verdict == "capsule_contract_mismatch"
    # wrong mechanism
    capsule = tmp_path / "wrongmech.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(transition_mechanism="nvdata_kernel_window"),
        _transition_members(),
        key=key,
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("transition_mechanism" in f for f in report.failures)
    # unknown source layout
    capsule = tmp_path / "wrongsource.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_layouts=["stock-aml-s19k"]),
        _transition_members(),
        key=key,
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("accepted_source_layouts" in f for f in report.failures)
    # omitted migration scope
    capsule = tmp_path / "nomigration.tar.gz"
    _signed_capsule(capsule, _manifest(migration_scope=""), _transition_members(), key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("migration_scope" in f for f in report.failures)


def test_inspect_requires_stage1_and_payload(tmp_path: Path, release_key):
    key, _ = release_key
    # stage1 missing
    capsule = tmp_path / "nostage1.tar.gz"
    members = {"payload/dcent-rootfs.img": b"A" * 64}
    _signed_capsule(capsule, _manifest(), members, key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any(sfi.STAGE1_MEMBER in f for f in report.failures)
    # no payload member besides stage1
    capsule = tmp_path / "nopayload.tar.gz"
    members = {sfi.STAGE1_MEMBER: b"#!/bin/sh\n"}
    _signed_capsule(capsule, _manifest(), members, key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("payload member" in f for f in report.failures)


def test_inspect_payload_larger_than_rootfs_window_refused(tmp_path: Path, release_key):
    key, _ = release_key
    geo = sfi.S19K_AML_GEOMETRY
    # Only the rootfs is NAND-window bounded. Custody members legitimately
    # make total payload larger than 40 MiB and are governed by /tmp budget.
    members = _transition_members()
    members[sfi.CANONICAL_ROOTFS_MEMBER] = b"A" * (geo.rootfs_window + 1)
    capsule = tmp_path / "toobig.tar.gz"
    _signed_capsule(capsule, _manifest(), members, key=key)
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("rootfs window" in f for f in report.failures)
    assert report.payload_bytes > sum(len(v) for v in members.values())
    assert len(members[sfi.CANONICAL_ROOTFS_MEMBER]) > geo.rootfs_window


def test_inspect_undeclared_and_phantom_members(tmp_path: Path, release_key):
    key, _ = release_key
    members = _transition_members()
    manifest = _manifest()
    manifest["checksums"] = {
        name: hashlib.sha256(data).hexdigest() for name, data in members.items()
    }
    manifest["checksums"]["payload/phantom.img"] = "0" * 64
    capsule = tmp_path / "phantom.tar.gz"
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    capsule.write_bytes(
        _tar(
            {
                "manifest.json": manifest_bytes,
                **members,
                "MANIFEST.sig": key.sign(manifest_bytes),
            }
        )
    )
    report = sfi.inspect_s19k_aml_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("absent from the archive" in f for f in report.failures)


# --- staged plan -----------------------------------------------------------------


def test_plan_without_capsule_names_every_blocker():
    plan = sfi.plan_s19k_aml_first_install(sfi.S19K_AML_TARGET, sfi.SOURCE_BRAIINS_AML_S19K)
    payload = plan.to_dict()
    assert payload["kind"] == "s19k_aml_first_install_plan"
    assert payload["authorizes_execution"] is False
    assert payload["plan_only"] is True
    assert payload["device_contact"] == "none"
    assert payload["proof_scope"] == "local-s19k-aml-first-install-plan-only"
    assert [s["order"] for s in payload["stages"]] == [1, 2, 3, 4, 5, 6]
    assert payload["stages"][0]["name"] == "Track-1 runtime precedent"
    assert payload["stages"][0]["state"] == "satisfied_precedent_not_authority"
    assert payload["stages"][1]["state"].startswith("blocked (capsule_not_published")
    assert payload["stages"][5]["state"] == "refused_clear_for_flash_false"
    assert any("capsule_not_published" in b for b in payload["blockers"])
    assert any("CLEAR_FOR_FLASH" in b for b in payload["blockers"])
    assert "recover_to_stock" in payload["rollback_rail"]


def test_plan_is_deterministic():
    first = sfi.plan_s19k_aml_first_install(
        sfi.S19K_AML_TARGET, sfi.SOURCE_LUXOS_AML_S19K
    ).to_dict()
    second = sfi.plan_s19k_aml_first_install("am3-s19k", sfi.SOURCE_LUXOS_AML_S19K).to_dict()
    assert first == second


def test_plan_with_ready_capsule_satisfies_contract(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    plan = sfi.plan_s19k_aml_first_install(
        sfi.S19K_AML_TARGET,
        sfi.SOURCE_BRAIINS_AML_S19K,
        capsule_path=capsule,
    )
    payload = plan.to_dict()
    assert payload["capsule"]["verdict"] == "capsule_ready"
    assert payload["stages"][1]["state"] == "satisfied"
    assert payload["stages"][4]["state"] == "ready_for_operator"
    # no capsule blocker remains
    assert not any("capsule state is" in b for b in payload["blockers"])


def test_plan_capsule_not_accepting_source_is_a_blocker(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "luxonly.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_layouts=[sfi.SOURCE_LUXOS_AML_S19K]),
        _transition_members(),
        key=key,
    )
    plan = sfi.plan_s19k_aml_first_install(
        sfi.S19K_AML_TARGET,
        sfi.SOURCE_BRAIINS_AML_S19K,
        capsule_path=capsule,
    )
    payload = plan.to_dict()
    assert payload["capsule"]["verdict"] == "capsule_contract_mismatch"
    assert any("capsule state is capsule_contract_mismatch" in b for b in payload["blockers"])


def test_plan_refuses_unknown_target_and_stock_source():
    with pytest.raises(ValueError):
        sfi.plan_s19k_aml_first_install("am3-s21", sfi.SOURCE_BRAIINS_AML_S19K)
    with pytest.raises(ValueError):
        sfi.plan_s19k_aml_first_install(sfi.S19K_AML_TARGET, "stock-aml-s19k")


# --- rollback artifact dir + run-dry apply gate ----------------------------------


def _uboot_env_blob(var: str) -> bytes:
    body = var.encode() + b"\0" + b"\x00" * (65536 - 4 - len(var) - 1)
    return zlib.crc32(body).to_bytes(4, "little") + body


def _artifact_dir(tmp_path: Path) -> Path:
    geo = sfi.S19K_AML_GEOMETRY
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / sfi.NAND_ENV_BACKUP_NAME).write_bytes(_uboot_env_blob("bootdelay=1"))
    (artifacts / sfi.NANDRECOVERY_ENV_SIDECAR_NAME).write_bytes(
        _uboot_env_blob("bootcmd=run recover_to_stock")
    )
    mtd5 = artifacts / sfi.MTD5_BACKUP_NAME
    with mtd5.open("wb") as handle:
        handle.truncate(geo.mtd5_len)
        handle.seek(geo.recovery_flag_local_offset)
        handle.write(bytes([geo.recovery_flag_successful]))
    return artifacts


def _ready_capsule(tmp_path: Path, key: Ed25519PrivateKey) -> Path:
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    return capsule


def test_apply_refuses_by_default_without_authority(tmp_path: Path, release_key):
    # DEFAULT refusal: no authorization object at all; no capsule I/O happens
    report = sfi.apply_s19k_aml_first_install(
        tmp_path / "whatever.tar.gz", tmp_path / "no-artifacts"
    )
    assert report.state == "refused_missing_operator_authority"
    assert report.executed is False
    assert report.device_contact == "none"
    assert report.authorizes_execution is False
    assert any("--authorize-install" in f for f in report.failures)


def _authorization(**kwargs) -> sfi.S19kAmlApplyAuthorization:
    defaults = {
        "authorize_install": True,
        "acknowledge_rollback_rail": True,
        "accept_clear_for_flash": True,
        "confirmation_token": "unused",
    }
    defaults.update(kwargs)
    return sfi.S19kAmlApplyAuthorization(**defaults)


def test_apply_partial_authority_refuses(tmp_path: Path, release_key):
    report = sfi.apply_s19k_aml_first_install(
        tmp_path / "c.tar.gz",
        tmp_path / "a",
        authorization=_authorization(acknowledge_rollback_rail=False),
    )
    assert report.state == "refused_operator_authority_mismatched"
    assert "--acknowledge-rollback-rail" in report.failures[0]


def test_apply_not_ready_capsule_refuses(tmp_path: Path, release_key):
    report = sfi.apply_s19k_aml_first_install(
        tmp_path / "missing.tar.gz",
        _artifact_dir(tmp_path),
        authorization=_authorization(),
    )
    assert report.state == "refused_capsule_not_ready"
    assert report.capsule_verdict == "capsule_missing"


def test_apply_incomplete_artifact_dir_refuses(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = _ready_capsule(tmp_path, key)
    # empty artifact dir
    empty = tmp_path / "empty"
    empty.mkdir()
    report = sfi.apply_s19k_aml_first_install(capsule, empty, authorization=_authorization())
    assert report.state == "refused_backup_artifact_dir"
    assert any(sfi.NANDRECOVERY_ENV_SIDECAR_NAME in f for f in report.failures)
    assert any(sfi.MTD5_BACKUP_NAME in f for f in report.failures)

    # nand_env.bak alone is NOT recoverability-complete (no sidecar)
    partial = tmp_path / "partial"
    partial.mkdir()
    (partial / sfi.NAND_ENV_BACKUP_NAME).write_bytes(_uboot_env_blob("bootdelay=1"))
    report = sfi.apply_s19k_aml_first_install(capsule, partial, authorization=_authorization())
    assert report.state == "refused_backup_artifact_dir"
    assert any("not recoverability-complete" in f for f in report.failures)


def test_apply_bad_env_crc_and_short_mtd5_refuse(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = _ready_capsule(tmp_path, key)
    geo = sfi.S19K_AML_GEOMETRY

    bad_crc = tmp_path / "badcrc"
    bad_crc.mkdir()
    blob = bytearray(_uboot_env_blob("bootdelay=1"))
    blob[0] ^= 0xFF
    (bad_crc / sfi.NAND_ENV_BACKUP_NAME).write_bytes(bytes(blob))
    (bad_crc / sfi.NANDRECOVERY_ENV_SIDECAR_NAME).write_bytes(
        _uboot_env_blob("bootcmd=run recover_to_stock")
    )
    mtd5 = bad_crc / sfi.MTD5_BACKUP_NAME
    with mtd5.open("wb") as handle:
        handle.truncate(geo.mtd5_len)
    report = sfi.apply_s19k_aml_first_install(capsule, bad_crc, authorization=_authorization())
    assert report.state == "refused_backup_artifact_dir"
    assert any("CRC32 mismatch" in f for f in report.failures)

    short = tmp_path / "short"
    short.mkdir()
    (short / sfi.NAND_ENV_BACKUP_NAME).write_bytes(_uboot_env_blob("bootdelay=1"))
    (short / sfi.NANDRECOVERY_ENV_SIDECAR_NAME).write_bytes(
        _uboot_env_blob("bootcmd=run recover_to_stock")
    )
    (short / sfi.MTD5_BACKUP_NAME).write_bytes(b"\x00" * 1024)
    report = sfi.apply_s19k_aml_first_install(capsule, short, authorization=_authorization())
    assert report.state == "refused_backup_artifact_dir"
    assert any("full mtd5 dump" in f for f in report.failures)


def test_apply_wrong_token_refuses(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = _ready_capsule(tmp_path, key)
    artifacts = _artifact_dir(tmp_path)
    report = sfi.apply_s19k_aml_first_install(
        capsule, artifacts, authorization=_authorization(confirmation_token="nope")
    )
    assert report.state == "refused_operator_authority_mismatched"
    assert report.expected_confirmation_token.startswith("S19K-AML-INSTALL:")
    assert report.expected_confirmation_token != "nope"
    # the expected token binds the exact capsule + mtd5 backup
    capsule_report = sfi.inspect_s19k_aml_capsule(capsule)
    mtd5_sha = hashlib.sha256((artifacts / sfi.MTD5_BACKUP_NAME).read_bytes()).hexdigest()
    assert report.expected_confirmation_token == sfi.apply_confirmation_token(
        capsule_report.capsule_sha256, mtd5_sha
    )


def test_apply_full_authority_still_run_dry_clear_for_flash_false(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = _ready_capsule(tmp_path, key)
    artifacts = _artifact_dir(tmp_path)
    capsule_report = sfi.inspect_s19k_aml_capsule(capsule)
    mtd5_sha = hashlib.sha256((artifacts / sfi.MTD5_BACKUP_NAME).read_bytes()).hexdigest()
    token = sfi.apply_confirmation_token(capsule_report.capsule_sha256, mtd5_sha)
    report = sfi.apply_s19k_aml_first_install(
        capsule,
        artifacts,
        authorization=_authorization(confirmation_token=token),
    )
    # FULL authority + verified inputs -> the terminal run-dry refusal
    assert report.state == "refused_clear_for_flash_false"
    assert report.capsule_verdict == "capsule_ready"
    assert report.backup_admit is not None
    assert report.backup_admit["recovery_flag_byte_observed"] == 0x03
    assert report.clear_for_flash is True
    assert report.executed is False
    assert report.persistent_write_authorized is False
    assert report.device_contact == "none"
    assert len(report.planned_execution) == 6
    assert report.planned_execution[3]["action"].startswith("COMMIT")
    assert any("ROLLBACK RAIL" in step["action"] for step in report.planned_execution)
    assert any("CLEAR_FOR_FLASH" in f for f in report.failures)


def test_apply_token_binds_capsule_bytes_not_just_name(tmp_path: Path, release_key):
    key, _ = release_key
    artifacts = _artifact_dir(tmp_path)
    capsule_a = _ready_capsule(tmp_path, key)
    # second capsule: same shape, different version -> different sha
    capsule_b = tmp_path / "capsule-b.tar.gz"
    _signed_capsule(capsule_b, _manifest(version="v0.2.0-test"), _transition_members(), key=key)
    report_a = sfi.inspect_s19k_aml_capsule(capsule_a)
    mtd5_sha = hashlib.sha256((artifacts / sfi.MTD5_BACKUP_NAME).read_bytes()).hexdigest()
    token_for_a = sfi.apply_confirmation_token(report_a.capsule_sha256, mtd5_sha)
    report = sfi.apply_s19k_aml_first_install(
        capsule_b, artifacts, authorization=_authorization(confirmation_token=token_for_a)
    )
    assert report.state == "refused_operator_authority_mismatched"
    assert "does not bind" in report.failures[0]


# --- geometry convergence with the dcentos contract modules ----------------------


def _rs_text(name: str) -> str:
    root = sfi.find_workspace_root()
    if root is None:
        pytest.skip("workspace root with the dcentos contract modules not found")
    path = root / "projects/dcentos/dcentrald/dcentrald-common/src" / name
    if not path.is_file():
        pytest.skip(f"dcentos contract module {name} not present (standalone export?)")
    return path.read_text(encoding="utf-8")


def test_persistent_image_v4_contract_converges_with_dcentos_release_policy():
    root = sfi.find_workspace_root()
    if root is None:
        pytest.skip("workspace root with the dcentos release policy not found")
    path = root / "projects/dcentos/scripts/s19k_release_policy.py"
    if not path.is_file():
        pytest.skip("dcentos release policy not present (standalone export?)")
    policy = runpy.run_path(str(path))
    assert (
        policy["PERSISTENT_IMAGE_SCHEMA"]
        == sfi.PERSISTENT_IMAGE_VERIFICATION_SCHEMA
        == "dcentos.s19k-persistent-image-verification/v4"
    )
    assert (
        policy["PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM"]
        == sfi.PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM
    )
    assert policy["PERSISTENT_IMAGE_RECEIPT_KEYS"] == sfi._PERSISTENT_IMAGE_RECEIPT_KEYS


def _rs_const(source: str, name: str) -> str:
    match = re.search(rf"pub const {re.escape(name)}:[^=]+=\s*(.+?);", source)
    assert match, f"constant {name} not found in the dcentos contract"
    return match.group(1).strip()


def _rs_int(source: str, name: str) -> int:
    literal = _rs_const(source, name)
    return int(literal.replace("_", ""), 0)


def _rs_str(source: str, name: str) -> str:
    # A full quoted literal (string constants here contain internal ';',
    # e.g. the bootcmd chain, so the generic const regex cannot be used).
    match = re.search(
        rf'pub const {re.escape(name)}:[^=]+=\s*("(?:[^"\\]|\\.)*")\s*;',
        source,
    )
    assert match, f"constant {name} is not a string literal in the dcentos contract"
    return json.loads(match.group(1))


def _rs_str_list(source: str, name: str) -> list[str]:
    match = re.search(
        rf"pub const {re.escape(name)}:[^=]+=\s*&\[(.*?)\];",
        source,
        re.S,
    )
    assert match, f"constant {name} is not a list literal in the dcentos contract"
    return re.findall(r'"([^"]*)"', match.group(1))


def test_geometry_converges_with_dcentos_am3_install_contract():
    source = _rs_text("s19k_am3_install.rs")
    geo = sfi.S19K_AML_GEOMETRY
    assert _rs_str(source, "ROOTFS_MTD") == geo.rootfs_mtd
    assert _rs_str(source, "ROOTFS_OFFSET_HEX").lower() == "0x05100000"
    assert geo.rootfs_local_offset == 0x05100000
    assert _rs_str(source, "ROOTFS_WINDOW_HEX").lower() == "0x02800000"
    assert geo.rootfs_window == 0x02800000
    assert _rs_int(source, "ROOTFS_ERASE_COUNT") == geo.rootfs_erase_count
    assert _rs_int(source, "ROOTFS_ERASESIZE") == geo.eraseblock_size
    assert _rs_str(source, "RECOVERY_FLAG_OFFSET_HEX").lower() == "0x04d00000"
    assert geo.recovery_flag_local_offset == 0x04D00000
    assert _rs_int(source, "RECOVERY_FLAG_GLOBAL") == geo.recovery_flag_global
    assert _rs_int(source, "NANDRECOVERY_ENV_GLOBAL") == geo.nandrecovery_env_global
    assert _rs_int(source, "NANDRECOVERY_ENV_LEN") == geo.nandrecovery_env_len
    assert _rs_int(source, "S19K_78_MTD5_BASE") == geo.mtd5_base
    assert _rs_int(source, "S19K_78_MTD5_LEN") == geo.mtd5_len
    assert _rs_int(source, "S19K_78_MTD5_SIZE_SUM") == geo.mtd5_size_sum_refused
    assert _rs_int(source, "RECOVERY_FLAG_INSTALLED") == geo.recovery_flag_installed
    assert _rs_int(source, "RECOVERY_FLAG_FIRST_BOOT") == geo.recovery_flag_first_boot
    assert _rs_int(source, "RECOVERY_FLAG_SUCCESSFUL") == geo.recovery_flag_successful
    # 0.11.0 Wave-2: CLEAR_FOR_FLASH flipped to true on BOTH sides while
    # live 6-MTD/7-MTD, backup-first, GPIO437 SafeOff, Ed25519, and A/B rollback stay enforced
    assert _rs_const(source, "CLEAR_FOR_FLASH") == "true"
    assert sfi.CLEAR_FOR_FLASH is True
    # board-target aliases
    assert _rs_str_list(source, "S19K_LIVE_IDENTITY_ALIASES") == [
        "am3-s19k",
        "am3-s19kpro",
        "am3-aml-s19kpro",
    ]
    for alias in _rs_str_list(source, "S19K_LIVE_IDENTITY_ALIASES"):
        assert sfi.canonical_s19k_aml_target(alias) == sfi.S19K_AML_TARGET
    # the sidecar name the apply gate demands matches the dcentos backup contract
    assert _rs_str(source, "S19K_BACKUP_NANDRECOVERY_ENV_NAME") == sfi.NANDRECOVERY_ENV_SIDECAR_NAME


def test_geometry_converges_with_dcentos_nand_env_contract():
    source = _rs_text("s19k_nand_env.rs")
    geo = sfi.S19K_AML_GEOMETRY
    assert _rs_int(source, "S19K_NAND_ENV_LEN") == geo.nand_env_len
    assert _rs_str_list(source, "S19K_78_PROC_MTD_NAMES") == list(geo.proc_mtd_names)
    assert _rs_int(source, "S19K_78_NAND_ERASESIZE") == geo.erase_size
    assert _rs_int(source, "S19K_78_NAND_WRITESIZE") == geo.write_size
    assert _rs_str(source, "S19K_78_UBOOT_VERSION") == geo.uboot_version
    assert _rs_int(source, "S19K_78_BOOTDELAY") == geo.bootdelay
    assert _rs_str(source, "S19K_78_CONSOLE_BOOTARGS") == geo.console_bootargs
    assert _rs_str(source, "S19K_78_BOOTCMD") == geo.bootcmd
    assert "recover_to_stock" in geo.bootcmd
    # the /proc/mtd sizes table
    sizes_match = re.search(
        r"pub const S19K_78_PROC_MTD_SIZES: &\[u64\] = &\[(.*?)\];",
        source,
        re.S,
    )
    assert sizes_match, "S19K_78_PROC_MTD_SIZES not found"
    rust_sizes = [
        int(tok.replace("_", ""), 0) for tok in re.findall(r"0x[0-9A-Fa-f_]+", sizes_match.group(1))
    ]
    assert rust_sizes == list(geo.proc_mtd_sizes)


# --- CLI -------------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "plan",
        "capsule": None,
        "board_target": None,
        "source": None,
        "artifact_dir": None,
        "authorize_install": False,
        "acknowledge_rollback_rail": False,
        "accept_clear_for_flash": False,
        "confirmation_token": "",
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_contract_json(capsys):
    assert cli.run(_args(mode="contract")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "s19k_aml_first_install_capsule_contract"
    assert payload["schema"] == sfi.CAPSULE_SCHEMA


def test_cli_contract_table_renders_schema(capsys):
    assert cli.run(_args(mode="contract", output_format="table")) == 0
    output = capsys.readouterr().out
    assert "dcentos.s19k_aml_first_install.v1" in output
    # Rich treats bracketed text as markup. Keep the custody source scope
    # visible instead of silently rendering `[braiins-aml-s19k]` as a tag.
    assert output.count("braiins-aml-s19k") >= 2


def test_cli_plan_json_envelope(capsys):
    assert (
        cli.run(
            _args(
                board_target=sfi.S19K_AML_TARGET,
                source=sfi.SOURCE_BRAIINS_AML_S19K,
            )
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "s19k_aml_first_install_plan"
    assert len(payload["stages"]) == 6
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    evidence = payload["precedent_note"]
    assert "ttyS1 in the 2026-08-29 trial" in evidence
    assert "ttyS2 in the separate 2026-09-01 trial" in evidence
    assert "same acknowledgment within each trial" in evidence
    assert "checked SafeOff" in evidence
    assert payload["stages"][0]["gate"] == evidence


def test_cli_plan_table_renders_stages_and_blockers(capsys):
    assert (
        cli.run(
            _args(
                board_target=sfi.S19K_AML_TARGET,
                source=sfi.SOURCE_BRAIINS_AML_S19K,
                output_format="table",
            )
        )
        == 0
    )
    out = capsys.readouterr().out
    # table cells wrap/truncate at 80 cols, so pin the tokens that must
    # survive rendering (stage name words stay on one cell line; the
    # terminal apply-gate state and the capsule blocker render in full)
    assert "Track-1 runtime" in out
    assert "refused_clear_for_flash_false" in out
    assert "capsule_not_published" in out


def test_cli_plan_unknown_source_exits_2(capsys):
    assert cli.run(_args(board_target=sfi.S19K_AML_TARGET, source="stock-aml-s19k")) == 2
    assert "unknown S19k Pro AML source layout" in capsys.readouterr().err


def test_cli_inspect_ready_exits_0(tmp_path: Path, release_key, capsys):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    assert cli.run(_args(mode="inspect", capsule=str(capsule))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_ready"


def test_cli_inspect_missing_exits_1(capsys, tmp_path: Path):
    assert cli.run(_args(mode="inspect", capsule=str(tmp_path / "nope.tar.gz"))) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_missing"


def test_cli_apply_refuses_by_default(tmp_path: Path, capsys):
    assert (
        cli.run(
            _args(
                mode="apply",
                capsule=str(tmp_path / "c.tar.gz"),
                artifact_dir=str(tmp_path / "a"),
            )
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "refused_missing_operator_authority"
    assert payload["device_contact"] == "none"


def test_cli_apply_full_authority_is_run_dry_refusal(tmp_path: Path, release_key, capsys):
    key, _ = release_key
    capsule = _ready_capsule(tmp_path, key)
    artifacts = _artifact_dir(tmp_path)
    capsule_report = sfi.inspect_s19k_aml_capsule(capsule)
    mtd5_sha = hashlib.sha256((artifacts / sfi.MTD5_BACKUP_NAME).read_bytes()).hexdigest()
    token = sfi.apply_confirmation_token(capsule_report.capsule_sha256, mtd5_sha)
    assert (
        cli.run(
            _args(
                mode="apply",
                capsule=str(capsule),
                artifact_dir=str(artifacts),
                authorize_install=True,
                acknowledge_rollback_rail=True,
                accept_clear_for_flash=True,
                confirmation_token=token,
            )
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "refused_clear_for_flash_false"
    assert payload["executed"] is False
    assert payload["planned_execution"]


# --- lane C1 (2026-10-11): the flip-criteria record is retained ------------------


def test_c1_s19k_flip_criteria_record_pins_the_boundary():
    """Lane C1 dossier: capsule + stage-1 authorizer exist; the flip needs
    the dcentos CLEAR_FOR_FLASH owner decision first. See
    internal development notes"""
    from pathlib import Path as _Path

    record = (
        _Path(__file__).resolve().parents[1]
        / "docs"
        / "dev"
        / "2026-10-11-c1-am3-s19k-first-install"
        / "README.md"
    )
    assert record.is_file(), record
    text = record.read_text(encoding="utf-8")
    assert "CLEAR_FOR_FLASH" in text
    assert "first_install_supported: false" in text
    assert "s19k-stage1-authorizer" in text
    assert "recover_to_stock" in text
    # 0.11.0 Wave-2: CLEAR_FOR_FLASH lifted with full hardware safety interlocks active
    assert sfi.CLEAR_FOR_FLASH is True
