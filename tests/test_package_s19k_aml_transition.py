# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the ``dcent package inspect`` wiring of S19k Pro
AML first-install transition capsules (package_type
``s19k_aml_transition``).

The dispatch lives in ``cli/commands/package.py::inspect_package`` (NOT
``core/installer.py``): a recognized capsule is delegated to the typed
S19k lane inspector with the package-inspect envelope vocabulary —
``device_contact: none``, ``proof_ladder_state:
local_artifact_only``, fail-closed verdicts, and a recommendation that
points at ``dcent s19k-aml-first-install inspect|plan`` instead of any
target-contacting command. A capsule_ready capsule still authorizes no
install (CLEAR_FOR_FLASH=false on both sides).

Dev signing keys are generated into pytest ``tmp_path`` directories
(Python-created temp dirs; never Git-Bash mktemp) per the workspace DACL.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands.package import inspect_package
from dcent_toolbox.core import s19k_aml_first_install as sfi


# --- fixture: signing authority + capsule builder (same shape as the lane tests)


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
        "post_install_artifact": "sysupgrade-am3-s19k-20260829.tar",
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


def _capsule(
    path: Path,
    manifest: dict,
    *,
    key: Ed25519PrivateKey | None,
    members: dict[str, bytes] | None = None,
) -> bytes:
    members = dict(members or {})
    manifest = dict(manifest)
    if key is not None:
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
        manifest.setdefault("artifact_class", "production")
        manifest.setdefault(
            "signing_identity",
            {
                "profile": "production-release",
                "key_id": release_key_id,
                "public_key_hex": public_key.hex(),
            },
        )
        stage1 = members.get(sfi.STAGE1_MEMBER)
        if stage1 is not None:
            stage1_sha = hashlib.sha256(stage1).hexdigest()
            implementation_id = "pytest-package-reviewed-stage1-v1"
            audit_sha = "a" * 64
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
        rootfs = members.get(sfi.CANONICAL_ROOTFS_MEMBER)
        stage1_authorizer = members.get(sfi.STAGE1_AUTHORIZER_MEMBER)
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
            unsigned = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(
                "ascii"
            )
            receipt["verification_id"] = hashlib.sha256(unsigned).hexdigest()
            receipt_bytes = (
                json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("ascii")
            members[sfi.PERSISTENT_IMAGE_VERIFICATION_MEMBER] = receipt_bytes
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
                authorizer_id = "pytest-package-stage1-authorizer-v1"
                sfi.APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS[authorizer_id] = (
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
                        "implementation_id": authorizer_id,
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
            sfi.APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS[
                sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
            ] = tuple(
                (
                    str(item["member"]),
                    str(item["sha256"]),
                    int(item["bytes"]),
                )
                for item in sorted(
                    custody_descriptors.values(), key=lambda value: str(value["member"])
                )
            )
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
                    "staged_config_basename": (
                        sfi.INSTALL_CUSTODY_STAGED_CONFIG_BASENAME
                    ),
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
                    "per_unit_inputs_budget_bytes": (
                        sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
                    ),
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
    if key is not None:
        files["MANIFEST.sig"] = key.sign(manifest_bytes)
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


# --- the wiring ----------------------------------------------------------------


def test_valid_capsule_routes_to_s19k_envelope(tmp_path, release_key):
    key, _ = release_key
    capsule = tmp_path / "DCENT_FIRSTINSTALL_AM3_S19kPro_v0.1.0-test.tar.gz"
    _capsule(capsule, _manifest(), key=key, members=_transition_members())

    result = inspect_package(capsule)

    assert result["package_family"] == "DCENT_OS_S19K_AML_TRANSITION"
    assert result["package_type"] == "s19k_aml_transition"
    assert result["capsule_verdict"] == "capsule_ready"
    assert result["valid"] is True
    assert result["device_contact"] == "none"
    assert result["proof_ladder_state"] == "local_artifact_only"
    assert result["inspection_scope"] == "local_artifact_only"
    assert result["signature_status"] == "verified"
    assert result["board_target"] == sfi.S19K_AML_TARGET
    assert "s19k-aml-first-install inspect" in result["recommended_command"]
    assert "s19k-aml-first-install plan" in result["recommended_command"]
    assert result["next_step_state"] == "local_ok_target_action_required"
    # honesty: even capsule_ready authorizes no install
    assert "CLEAR_FOR_FLASH=false" in result["detail"]
    assert "authorizes no install" in result["detail"]


def test_unsigned_capsule_is_invalid_never_install_ready(tmp_path, release_key):
    _, _ = release_key
    capsule = tmp_path / "DCENT_FIRSTINSTALL_AM3_S19kPro_unsigned.tar.gz"
    _capsule(capsule, _manifest(), key=None, members=_transition_members())

    result = inspect_package(capsule)

    assert result["package_family"] == "DCENT_OS_S19K_AML_TRANSITION"
    assert result["capsule_verdict"] == "capsule_signature_untrusted"
    assert result["valid"] is False
    assert result["validity"] == "invalid"
    assert result["device_contact"] == "none"
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "no install, OTA, or flash action is authorized" in result["recommended_command"]


def test_manifest_schema_hit_routes_even_without_canonical_name(tmp_path, release_key):
    key, _ = release_key
    capsule = tmp_path / "some-other-name.tar.gz"
    _capsule(capsule, _manifest(), key=key, members=_transition_members())

    result = inspect_package(capsule)

    assert result["package_family"] == "DCENT_OS_S19K_AML_TRANSITION"
    assert result["capsule_verdict"] == "capsule_ready"


def test_unrelated_tar_with_manifest_json_is_not_hijacked(tmp_path):
    other = tmp_path / "unrelated.tar.gz"
    manifest = {"schema": "something.else/v1", "package_type": "other_kind"}
    files = {"manifest.json": json.dumps(manifest).encode()}
    other.write_bytes(_tar(files))

    result = inspect_package(other)

    assert result["package_family"] != "DCENT_OS_S19K_AML_TRANSITION"
    assert result["valid"] is False


def test_canonical_name_with_garbage_content_fails_closed(tmp_path):
    garbage = tmp_path / "DCENT_FIRSTINSTALL_AM3_S19kPro_broken.tar.gz"
    garbage.write_bytes(b"not a tar at all")

    result = inspect_package(garbage)

    assert result["package_family"] == "DCENT_OS_S19K_AML_TRANSITION"
    assert result["valid"] is False
    assert result["capsule_verdict"] in {
        "capsule_unreadable",
        "capsule_missing",
        "capsule_manifest_invalid",
    }
    assert result["device_contact"] == "none"
