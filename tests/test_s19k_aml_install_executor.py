# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import s19k_aml_first_install as sfi
from dcent_toolbox.core import s19k_aml_install_executor as executor
from dcent_toolbox.cli.commands import s19k_aml_first_install as cli


def _sha(char: str) -> str:
    return char * 64


def _fixture_stage1_key() -> Ed25519PrivateKey:
    # RFC 8032 test key: public and private material are unmistakably fixture-only.
    return Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    )


def _admission(tmp_path: Path, monkeypatch) -> executor.S19kProductionAdmission:
    stage1_key = _fixture_stage1_key()
    stage1_public = stage1_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setattr(executor, "STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX", stage1_public.hex())
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(b"test capsule placeholder")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    (artifacts / executor.RECOVERY_RECEIPT_NAME).write_bytes(b"{}\n")
    stage1 = b"#!/bin/sh\n# reviewed fixture adapter\n"
    stage1_authorizer = b"ELF-ARMV7-DETACHED-VERIFIER-FIXTURE"
    rootfs = b"DCENT-S19K-PERSISTENT-ROOTFS" * 16
    rootfs_sha = hashlib.sha256(rootfs).hexdigest()
    stage1_sha = hashlib.sha256(stage1).hexdigest()
    custody = {
        member: ("fixture-" + role).encode("ascii")
        for role, member in sfi.INSTALL_CUSTODY_MEMBERS.items()
    }
    custody_descriptors = {
        role: {
            "member": member,
            "sha256": hashlib.sha256(custody[member]).hexdigest(),
            "bytes": len(custody[member]),
        }
        for role, member in sfi.INSTALL_CUSTODY_MEMBERS.items()
    }
    counted = [
        {
            "member": member,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }
        for member, data in sorted(
            {
                sfi.CANONICAL_ROOTFS_MEMBER: rootfs,
                sfi.STAGE1_MEMBER: stage1,
                sfi.STAGE1_AUTHORIZER_MEMBER: stage1_authorizer,
                **custody,
            }.items()
        )
    ]
    coexisting = sum(item["bytes"] for item in counted)
    install_custody = {
        "schema": sfi.INSTALL_CUSTODY_SCHEMA,
        "implementation_id": sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID,
        "protocol": sfi.INSTALL_CUSTODY_PROTOCOL,
        "mode": sfi.INSTALL_CUSTODY_MODE,
        "daemon_flag": sfi.INSTALL_CUSTODY_DAEMON_FLAG,
        "physical_safeoff_contract": sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
        "reset_contract": sfi.INSTALL_CUSTODY_RESET_CONTRACT,
        "transcript_schema": sfi.INSTALL_CUSTODY_TRANSCRIPT_SCHEMA,
        "terminal_receipt_schema": sfi.INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA,
        "safeoff_receipt_schema": sfi.INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA,
        "pending_receipt_schema": sfi.INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA,
        "target_reference_config_path": sfi.INSTALL_CUSTODY_TARGET_REFERENCE_CONFIG_PATH,
        "staged_config_basename": sfi.INSTALL_CUSTODY_STAGED_CONFIG_BASENAME,
        "source_layouts": [sfi.SOURCE_BRAIINS_AML_S19K],
        "target_identity_profiles": [executor.CURRENT_CUSTODY_IDENTITY_PROFILE],
        **custody_descriptors,
    }
    staging_budget = {
        "schema": sfi.TARGET_STAGING_BUDGET_SCHEMA,
        "rootfs_readback_mode": sfi.TARGET_STAGING_ROOTFS_READBACK_MODE,
        "counted_members": counted,
        "coexisting_capsule_member_bytes": coexisting,
        "per_unit_inputs_budget_bytes": sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES,
        "working_free_reserve_bytes": sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES,
        "required_tmp_free_bytes": (
            coexisting
            + sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
            + sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES
        ),
    }
    report = sfi.S19kAmlCapsuleReport(
        verdict="capsule_ready",
        capsule_path=str(capsule),
        capsule_sha256=_sha("1"),
        board_target=sfi.S19K_AML_TARGET,
        accepted_source_layouts=(sfi.SOURCE_BRAIINS_AML_S19K,),
        artifact_class="production",
        signing_identity_state="verified",
        persistent_image_state="verified",
        persistent_image_verification_id=_sha("2"),
        persistent_image_sha256=rootfs_sha,
        persistent_image_bytes=len(rootfs),
        stage1_state="approved",
        stage1_implementation_id="reviewed-fixture-stage1-v1",
        stage1_authorizer_state="approved",
        stage1_authorizer_implementation_id="reviewed-fixture-authorizer-v1",
        stage1_authorizer_sha256=hashlib.sha256(stage1_authorizer).hexdigest(),
        stage1_authorizer_bytes=len(stage1_authorizer),
        stage1_authorizer_target_kat_verified=True,
        install_custody_state="verified",
        install_custody_implementation_id=sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID,
        install_custody_protocol=sfi.INSTALL_CUSTODY_PROTOCOL,
        target_staging_budget_state="verified",
        target_staging_coexisting_capsule_member_bytes=coexisting,
        target_staging_per_unit_inputs_budget_bytes=(
            sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
        ),
        target_staging_working_free_reserve_bytes=(sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES),
        target_staging_required_tmp_free_bytes=staging_budget["required_tmp_free_bytes"],
        rootfs_readback_mode=sfi.TARGET_STAGING_ROOTFS_READBACK_MODE,
        production_execution_candidate=True,
    )
    persistent = {
        "stock_recovery_verification_id": _sha("3"),
        "stock_recovery_device_id": _sha("4"),
    }
    files = {
        sfi.STAGE1_MEMBER: stage1,
        sfi.STAGE1_AUTHORIZER_MEMBER: stage1_authorizer,
        sfi.CANONICAL_ROOTFS_MEMBER: rootfs,
        **custody,
        sfi.MANIFEST_MEMBER: json.dumps(
            {
                "install_custody": install_custody,
                "target_staging_budget": staging_budget,
            }
        ).encode("utf-8"),
    }
    monkeypatch.setattr(sfi, "inspect_s19k_aml_capsule", lambda _path: report)
    monkeypatch.setattr(
        executor, "_capsule_evidence", lambda _path: (dict(files), dict(persistent))
    )
    monkeypatch.setattr(
        executor,
        "_verify_backup_artifacts",
        lambda *_args: {
            "stock_recovery_verification_id": _sha("3"),
            "stock_recovery_device_id": _sha("4"),
            "stock_recovery_receipt_sha256": _sha("5"),
            "backup_ledger_sha256": _sha("6"),
            "mtd5_backup_sha256": _sha("7"),
            "nand_env_sha256": _sha("8"),
            "nandrecovery_env_sha256": _sha("9"),
            "recovery_flag_eraseblock_sha256": _sha("a"),
            "recovery_flag_install_candidate_sha256": _sha("b"),
            "recovery_flag_byte_observed": 2,
        },
    )
    return executor.admit_s19k_production_install(
        capsule,
        artifacts,
        source_layout=sfi.SOURCE_BRAIINS_AML_S19K,
        target_host="192.0.2.19",
        target_host_key_sha256=_sha("c"),
        target_identity_sha256=_sha("d"),
        target_identity_profile=executor.CURRENT_CUSTODY_IDENTITY_PROFILE,
    )


def _stage1_authorization(admission):
    signature_dir = Path(admission.artifact_dir).parent / f"stage1-detached-{admission.scope_id}"
    if not signature_dir.exists():
        executor.export_stage1_signing_request(admission, signature_dir)
        key = _fixture_stage1_key()
        for mode in executor.STAGE1_REQUEST_MODES:
            request = (signature_dir / f"request-{mode}.json").read_bytes()
            (signature_dir / f"request-{mode}.json.sig").write_bytes(key.sign(request))
    return executor.load_stage1_authorization(admission, signature_dir)


def _authorization(
    admission: executor.S19kProductionAdmission,
) -> executor.S19kExecutionAuthorization:
    return executor.S19kExecutionAuthorization(
        scope_id=admission.scope_id,
        target_identity_sha256=admission.target_identity_sha256,
        allow_exact_install=True,
        acknowledge_stock_restore=True,
        acknowledge_safeoff_custody=True,
        acknowledge_postboot_witness_required=True,
        accept_dual_clear_for_flash=True,
        confirmation_token=executor.execution_confirmation_token(admission),
    )


def _stage1_receipt(admission, stage1_authorization, mode, state):
    signature = {
        "preflight": stage1_authorization.preflight_signature,
        "install": stage1_authorization.install_signature,
        "restore": stage1_authorization.restore_signature,
    }[mode]
    success = state in {
        "preflight_verified_no_write",
        "installed_commit_verified_no_reboot",
        "stock_recovery_armed_no_reboot",
    }
    installing = state == "installed_commit_verified_no_reboot"
    restoring = state == "stock_recovery_armed_no_reboot"
    mutating = installing or restoring
    return executor.S19kStage1Receipt(
        authority_token_sha256=hashlib.sha256(
            executor.execution_confirmation_token(admission).encode("ascii")
        ).hexdigest(),
        authorization_public_key_hex=stage1_authorization.public_key_hex,
        authorization_schema=executor.STAGE1_AUTHORIZATION_SCHEMA,
        authorization_signature_sha256=hashlib.sha256(signature).hexdigest(),
        authorization_verified=True,
        authorization_verifier=executor.TARGET_STAGE1_AUTHORIZER_NAME,
        board_target=sfi.S19K_AML_TARGET,
        capsule_sha256=admission.capsule_sha256,
        claim_file=f"stage1-{mode}.claim",
        clear_for_flash_internal=True,
        clear_for_flash_request=True,
        exit_code=0 if success else 74,
        failure_code="none" if success else "fixture_failure",
        fixture_mutation_performed=False,
        geometry_verified=True,
        identity_record_sha256=admission.target_identity_sha256,
        identity_verified=True,
        implementation_id=admission.stage1_implementation_id,
        install_commit_verified=installing,
        last_completed_step=state,
        latest_receipt_file="stage1-receipt.json",
        log_file=f"stage1-{mode}.log",
        mode=mode,
        mtd5_backup_sha256=admission.mtd5_backup_sha256,
        mtd5_base_hex="0x06700000",
        mutation_started=mutating,
        nand_env_backup_sha256=admission.nand_env_sha256,
        nand_erase_performed=mutating,
        nand_write_performed=mutating,
        nandrecovery_env_sha256=admission.nandrecovery_env_sha256,
        operation_log_file=f"stage1-{mode}-operations.log",
        operation_log_sha256=_sha("f"),
        original_recovery_flag=admission.original_recovery_flag_byte,
        persistent_image_verification_id=(admission.persistent_image_verification_id),
        postboot_proof_required=True,
        receipt_file=f"stage1-{mode}-receipt.json",
        recovery_flag_candidate_sha256=(admission.recovery_flag_install_candidate_sha256),
        recovery_flag_original_sha256=(admission.recovery_flag_eraseblock_sha256),
        recovery_flag_readback=1 if installing else 2,
        request_schema=executor.REQUEST_SCHEMA,
        request_sha256=executor._stage1_request_sha256(admission, mode),
        restore_required=False,
        rootfs_bytes=admission.rootfs_bytes,
        rootfs_readback_bytes=admission.rootfs_bytes if installing else 0,
        rootfs_readback_mode="named-fifo-sha256" if installing else "none",
        rootfs_readback_sha256=admission.rootfs_sha256 if installing else "none",
        rootfs_sha256=admission.rootfs_sha256,
        safeoff_gpio=437,
        safeoff_value=1,
        safeoff_verified=True,
        schema=executor.STAGE1_RECEIPT_SCHEMA,
        scope_id=admission.scope_id,
        simulation=False,
        source_layout=admission.source_layout,
        stage1_bytes=admission.stage1_bytes,
        stage1_authorizer_bytes=admission.stage1_authorizer_bytes,
        stage1_authorizer_observed_bytes=admission.stage1_authorizer_bytes,
        stage1_authorizer_observed_sha256=admission.stage1_authorizer_sha256,
        stage1_authorizer_pinned_bytes=admission.stage1_authorizer_bytes,
        stage1_authorizer_pinned_sha256=admission.stage1_authorizer_sha256,
        stage1_authorizer_sha256=admission.stage1_authorizer_sha256,
        stage1_authorizer_target_kat_verified=(admission.stage1_authorizer_target_kat_verified),
        stage1_authorizer_verified=True,
        stage1_protocol_schema=sfi.STAGE1_PROTOCOL_SCHEMA,
        stage1_sha256=admission.stage1_sha256,
        state=state,
        state_file=f"stage1-{mode}-state",
        stock_process_state="stopped-safeoff",
        stock_recovery_armed=restoring,
        stock_recovery_device_id=admission.stock_recovery_device_id,
        stock_recovery_receipt_sha256=admission.stock_recovery_receipt_sha256,
        stock_recovery_verification_id=(admission.stock_recovery_verification_id),
        terminal=True,
        tmp_available_kib=8192,
        tmp_capacity_verified=True,
        tmp_reserve_kib=4096,
        tmp_runtime_extra_max_bytes=524288,
        transferred_inputs_verified=True,
        writes_authorized=mutating,
        zero_bad_blocks_verified=True,
    )


def _custody_receipt(admission):
    return executor.S19kInstallCustodyReceipt(
        scope_id=admission.scope_id,
        trial_dir=executor.CUSTODY_TRIAL_PREFIX + admission.scope_id,
        schema=sfi.INSTALL_CUSTODY_TRANSCRIPT_SCHEMA,
        deploy_mode=sfi.INSTALL_CUSTODY_MODE,
        physical_safeoff_contract=sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
        reset_contract=sfi.INSTALL_CUSTODY_RESET_CONTRACT,
        transcript_sha256=_sha("1"),
        transcript_bytes=777,
        pending_sha256=_sha("2"),
        pending_bytes=222,
        terminal_sha256=_sha("3"),
        terminal_bytes=333,
        safeoff_sha256=_sha("4"),
        safeoff_bytes=444,
        live_identity_profile=admission.target_identity_profile,
        wrapper_exit_status=0,
        success_marker_count=1,
        pool_connection_count=0,
        stratum_start_count=0,
        uart_open_count=0,
        asic_work_count=0,
        reset_work_count=0,
        persistent_mutation=False,
    )


def _stock_restart_receipt(admission, custody):
    helper_member = sfi.INSTALL_CUSTODY_MEMBERS["stock_restart_helper"]
    helper = next(item for item in admission.install_custody_members if item[0] == helper_member)
    return executor.S19kStockRestartReceipt(
        scope_id=admission.scope_id,
        trial_dir=executor.CUSTODY_TRIAL_PREFIX + admission.scope_id,
        schema="dcentos.s19k-stock-restart-complete/v4",
        disposition="stock-restart-proven",
        pending_sha256=custody.pending_sha256,
        pending_bytes=custody.pending_bytes,
        helper_sha256=helper[1],
        helper_bytes=helper[2],
        dcent_direct_hardware_or_flash_writer=False,
        next_authority="terminal-finalizer-only",
    )


class FakeTransport:
    def __init__(self, admission: executor.S19kProductionAdmission):
        self.admission = admission
        self.calls: list[str] = []
        self.install_error: BaseException | None = None
        self.bad_postboot = False
        self.restore_verified = True
        self.stock_restart_verified = True
        self.stage1_authorization = None
        self.install_receipt = None
        self.custody_receipt = _custody_receipt(admission)

    @property
    def target_host(self) -> str:
        return self.admission.target_host

    @property
    def host_key_sha256(self) -> str:
        return self.admission.target_host_key_sha256

    def open(self, admission):
        self.calls.append("open")
        return executor.S19kConnectionReceipt(
            target_host=admission.target_host,
            host_key_sha256=admission.target_host_key_sha256,
            authenticated_user="root",
            target_tmp_available_bytes=(admission.target_staging_required_tmp_free_bytes + 1024),
            target_staging_required_tmp_free_bytes=(
                admission.target_staging_required_tmp_free_bytes
            ),
            target_staging_capacity_verified=True,
        )

    def stage_custody(self, admission, *, custody_artifacts):
        self.calls.append("stage_custody")
        observed = tuple(
            (member, hashlib.sha256(data).hexdigest(), len(data))
            for member, data in sorted(custody_artifacts.items())
        )
        return executor.S19kCustodyStageReceipt(
            scope_id=admission.scope_id,
            trial_dir=executor.CUSTODY_TRIAL_PREFIX + admission.scope_id,
            mode=sfi.INSTALL_CUSTODY_MODE,
            physical_safeoff_contract=sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
            install_custody_members=observed,
        )

    def install_custody(self, admission):
        self.calls.append("install_custody")
        return self.custody_receipt

    def transfer(
        self,
        admission,
        *,
        request,
        stage1,
        stage1_authorizer,
        custody_artifacts,
        rootfs_path,
        stage1_authorization,
    ):
        self.calls.append("transfer")
        self.stage1_authorization = stage1_authorization
        assert hashlib.sha256(request).hexdigest() == admission.request_sha256
        assert hashlib.sha256(stage1).hexdigest() == admission.stage1_sha256
        assert hashlib.sha256(stage1_authorizer).hexdigest() == (admission.stage1_authorizer_sha256)
        assert (
            tuple(
                (member, hashlib.sha256(data).hexdigest(), len(data))
                for member, data in sorted(custody_artifacts.items())
            )
            == admission.install_custody_members
        )
        assert rootfs_path == Path(admission.capsule_path)
        return executor.S19kTransferReceipt(
            scope_id=admission.scope_id,
            request_sha256=admission.request_sha256,
            install_request_sha256=admission.install_request_sha256,
            restore_request_sha256=admission.restore_request_sha256,
            preflight_signature_sha256=hashlib.sha256(
                stage1_authorization.preflight_signature
            ).hexdigest(),
            install_signature_sha256=hashlib.sha256(
                stage1_authorization.install_signature
            ).hexdigest(),
            restore_signature_sha256=hashlib.sha256(
                stage1_authorization.restore_signature
            ).hexdigest(),
            stage1_sha256=admission.stage1_sha256,
            stage1_bytes=admission.stage1_bytes,
            stage1_authorizer_sha256=admission.stage1_authorizer_sha256,
            stage1_authorizer_bytes=admission.stage1_authorizer_bytes,
            rootfs_sha256=admission.rootfs_sha256,
            rootfs_bytes=admission.rootfs_bytes,
            stock_recovery_receipt_sha256=admission.stock_recovery_receipt_sha256,
            recovery_flag_eraseblock_sha256=(admission.recovery_flag_eraseblock_sha256),
            recovery_flag_install_candidate_sha256=(
                admission.recovery_flag_install_candidate_sha256
            ),
            install_custody_members=admission.install_custody_members,
            per_unit_staged_input_bytes=executor._per_unit_staged_input_bytes(
                admission, stage1_authorization
            ),
            per_unit_inputs_budget_bytes=(admission.target_staging_per_unit_inputs_budget_bytes),
        )

    def preflight(self, admission):
        self.calls.append("preflight")
        return _stage1_receipt(
            admission,
            self.stage1_authorization,
            "preflight",
            "preflight_verified_no_write",
        )

    def install(self, admission):
        self.calls.append("install")
        if self.install_error:
            raise self.install_error
        self.install_receipt = _stage1_receipt(
            admission,
            self.stage1_authorization,
            "install",
            "installed_commit_verified_no_reboot",
        )
        return self.install_receipt

    def restart_stock_before_mutation(self, admission):
        self.calls.append("restart_stock_before_mutation")
        receipt = _stock_restart_receipt(admission, self.custody_receipt)
        if self.stock_restart_verified:
            return receipt
        return replace(receipt, disposition="unverified")

    def discover(self, admission, mode):
        self.calls.append(f"discover:{mode}")
        return self.install_receipt if mode == "install" else None

    def restore_stock(self, admission, artifact_dir):
        self.calls.append("restore_stock")
        assert artifact_dir == Path(admission.artifact_dir)
        receipt = _stage1_receipt(
            admission,
            self.stage1_authorization,
            "restore",
            "stock_recovery_armed_no_reboot",
        )
        return receipt if self.restore_verified else replace(receipt, stock_recovery_armed=False)

    def close(self):
        self.calls.append("close")


def _clear_both(monkeypatch) -> None:
    monkeypatch.setattr(sfi, "CLEAR_FOR_FLASH", True)
    monkeypatch.setattr(
        executor,
        "DCENTOS_MUTATION_CONTRACT",
        replace(executor.DCENTOS_MUTATION_CONTRACT, clear_for_flash=True),
    )
    monkeypatch.setattr(executor, "PRODUCTION_EXECUTION_READY", True)


def test_presence_pin_is_explicitly_non_authorizing():
    contract = executor.production_executor_contract()
    assert executor.PRODUCTION_EXECUTOR_IMPLEMENTED is True
    assert contract["implemented"] is True
    assert contract["authorizes_execution"] is False
    assert contract["dual_interlock_independent"] is True
    assert contract["toolbox_clear_for_flash"] is False
    assert contract["dcentos_mutation_contract"]["clear_for_flash"] is False
    assert executor.PRODUCTION_EXECUTION_READY is False
    assert contract["production_execution_ready"] is False
    assert contract["online_release_private_key_loaded"] is False
    assert contract["offline_detached_stage1_authorization_required"] is True
    assert contract["safeoff_custody_transition_implemented"] is True
    assert contract["pre_mutation_stock_restart_recovery_implemented"] is True
    assert contract["scoped_postinstall_witness_implemented"] is False
    assert contract["safeoff_runner_source"] == executor.CUSTODY_RUNNER_SOURCE_RELATIVE
    assert contract["stock_restart_source"] == executor.CUSTODY_RESTART_SOURCE_RELATIVE
    assert any("ARMv7" in blocker for blocker in contract["blockers"])


def test_detached_stage1_authorization_exports_exact_bundle_and_never_loads_key(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    authorization = _stage1_authorization(admission)
    receipt = executor.stage1_authorization_receipt(authorization)
    signature_dir = Path(admission.artifact_dir).parent / (f"stage1-detached-{admission.scope_id}")
    assert receipt["schema"] == executor.STAGE1_DETACHED_AUTHORIZATION_SCHEMA
    assert receipt["private_key_loaded_by_toolbox"] is False
    assert receipt["detached_signatures_verified"] is True
    assert receipt["authorization_id"] == authorization.authorization_id
    assert not hasattr(executor, "build_stage1_authorization")
    ledger_raw = (signature_dir / "stage1-signing-request.json").read_bytes()
    ledger = json.loads(ledger_raw)
    assert ledger_raw == executor._canonical_json(ledger)
    assert ledger["target_contact_authorized"] is False
    assert ledger["mutation_authority_granted"] is False
    for mode in executor.STAGE1_REQUEST_MODES:
        request = (signature_dir / f"request-{mode}.json").read_bytes()
        assert request == executor._stage1_request_bytes(admission, mode)
        assert request.startswith(b"{\n") and request.endswith(b"\n")
        assert hashlib.sha256(request).hexdigest() == ledger["requests"][mode]["sha256"]


def test_detached_stage1_authorization_rejects_tampered_signature(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _stage1_authorization(admission)
    signature_dir = Path(admission.artifact_dir).parent / (f"stage1-detached-{admission.scope_id}")
    signature = bytearray((signature_dir / "request-install.json.sig").read_bytes())
    signature[0] ^= 1
    (signature_dir / "request-install.json.sig").write_bytes(signature)
    with pytest.raises(executor.S19kExecutorError, match="detached signature"):
        executor.load_stage1_authorization(admission, signature_dir)


@pytest.mark.parametrize("toolbox_clear,dcentos_clear", ((False, True), (True, False)))
def test_either_independent_interlock_blocks_before_transport(
    tmp_path, monkeypatch, toolbox_clear, dcentos_clear
):
    admission = _admission(tmp_path, monkeypatch)
    transport = FakeTransport(admission)
    monkeypatch.setattr(sfi, "CLEAR_FOR_FLASH", toolbox_clear)
    monkeypatch.setattr(
        executor,
        "DCENTOS_MUTATION_CONTRACT",
        replace(executor.DCENTOS_MUTATION_CONTRACT, clear_for_flash=dcentos_clear),
    )
    with pytest.raises(executor.S19kExecutorError, match="CLEAR_FOR_FLASH is false"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls == []


def test_unresolved_production_blockers_refuse_even_when_both_interlocks_are_true(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    transport = FakeTransport(admission)
    monkeypatch.setattr(sfi, "CLEAR_FOR_FLASH", True)
    monkeypatch.setattr(
        executor,
        "DCENTOS_MUTATION_CONTRACT",
        replace(executor.DCENTOS_MUTATION_CONTRACT, clear_for_flash=True),
    )
    assert executor.PRODUCTION_EXECUTION_READY is False
    with pytest.raises(executor.S19kExecutorError, match="blockers remain unresolved"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls == []


def test_signed_per_unit_budget_and_live_df_capacity_block_before_transfer(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    stage1_authorization = _stage1_authorization(admission)

    too_small = replace(admission, target_staging_per_unit_inputs_budget_bytes=1)
    transport = FakeTransport(too_small)
    with pytest.raises(executor.S19kExecutorError, match="per-unit staged inputs"):
        executor.execute_s19k_production_install(
            too_small,
            _authorization(too_small),
            stage1_authorization,
            transport,
        )
    assert transport.calls == []

    class LowCapacityTransport(FakeTransport):
        def open(self, admitted):
            self.calls.append("open")
            return executor.S19kConnectionReceipt(
                target_host=admitted.target_host,
                host_key_sha256=admitted.target_host_key_sha256,
                authenticated_user="root",
                target_tmp_available_bytes=(admitted.target_staging_required_tmp_free_bytes - 1024),
                target_staging_required_tmp_free_bytes=(
                    admitted.target_staging_required_tmp_free_bytes
                ),
                target_staging_capacity_verified=False,
            )

    low_capacity = LowCapacityTransport(admission)
    with pytest.raises(executor.S19kExecutorError, match="/tmp capacity"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            low_capacity,
        )
    assert low_capacity.calls == ["open", "close"]


def test_full_fake_transport_runs_ordered_state_machine_and_consumes_token(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    stage1_authorization = _stage1_authorization(admission)
    result = executor.execute_s19k_production_install(
        admission, _authorization(admission), stage1_authorization, transport
    )
    assert transport.calls == [
        "open",
        "stage_custody",
        "install_custody",
        "transfer",
        "preflight",
        "install",
        "close",
    ]
    assert result.state == "install_commit_verified_no_reboot_postboot_witness_required"
    assert result.rootfs_readback_verified is True
    assert result.persistent_cold_boot_verified is False
    assert result.postboot_witness_required is True
    assert result.release_authority_granted is False
    assert result.generic_future_authority_granted is False
    assert result.authority_claim_sha256
    claim = Path(admission.artifact_dir) / ".authority-spent" / f"{admission.scope_id}.json"
    assert claim.is_file()

    second = FakeTransport(admission)
    with pytest.raises(executor.S19kExecutorError, match="already consumed"):
        executor.execute_s19k_production_install(
            admission, _authorization(admission), stage1_authorization, second
        )
    assert second.calls == []


def test_authority_directory_fsync_ambiguity_leaves_claim_spent(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    stage1_authorization = _stage1_authorization(admission)

    def ambiguous_fsync(_path):
        raise OSError("fixture directory fsync ambiguity")

    monkeypatch.setattr(executor, "_fsync_directory", ambiguous_fsync)
    first = FakeTransport(admission)
    with pytest.raises(executor.S19kExecutorError, match="pre-mutation"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            first,
        )
    claim = Path(admission.artifact_dir) / ".authority-spent" / f"{admission.scope_id}.json"
    assert claim.is_file()
    second = FakeTransport(admission)
    with pytest.raises(executor.S19kExecutorError, match="already consumed"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            second,
        )
    assert second.calls == []


def test_mismatched_authority_and_preflight_refuse_before_mutation(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    stage1_authorization = _stage1_authorization(admission)
    wrong = replace(_authorization(admission), scope_id=_sha("0"))
    with pytest.raises(executor.S19kExecutorError, match="authorization"):
        executor.execute_s19k_production_install(admission, wrong, stage1_authorization, transport)
    assert transport.calls == []

    original = transport.preflight

    def bad_preflight(admitted):
        return replace(original(admitted), mtd5_base_hex="0x06100000")

    transport.preflight = bad_preflight
    with pytest.raises(executor.S19kExecutorError, match="preflight"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            transport,
        )
    assert "install" not in transport.calls
    assert not (Path(admission.artifact_dir) / ".authority-spent").exists()


@pytest.mark.parametrize(
    "drift",
    (
        {"install_custody_implementation_id": "historical-no-work"},
        {"install_custody_protocol": "track1-handoff-no-work"},
        {"install_custody_members": ()},
    ),
)
def test_sealed_custody_contract_drift_refuses_before_transport(
    tmp_path, monkeypatch, drift
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    with pytest.raises(executor.S19kExecutorError, match="custody"):
        executor.execute_s19k_production_install(
            replace(admission, **drift),
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls == []


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("deploy_mode", "handoff-no-work"),
        ("physical_safeoff_contract", "ResetThenGpio437Cut"),
        ("reset_contract", "454:0,455:0,456:0"),
        ("pool_connection_count", 1),
        ("uart_open_count", 1),
        ("asic_work_count", 1),
    ),
)
def test_custody_receipt_mode_physical_and_no_work_mismatch_restarts_before_transfer(
    tmp_path, monkeypatch, field, value
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    transport.custody_receipt = replace(transport.custody_receipt, **{field: value})
    with pytest.raises(executor.S19kExecutorError, match="stock restart is proven"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls == [
        "open",
        "stage_custody",
        "install_custody",
        "restart_stock_before_mutation",
        "close",
    ]


@pytest.mark.parametrize("cutpoint", ("transfer", "preflight", "claim"))
def test_every_post_custody_pre_mutation_cutpoint_requires_exact_stock_restart(
    tmp_path, monkeypatch, cutpoint
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    if cutpoint == "transfer":
        transport.transfer = lambda *_a, **_k: (_ for _ in ()).throw(
            RuntimeError("fixture transfer cutpoint")
        )
    elif cutpoint == "preflight":
        transport.preflight = lambda *_a, **_k: (_ for _ in ()).throw(
            RuntimeError("fixture preflight cutpoint")
        )
    else:
        monkeypatch.setattr(
            executor,
            "_claim_authority",
            lambda *_a, **_k: (_ for _ in ()).throw(OSError("fixture claim cutpoint")),
        )
    with pytest.raises(executor.S19kExecutorError, match="stock restart is proven"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert "restart_stock_before_mutation" in transport.calls
    assert "install" not in transport.calls
    assert "restore_stock" not in transport.calls


def test_unverified_pre_mutation_stock_restart_is_terminal(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    transport.stock_restart_verified = False
    transport.transfer = lambda *_a, **_k: (_ for _ in ()).throw(
        RuntimeError("fixture transfer cutpoint")
    )
    with pytest.raises(executor.S19kExecutorError, match="restoration is unverified"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert "restart_stock_before_mutation" in transport.calls


def test_bad_custody_staging_receipt_refuses_before_runner_or_process_action(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    original = transport.stage_custody

    def bad_stage(admitted, *, custody_artifacts):
        return replace(
            original(admitted, custody_artifacts=custody_artifacts),
            trial_dir=executor.TARGET_WORK_ROOT + "/nested-safeoff",
        )

    transport.stage_custody = bad_stage
    with pytest.raises(executor.S19kExecutorError, match="staged install-custody"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls == ["open", "stage_custody", "close"]


def test_stage1_internal_gate_false_refuses_before_local_claim_or_install(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    stage1_authorization = _stage1_authorization(admission)

    def gated_preflight(admitted):
        transport.calls.append("preflight")
        return replace(
            _stage1_receipt(
                admitted,
                stage1_authorization,
                "preflight",
                "preflight_verified_no_write",
            ),
            state="refused_clear_for_flash_false",
            clear_for_flash_internal=False,
            exit_code=73,
            failure_code="internal_clear_for_flash_false",
        )

    transport.preflight = gated_preflight
    with pytest.raises(executor.S19kExecutorError, match="preflight"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            transport,
        )
    assert "install" not in transport.calls
    assert not (Path(admission.artifact_dir) / ".authority-spent").exists()


def test_scope_bound_pre_mutation_refusal_restarts_stock_without_stage1_restore(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    stage1_authorization = _stage1_authorization(admission)
    transport.install_error = RuntimeError("launcher disconnected")
    transport.install_receipt = replace(
        _stage1_receipt(
            admission,
            stage1_authorization,
            "install",
            "installed_commit_verified_no_reboot",
        ),
        state="refused_pre_mutation",
        exit_code=74,
        failure_code="fixture_pre_mutation_refusal",
        mutation_started=False,
        writes_authorized=False,
        install_commit_verified=False,
        nand_erase_performed=False,
        nand_write_performed=False,
        rootfs_readback_bytes=0,
        rootfs_readback_sha256="none",
        recovery_flag_readback=2,
    )
    with pytest.raises(executor.S19kExecutorError, match="refused before mutation"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            stage1_authorization,
            transport,
        )
    assert "discover:install" in transport.calls
    assert "restore_stock" not in transport.calls
    assert "restart_stock_before_mutation" in transport.calls


@pytest.mark.parametrize("failure", (RuntimeError("write failed"), KeyboardInterrupt()))
def test_any_ambiguous_install_failure_forces_verified_stock_restore(
    tmp_path, monkeypatch, failure
):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    transport.install_error = failure
    with pytest.raises(executor.S19kExecutorError, match="stock recovery is armed"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert transport.calls[-3:] == ["discover:install", "restore_stock", "close"]
    assert "restart_stock_before_mutation" not in transport.calls


def test_unverified_recovery_arm_is_terminal(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    _clear_both(monkeypatch)
    transport = FakeTransport(admission)
    transport.install_error = RuntimeError("ambiguous install")
    transport.restore_verified = False
    with pytest.raises(executor.S19kExecutorError, match="arming is unverified"):
        executor.execute_s19k_production_install(
            admission,
            _authorization(admission),
            _stage1_authorization(admission),
            transport,
        )
    assert "restore_stock" in transport.calls


def test_strict_ssh_transport_construction_is_inert_and_rejects_non_root():
    config = executor.StrictSshConfig(
        host="192.0.2.19",
        host_key_sha256=_sha("a"),
        known_hosts="does-not-open-at-construction",
    )
    transport = executor.ParamikoS19kTargetTransport(config)
    assert transport.target_host == "192.0.2.19"
    assert transport.host_key_sha256 == _sha("a")
    with pytest.raises(executor.S19kExecutorError, match="only root"):
        executor.ParamikoS19kTargetTransport(replace(config, username="admin"))


def test_concrete_transport_launches_only_durable_stage1_modes(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    stage1_authorization = _stage1_authorization(admission)
    terminal = _stage1_receipt(
        admission,
        stage1_authorization,
        "install",
        "installed_commit_verified_no_reboot",
    )
    config = executor.StrictSshConfig(
        host=admission.target_host,
        host_key_sha256=admission.target_host_key_sha256,
        known_hosts="not-opened",
        poll_interval_seconds=0.001,
    )

    class ConcreteHarness(executor.ParamikoS19kTargetTransport):
        def __init__(self):
            super().__init__(config)
            self._client = object()
            self._workdir = f"{executor.TARGET_WORK_ROOT}/{admission.scope_id}"
            self.commands = []
            self.receipts = [None, terminal]

        def _exec(self, command, *, timeout=None):
            self.commands.append(command)
            return b"4242\n"

        def _read_receipt(self, mode):
            assert mode == "install"
            return self.receipts.pop(0)

    transport = ConcreteHarness()
    assert transport._launch_and_poll(admission, "install") is terminal
    launch = transport.commands[0]
    assert "nohup /bin/sh ./stage1.sh" in launch
    assert "--request ./request-install.json --mode install" in launch
    assert "</dev/null >./stage1-install.stdout 2>>./stage1-launch.log &" in launch
    assert "stage1-install.pid" in launch
    assert "test -x ./s19k-stage1-authorizer" in launch
    assert "postboot" not in launch
    assert "dry-run" not in launch
    assert "reboot" not in launch
    with pytest.raises(executor.S19kExecutorError, match="mode is not exact"):
        transport._launch_and_poll(admission, "postboot")


def test_concrete_scope_creation_is_fresh_and_resume_is_marker_bound(tmp_path, monkeypatch):
    admission = _admission(tmp_path, monkeypatch)
    transport = executor.ParamikoS19kTargetTransport(
        executor.StrictSshConfig(
            host=admission.target_host,
            host_key_sha256=admission.target_host_key_sha256,
            known_hosts="not-opened",
        )
    )
    fresh = transport._scope_command(admission, resume=False)
    resume = transport._scope_command(admission, resume=True)
    assert 'test ! -e "$w"' in fresh
    assert 'test ! -L "$w"' in fresh
    assert "set -C" in fresh
    assert ".executor-scope" in fresh
    assert "mkdir -p" not in fresh
    assert 'test -d "$w"' in resume
    assert 'test -f "$m"' in resume
    assert '$(cat "$m")' in resume
    assert "mkdir" not in resume
    assert admission.scope_id in fresh and admission.scope_id in resume
    assert (
        admission.target_identity_profile in fresh and admission.target_identity_profile in resume
    )


def test_concrete_custody_runner_argv_is_exact_pool_uart_asic_reset_free(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    transport = executor.ParamikoS19kTargetTransport(
        executor.StrictSshConfig(
            host=admission.target_host,
            host_key_sha256=admission.target_host_key_sha256,
            known_hosts="not-opened",
        )
    )
    transport._custody_dir = executor.CUSTODY_TRIAL_PREFIX + admission.scope_id
    argv = transport._custody_runner_argv(admission, "run")
    assert argv[:5] == [
        transport._custody_dir + "/run_trial",
        "run",
        transport._custody_dir,
        "am3-s19k",
        sfi.INSTALL_CUSTODY_MODE,
    ]
    assert len(argv) == 15
    expected_pairs = []
    for role in (
        "safeoff_dcentrald",
        "safeoff_config",
        "safeoff_runner",
        "safeoff_custody_observer",
        "stock_restart_helper",
    ):
        member = sfi.INSTALL_CUSTODY_MEMBERS[role]
        identity = next(item for item in admission.install_custody_members if item[0] == member)
        expected_pairs.extend([identity[1], str(identity[2])])
    assert argv[5:] == expected_pairs
    rendered = " ".join(argv)
    for forbidden in ("handoff-no-work", "pool", "ttyS", "ASIC", "reset", "reboot"):
        assert forbidden not in rendered
    restore = transport._custody_runner_argv(admission, "restore")
    assert restore[1:5] == ["restore", transport._custody_dir, "am3-s19k", "recovery"]
    assert len(executor.INSTALL_CUSTODY_TRANSCRIPT_KEYS) == 77
    assert len(set(executor.INSTALL_CUSTODY_TRANSCRIPT_KEYS)) == 77
    assert executor.INSTALL_CUSTODY_TRANSCRIPT_KEYS[-6:] == (
        "mining_config",
        "uart_contract",
        "asic_contract",
        "reset_contract",
        "persistent_mutation",
        "publication",
    )


def test_concrete_custody_namespace_is_direct_and_distinct_from_stage1(
    tmp_path, monkeypatch
):
    admission = _admission(tmp_path, monkeypatch)
    custody_dir = executor.CUSTODY_TRIAL_PREFIX + admission.scope_id
    assert custody_dir.startswith("/tmp/dcentrald_bench_t1_")
    assert custody_dir.count("/") == 2
    assert not custody_dir.startswith(executor.TARGET_WORK_ROOT + "/")
    assert Path(custody_dir).name == "dcentrald_bench_t1_install_" + admission.scope_id


def test_concrete_tmp_capacity_measurement_uses_df_pk_kib():
    transport = executor.ParamikoS19kTargetTransport(
        executor.StrictSshConfig(
            host="192.0.2.19",
            host_key_sha256=_sha("a"),
            known_hosts="not-opened",
        )
    )
    commands = []

    def measured(command, *, timeout=None):
        commands.append(command)
        return b"71024\n"

    transport._exec = measured
    assert transport._target_tmp_available_bytes() == 72_728_576
    assert len(commands) == 1
    assert "df -Pk /tmp" in commands[0]


def test_concrete_exec_drains_stdout_and_stderr_without_sequential_deadlock():
    events = []

    class Channel:
        def __init__(self):
            self.stdout = [b"ok\n"]
            self.stderr = [b"warning\n"]

        def exec_command(self, command):
            events.append(("command", command))

        def recv_ready(self):
            return bool(self.stdout)

        def recv(self, _size):
            events.append(("stdout", None))
            return self.stdout.pop(0)

        def recv_stderr_ready(self):
            return bool(self.stderr)

        def recv_stderr(self, _size):
            events.append(("stderr", None))
            return self.stderr.pop(0)

        def exit_status_ready(self):
            return not self.stdout and not self.stderr

        def recv_exit_status(self):
            return 0

        def close(self):
            events.append(("close", None))

    class SshSession:
        def __init__(self):
            self.channel = Channel()

        def is_active(self):
            return True

        def open_session(self, timeout):
            assert timeout == 120
            return self.channel

    class Client:
        def __init__(self):
            self.session = SshSession()

        def get_transport(self):
            return self.session

    transport = executor.ParamikoS19kTargetTransport(
        executor.StrictSshConfig(
            host="192.0.2.19",
            host_key_sha256=_sha("a"),
            known_hosts="not-opened",
        )
    )
    transport._client = Client()
    assert transport._exec("fixture-command") == b"ok\n"
    assert [event[0] for event in events] == [
        "command",
        "stdout",
        "stderr",
        "close",
    ]


def test_dcentos_mutation_contract_pin_is_exact_and_independent():
    rust_source = (
        Path(__file__).resolve().parents[2]
        / "dcentos"
        / "dcentrald"
        / "dcentrald-common"
        / "src"
        / "s19k_am3_install.rs"
    )
    raw = rust_source.read_bytes()
    text = raw.decode("utf-8")
    assert hashlib.sha256(raw).hexdigest() == (executor.DCENTOS_MUTATION_CONTRACT.source_sha256)
    assert "pub const CLEAR_FOR_FLASH: bool = false;" in text
    assert executor.DCENTOS_MUTATION_CONTRACT.clear_for_flash is False
    assert sfi.CLEAR_FOR_FLASH is False
    assert executor.DCENTOS_MUTATION_CONTRACT is not sfi


def _cli_args(admission, **overrides):
    values = {
        "mode": "apply",
        "capsule": admission.capsule_path,
        "artifact_dir": admission.artifact_dir,
        "execute": True,
        "export_stage1_requests": None,
        "stage1_signature_dir": None,
        "source": admission.source_layout,
        "target": admission.target_host,
        "target_host_key_sha256": admission.target_host_key_sha256,
        "target_identity_sha256": admission.target_identity_sha256,
        "target_identity_profile": admission.target_identity_profile,
        "known_hosts": None,
        "private_key": None,
        "password_env": "DCENT_S19K_SSH_PASSWORD",
        "authorize_install": True,
        "acknowledge_rollback_rail": True,
        "accept_clear_for_flash": True,
        "acknowledge_safeoff_custody": True,
        "acknowledge_postboot_witness_required": True,
        "confirmation_token": executor.execution_confirmation_token(admission),
        "output_format": "json",
    }
    values.update(overrides)
    return argparse.Namespace(**values)


@pytest.mark.parametrize(
    ("toolbox_clear", "dcentos_clear", "state"),
    (
        (False, True, "refused_toolbox_clear_for_flash_false"),
        (True, False, "refused_dcentos_clear_for_flash_false"),
    ),
)
def test_cli_either_interlock_blocks_before_transport_construction(
    tmp_path,
    monkeypatch,
    capsys,
    toolbox_clear,
    dcentos_clear,
    state,
):
    admission = _admission(tmp_path, monkeypatch)
    monkeypatch.setattr(executor, "admit_s19k_production_install", lambda *_a, **_k: admission)
    monkeypatch.setattr(sfi, "CLEAR_FOR_FLASH", toolbox_clear)
    monkeypatch.setattr(
        executor,
        "DCENTOS_MUTATION_CONTRACT",
        replace(executor.DCENTOS_MUTATION_CONTRACT, clear_for_flash=dcentos_clear),
    )

    def forbidden_transport(_config):
        raise AssertionError("transport constructed before both interlocks")

    monkeypatch.setattr(executor, "ParamikoS19kTargetTransport", forbidden_transport)
    assert cli.run(_cli_args(admission)) == 1
    assert json.loads(capsys.readouterr().out)["state"] == state


def test_cli_exports_offline_signing_requests_without_transport(tmp_path, monkeypatch, capsys):
    admission = _admission(tmp_path, monkeypatch)
    monkeypatch.setattr(executor, "admit_s19k_production_install", lambda *_a, **_k: admission)
    destination = tmp_path / "offline-signing-request"
    args = _cli_args(
        admission,
        execute=False,
        export_stage1_requests=str(destination),
        authorize_install=False,
        acknowledge_rollback_rail=False,
        accept_clear_for_flash=False,
        acknowledge_safeoff_custody=False,
        acknowledge_postboot_witness_required=False,
        confirmation_token="",
    )
    assert cli.run(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "stage1_signing_requests_exported_offline"
    assert payload["target_contact"] == "none"
    assert payload["private_key_loaded"] is False
    assert (destination / "stage1-signing-request.json").is_file()


def test_cli_production_path_is_end_to_end_desk_testable_with_fake_transport(
    tmp_path, monkeypatch, capsys
):
    admission = _admission(tmp_path, monkeypatch)
    stage1_authorization = _stage1_authorization(admission)
    transport = FakeTransport(admission)
    _clear_both(monkeypatch)
    monkeypatch.setattr(executor, "PRODUCTION_EXECUTION_READY", True)
    monkeypatch.setattr(executor, "admit_s19k_production_install", lambda *_a, **_k: admission)
    monkeypatch.setattr(
        executor,
        "load_stage1_authorization",
        lambda admitted, _directory: stage1_authorization if admitted is admission else None,
    )
    monkeypatch.setattr(executor, "ParamikoS19kTargetTransport", lambda _config: transport)
    monkeypatch.setenv("DCENT_S19K_SSH_PASSWORD", "fixture-password")
    assert (
        cli.run(
            _cli_args(
                admission,
                stage1_signature_dir="fixture-signatures",
                known_hosts="fixture-known-hosts",
            )
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == ("install_commit_verified_no_reboot_postboot_witness_required")
    assert payload["executed"] is True
    assert payload["persistent_cold_boot_verified"] is False
    assert payload["postboot_witness_required"] is True
    assert payload["release_private_key_loaded"] is False
    assert transport.calls == [
        "open",
        "stage_custody",
        "install_custody",
        "transfer",
        "preflight",
        "install",
        "close",
    ]


def test_executor_request_and_detached_signature_converge_with_real_stage1_fixture(
    tmp_path, monkeypatch
):
    if os.name == "nt" and shutil.which("wsl.exe") is None:
        pytest.skip("WSL is required for the real POSIX stage1 fixture")
    projects = Path(__file__).resolve().parents[2]
    audit_path = projects / "dcentos" / "scripts" / "s19k_aml_stage1_audit.py"
    spec = importlib.util.spec_from_file_location("s19k_stage1_audit_fixture", audit_path)
    assert spec is not None and spec.loader is not None
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)

    monkeypatch.setattr(
        executor,
        "STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX",
        audit.FIXTURE_AUTHORIZATION_PUBLIC_KEY_HEX,
    )
    root = tmp_path / "real-stage1-fixture"
    root.mkdir()
    stage1_raw = audit.STAGE1.read_bytes()
    original = b"\x02" + (b"\xff" * (131072 - 1))
    work, request_path, rootfs, _original, _candidate = audit._fixture_tree(
        root,
        mode="preflight",
        stage1_sha256=hashlib.sha256(stage1_raw).hexdigest(),
        stage1_bytes=len(stage1_raw),
        initial_flag=original,
    )
    fixture_request = json.loads(request_path.read_text("ascii"))
    request_base = {
        key: value
        for key, value in fixture_request.items()
        if key not in {"schema", "mode", "scope_id", "authority_token_sha256"}
    }
    admission = executor.S19kProductionAdmission(
        source_layout=fixture_request["source_layout"],
        target_host="192.0.2.19",
        target_host_key_sha256=_sha("c"),
        target_identity_sha256=fixture_request["identity_record_sha256"],
        target_identity_profile=executor.CURRENT_CUSTODY_IDENTITY_PROFILE,
        capsule_path=str(request_path),
        capsule_sha256=fixture_request["capsule_sha256"],
        rootfs_sha256=fixture_request["rootfs_sha256"],
        rootfs_bytes=len(rootfs),
        stage1_sha256=fixture_request["stage1_sha256"],
        stage1_bytes=fixture_request["stage1_bytes"],
        stage1_implementation_id=audit.IMPLEMENTATION_ID,
        stage1_authorizer_sha256=fixture_request["stage1_authorizer_sha256"],
        stage1_authorizer_bytes=fixture_request["stage1_authorizer_bytes"],
        stage1_authorizer_implementation_id="fixture-stage1-authorizer-v1",
        stage1_authorizer_target_kat_verified=False,
        install_custody_implementation_id=sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID,
        install_custody_protocol=sfi.INSTALL_CUSTODY_PROTOCOL,
        install_custody_contract_sha256=_sha("e"),
        install_custody_members=tuple(
            (
                member,
                hashlib.sha256(member.encode("ascii")).hexdigest(),
                len(member),
            )
            for member in sorted(sfi.INSTALL_CUSTODY_MEMBERS.values())
        ),
        target_staging_budget_sha256=_sha("f"),
        target_staging_coexisting_capsule_member_bytes=0,
        target_staging_per_unit_inputs_budget_bytes=(
            sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
        ),
        target_staging_working_free_reserve_bytes=(sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES),
        target_staging_required_tmp_free_bytes=(sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES),
        rootfs_readback_mode=sfi.TARGET_STAGING_ROOTFS_READBACK_MODE,
        persistent_image_verification_id=fixture_request["persistent_image_verification_id"],
        stock_recovery_verification_id=fixture_request["stock_recovery_verification_id"],
        stock_recovery_device_id=fixture_request["stock_recovery_device_id"],
        stock_recovery_receipt_sha256=fixture_request["stock_recovery_receipt_sha256"],
        artifact_dir=str(work),
        backup_ledger_sha256=_sha("6"),
        mtd5_backup_sha256=fixture_request["mtd5_backup_sha256"],
        nand_env_sha256=fixture_request["nand_env_backup_sha256"],
        nandrecovery_env_sha256=fixture_request["nandrecovery_env_sha256"],
        recovery_flag_eraseblock_sha256=fixture_request["recovery_flag_eraseblock_sha256"],
        recovery_flag_install_candidate_sha256=fixture_request[
            "recovery_flag_install_candidate_sha256"
        ],
        original_recovery_flag_byte=2,
        request_sha256="",
        install_request_sha256="",
        restore_request_sha256="",
        scope_id=work.name,
        _request_base_bytes=executor._canonical_json(request_base),
        _seal=executor._ADMISSION_SEAL,
    )
    admission = replace(
        admission,
        request_sha256=executor._stage1_request_sha256(admission, "preflight"),
        install_request_sha256=executor._stage1_request_sha256(admission, "install"),
        restore_request_sha256=executor._stage1_request_sha256(admission, "restore"),
    )
    admission = replace(
        admission,
        _request_bytes=executor._stage1_request_bytes(admission, "preflight"),
    )
    signing_dir = root / "toolbox-detached-signing"
    executor.export_stage1_signing_request(admission, signing_dir)
    fixture_key = _fixture_stage1_key()
    for mode in executor.STAGE1_REQUEST_MODES:
        request_bytes = (signing_dir / f"request-{mode}.json").read_bytes()
        (signing_dir / f"request-{mode}.json.sig").write_bytes(fixture_key.sign(request_bytes))
    authorization = executor.load_stage1_authorization(admission, signing_dir)
    request_path.write_bytes((signing_dir / "request-preflight.json").read_bytes())
    Path(str(request_path) + ".sig").write_bytes(authorization.preflight_signature)
    process = audit._run_stage1(
        root=root,
        work=work,
        request=request_path,
        mode="preflight",
    )
    assert process.returncode == 0, (process.stderr, process.stdout)
    transport = executor.ParamikoS19kTargetTransport(
        executor.StrictSshConfig(
            host=admission.target_host,
            host_key_sha256=admission.target_host_key_sha256,
            known_hosts="not-opened",
        )
    )
    receipt = transport._receipt_from_bytes(process.stdout.encode("ascii"), "preflight")
    assert receipt.state == "preflight_verified_no_write"
    assert receipt.request_sha256 == admission.request_sha256
    assert (
        receipt.authorization_signature_sha256
        == hashlib.sha256(authorization.preflight_signature).hexdigest()
    )
    assert receipt.authorization_verified is True
    assert receipt.writes_authorized is False
    assert receipt.clear_for_flash_internal is False
    assert receipt.simulation is True
