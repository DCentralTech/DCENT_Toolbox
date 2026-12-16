# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

from dcent_toolbox.core.recovery_interface_registry import (
    EXTERNAL_RECOVERY_SCRIPT_BINDINGS,
    ImplementationState,
    RECOVERY_INTERFACE_GAPS,
    RECOVERY_INTERFACES,
    RECOVERY_NAME_EXCLUSIONS,
    RecoveryInterfaceKind,
    ExternalRecoveryScriptState,
    find_recovery_interface,
    list_external_recovery_script_bindings,
    list_recovery_interfaces,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = PROJECT_ROOT.parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src" / "dcent_toolbox"
REGISTRY_SOURCE = SOURCE_ROOT / "core" / "recovery_interface_registry.py"


EXPECTED_CALLABLE_PATHS = {
    "dcent_toolbox.core.am3_bb_recovery_media.has_recovery_label",
    "dcent_toolbox.core.am3_bb_recovery_media.copy_signed_recovery_media",
    "dcent_toolbox.core.amlogic_stock_recovery_profiles.admit_stock_recovery",
    "dcent_toolbox.core.epic_powerplay_swu_package.analyze_powerplay_sdrecovery",
    "dcent_toolbox.core.nopic_aml_candidate.recover_signed_original",
    "dcent_toolbox.core.nopic_nvdata_recovery.recover_nvdata_config",
    "dcent_toolbox.core.s19_nopic_model_media.recover_package",
    "dcent_toolbox.core.s23_stock_recovery.inspect_amlogic_stock_recovery_source",
    "dcent_toolbox.core.s23_stock_recovery.prepare_amlogic_stock_recovery",
    "dcent_toolbox.core.s23_stock_recovery.verify_amlogic_stock_recovery",
    "dcent_toolbox.core.s23e_model_media.recover",
    "dcent_toolbox.core.t21_amlogic_oem_recovery.inspect_t21_amlogic_oem_recovery",
    "dcent_toolbox.core.amlogic_stock_sd.read_verified_stock_loader",
    "dcent_toolbox.core.amlogic_resolved_sd_inputs.plan_s19k_aml_sd_sources",
    "dcent_toolbox.core.amlogic_resolved_sd_inputs.prepare_s19k_aml_sd_inputs",
    "dcent_toolbox.core.amlogic_resolved_sd_readback.read_prepared_inputs",
    "dcent_toolbox.bitmain_bb.bitmain_bb_pic_recover.plan_pic_recovery",
    "dcent_toolbox.bitmain_bb.bitmain_bb_recover.plan_nand_recovery",
    "dcent_toolbox.bitmain_bb.bitmain_bb_recover.plan_sd_card_recovery",
    "dcent_toolbox.cli.commands.install._revert_to_stock_one",
    "dcent_toolbox.cli.commands.install._revert_vnish_api",
    "dcent_toolbox.cli.commands.install._revert_command_for_firmware",
    "dcent_toolbox.cli.commands.install._revert_route_for_firmware",
    "dcent_toolbox.cli.commands.install._run_auto_unlock_revert_phase",
    "dcent_toolbox.cli.commands.install._run_revert_ssh_command",
    "dcent_toolbox.cli.commands.install._run_revert_to_stock",
    "dcent_toolbox.cli.commands.install._wait_for_stock_bitmain",
    "dcent_toolbox.core.stock_revert_transaction.prepare_revert",
    "dcent_toolbox.core.stock_revert_transaction.execute_revert",
    "dcent_toolbox.core.stock_revert_transaction.resume_revert",
    "dcent_toolbox.core.stock_onramp_backup.stage_revert_kit",
    "dcent_toolbox.cli.commands.recover.run_recover",
    "dcent_toolbox.core.am1_legacy_external_media.analyze_am1_legacy_bundle",
    "dcent_toolbox.core.am1_legacy_external_media.build_am1_legacy_external_media",
    "dcent_toolbox.core.am2_x17_inner_media.analyze_am2_x17_inner_media",
    "dcent_toolbox.core.am2_x17_inner_media.prepare_am2_x17_host_artifact",
    "dcent_toolbox.core.am2_xilinx_held_media_census.analyze_xilinx_held_media",
    "dcent_toolbox.core.am2_xilinx_held_media_census.analyze_xilinx_held_media_corpus",
    "dcent_toolbox.core.am2_xilinx_recovery.analyze_am2_xilinx_recovery",
    "dcent_toolbox.core.am2_xilinx_recovery.prepare_am2_xilinx_recovery_artifact",
    "dcent_toolbox.core.am3aml_install.prepare_vendor_sd_recovery",
    "dcent_toolbox.core.amlogic_vendor_sd_bundle.analyze_amlogic_vendor_sd_bundle",
    "dcent_toolbox.core.amlogic_vendor_sd_bundle.materialize_amlogic_vendor_sd_bundle",
    "dcent_toolbox.core.bcb100_external_media_evidence.analyze_bcb100_held_corpus",
    "dcent_toolbox.core.braiins_revert.build_recovery_entry_commands",
    "dcent_toolbox.core.braiins_revert.build_restore2factory_command",
    "dcent_toolbox.core.braiins_revert.execute_revert_to_stock",
    "dcent_toolbox.core.braiins_revert.plan_revert_to_stock",
    "dcent_toolbox.core.cv1835_bcb100_recovery_plan.plan_bcb100_recovery_bootstrap",
    "dcent_toolbox.core.cv1835_bcb100_recovery_plan.plan_cv1835_recovery_transaction",
    "dcent_toolbox.core.cv1835_bcb100_recovery_plan.prepare_cv1835_recovery_workspace",
    "dcent_toolbox.core.cv1835_bcb100_variant_evidence.load_verified_cv1835_recovery_components",
    "dcent_toolbox.core.recovery_media.produce_recovery_media",
    "dcent_toolbox.core.recovery_media.verify_recovery_media",
    "dcent_toolbox.core.recovery_media_publication.recovery_media_index",
    "dcent_toolbox.core.recovery_media_publication.verify_recovery_media_index",
    "dcent_toolbox.core.nano3_recovery_medium_writer.compose_nano3_recovery_medium",
    "dcent_toolbox.core.nano3_recovery_medium_writer.import_nano3_recovery_medium",
    "dcent_toolbox.core.nano3_recovery_medium_writer.inspect_nano3_recovery_medium",
    "dcent_toolbox.core.nano3_recovery_medium_writer.load_nano3_recovery_inputs",
    "dcent_toolbox.core.nano3_recovery_medium_writer.nano3_recovery_expected_bindings_from_record",
    "dcent_toolbox.core.nano3_recovery_medium_writer.nano3_recovery_expected_bindings_record",
    "dcent_toolbox.core.nano3_recovery_medium_writer.parse_nano3_recovery_medium_manifest",
    "dcent_toolbox.core.nano3_recovery_medium_writer.plan_nano3_recovery_medium",
    "dcent_toolbox.core.sdcard_writer.write_sdcard",
    "dcent_toolbox.core.whatsminer_asicdip_recovery.analyze_whatsminer_asicdip_recovery",
    "dcent_toolbox.unlocks.firmware_backup.restore_amlogic_rootfs_window",
    "dcent_toolbox.unlocks.vnish_api_install.plan_vnish_revert_to_stock",
    "dcent_toolbox.unlocks.vnish_api_install._detect_stock_after_revert",
    "dcent_toolbox.unlocks.vnish_api_install.vnish_remove_firmware",
    "dcent_toolbox.unlocks.vnish_api_install.vnish_revert_to_stock",
    "dcent_toolbox.tui.widgets.revert_to_stock_wizard.RevertToStockWizard._run_revert_script",
    'dcent_toolbox.core.am2_first_install_executor.use_recovery_client_key',
    'dcent_toolbox.core.am2_first_install_executor.validate_recovery_inputs',
    'dcent_toolbox.core.am2_stock_recovery.build_stock_kernel_recovery',
    'dcent_toolbox.core.am2_stock_recovery.decode_stock_kernel_recovery',
    'dcent_toolbox.core.am3_bb_modern_boot.recovery_identity',
    'dcent_toolbox.core.am3_bb_modern_boot.validate_recovery_pins',
    'dcent_toolbox.core.am3_bb_recovery_media.compose_recovery_media',
    'dcent_toolbox.core.am3_bb_recovery_media.inspect_recovery_media',
    'dcent_toolbox.core.classic_aml_candidate.recover_candidate',
    'dcent_toolbox.core.classic_aml_loader.recover_host',
    'dcent_toolbox.core.k230_factory_recovery.build_k230_factory_recovery_authorization',
    'dcent_toolbox.core.k230_factory_recovery.build_k230_factory_recovery_operator_acknowledgement',
    'dcent_toolbox.core.k230_factory_recovery.canonical_k230_factory_recovery_bytes',
    'dcent_toolbox.core.k230_factory_recovery.canonical_k230_factory_recovery_components',
    'dcent_toolbox.core.k230_factory_recovery.canonical_k230_factory_recovery_operator_ack_bytes',
    'dcent_toolbox.core.k230_factory_recovery.k230_factory_recovery_component_identity',
    'dcent_toolbox.core.k230_factory_recovery.k230_factory_recovery_operator_signature_message',
    'dcent_toolbox.core.k230_factory_recovery.k230_factory_recovery_signature_message',
    'dcent_toolbox.core.k230_factory_recovery.reverify_k230_factory_recovery_authorization',
    'dcent_toolbox.core.k230_factory_recovery.validate_nano3_factory_recovery_artifact',
    'dcent_toolbox.core.k230_factory_recovery.verify_k230_factory_recovery_bundle',
    'dcent_toolbox.core.k230_factory_recovery_consumption.consume_k230_factory_recovery_once',
    'dcent_toolbox.core.k230_factory_recovery_consumption.default_k230_factory_recovery_ledger_root',
    'dcent_toolbox.core.nano3_fixture_k230_session_recovery.recover_nano3_fixture_k230_completed_session',
    'dcent_toolbox.core.nano3_recovery_medium.canonical_nano3_recovery_capsule_bytes',
    'dcent_toolbox.core.nano3_recovery_medium.canonical_nano3_recovery_medium_receipt_bytes',
    'dcent_toolbox.core.nano3_recovery_medium.parse_nano3_recovery_capsule',
    'dcent_toolbox.core.nano3_recovery_medium.parse_nano3_recovery_medium_receipt',
    'dcent_toolbox.core.nano3_recovery_medium.verify_nano3_recovery_capsule',
    'dcent_toolbox.core.nano3_recovery_medium.verify_nano3_recovery_medium_receipt',
    'dcent_toolbox.core.nano3_recovery_medium.verify_nano3_recovery_medium_set',
    'dcent_toolbox.core.nano3_recovery_medium_v2.build_nano3_recovery_capsule_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.build_nano3_recovery_current_checkpoint_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.build_nano3_recovery_medium_receipt_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.build_nano3_recovery_predecessor_checkpoint_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.nano3_recovery_medium_attestation_binding_sha256',
    'dcent_toolbox.core.nano3_recovery_medium_v2.nano3_recovery_medium_correlation_sha256',
    'dcent_toolbox.core.nano3_recovery_medium_v2.parse_nano3_recovery_capsule_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.parse_nano3_recovery_current_checkpoint_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.parse_nano3_recovery_medium_receipt_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.parse_nano3_recovery_predecessor_checkpoint_v2',
    'dcent_toolbox.core.nano3_recovery_medium_v2.verify_nano3_recovery_medium_set_v2',
    'dcent_toolbox.core.nano3_recovery_payload.build_nano3_recovery_payload',
    'dcent_toolbox.core.nano3_recovery_payload.inspect_nano3_recovery_payload',
    'dcent_toolbox.core.nano3_recovery_set_binding.build_nano3_recovery_capsule_policy_binding',
    'dcent_toolbox.core.nano3_recovery_set_binding.build_nano3_recovery_set_binding',
    'dcent_toolbox.core.nano3_recovery_set_binding.canonical_nano3_recovery_set_binding_bytes',
    'dcent_toolbox.core.nano3_recovery_set_binding.nano3_recovery_capsule_policy_sha256',
    'dcent_toolbox.core.nano3_recovery_set_binding.nano3_recovery_set_binding_sha256',
    'dcent_toolbox.core.nano3_recovery_set_binding.parse_nano3_recovery_set_binding',
    'dcent_toolbox.core.nano3_recovery_set_binding.verify_nano3_recovery_set_binding',
    'dcent_toolbox.core.nopic_aml_candidate.recover_candidate',
    'dcent_toolbox.core.nopic_aml_loader.recover_host',
    'dcent_toolbox.core.recovery_script_source.materialize_pinned_recovery_script',
    'dcent_toolbox.core.recovery_script_source.read_pinned_recovery_script',
    'dcent_toolbox._s19k_backup.s19k_nand_env_crc.emit_nandrecovery_env_fixture',
    'dcent_toolbox.core.stock_onramp.refuse_class_c_recovery_enabler',
}


def _module_path(module: str) -> Path:
    assert module.startswith("dcent_toolbox.")
    relative = module.removeprefix("dcent_toolbox.").replace(".", "/") + ".py"
    return SOURCE_ROOT / relative


def _top_level_symbols(path: Path) -> dict[str, ast.AST]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }


def _class_method(
    path: Path,
    class_name: str,
    method_name: str,
) -> ast.FunctionDef | ast.AsyncFunctionDef:
    symbols = _top_level_symbols(path)
    cls = symbols[class_name]
    assert isinstance(cls, ast.ClassDef)
    method = next(
        node
        for node in cls.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name
    )
    return method


def _qualified_symbol(path: Path, symbol: str) -> ast.AST:
    parts = symbol.split(".")
    node = _top_level_symbols(path)[parts[0]]
    for part in parts[1:]:
        assert isinstance(node, ast.ClassDef), symbol
        node = next(
            child
            for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and child.name == part
        )
    return node


def test_registry_is_exact_unique_sorted_metadata_only() -> None:
    # Exact current operation inventory, including the reviewed public source additions.
    assert len(RECOVERY_INTERFACES) == 129
    assert tuple(row.interface_id for row in RECOVERY_INTERFACES) == tuple(
        sorted(row.interface_id for row in RECOVERY_INTERFACES)
    )
    assert len({row.interface_id for row in RECOVERY_INTERFACES}) == 129
    assert len({row.callable_path for row in RECOVERY_INTERFACES}) == 129
    assert {row.callable_path for row in RECOVERY_INTERFACES} == EXPECTED_CALLABLE_PATHS
    assert all(row.registry_dispatch_authorized is False for row in RECOVERY_INTERFACES)
    assert all(row.support_promotion_authorized is False for row in RECOVERY_INTERFACES)
    assert list_recovery_interfaces() is RECOVERY_INTERFACES

    registry_tree = ast.parse(REGISTRY_SOURCE.read_text(encoding="utf-8"))
    imported_toolbox_modules = {
        node.module
        for node in ast.walk(registry_tree)
        if isinstance(node, ast.ImportFrom)
        and node.module
        and node.module.startswith("dcent_toolbox")
    }
    assert imported_toolbox_modules == set()


def test_every_registered_symbol_exists_at_the_exact_source_location() -> None:
    for row in RECOVERY_INTERFACES:
        source = _module_path(row.module)
        assert source.is_file(), row.callable_path
        symbol = _qualified_symbol(source, row.symbol)
        assert isinstance(symbol, (ast.FunctionDef, ast.AsyncFunctionDef))
        assert row.public_symbol is (not row.symbol.rsplit(".", 1)[-1].startswith("_"))


def test_every_public_source_function_named_recover_is_registered_or_excluded() -> None:
    observed: set[str] = set()
    for source in SOURCE_ROOT.rglob("*.py"):
        if source == REGISTRY_SOURCE:
            continue
        relative = source.relative_to(SOURCE_ROOT).with_suffix("")
        module = "dcent_toolbox." + ".".join(relative.parts)
        for name, node in _top_level_symbols(source).items():
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not name.startswith("_")
                and "recover" in name.lower()
            ):
                observed.add(f"{module}.{name}")

    registered = {
        row.callable_path for row in RECOVERY_INTERFACES if "recover" in row.symbol.lower()
    }
    excluded = {
        row.callable_path
        for row in RECOVERY_NAME_EXCLUSIONS
        if "recover" in row.callable_path.rsplit(".", 1)[-1].lower()
    }
    assert observed == registered | excluded


def test_every_source_function_named_revert_is_registered_or_excluded() -> None:
    observed: set[str] = set()
    for source in SOURCE_ROOT.rglob("*.py"):
        if source == REGISTRY_SOURCE:
            continue
        relative = source.relative_to(SOURCE_ROOT).with_suffix("")
        module = "dcent_toolbox." + ".".join(relative.parts)
        for name, node in _top_level_symbols(source).items():
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                "revert" in name.lower()
            ):
                observed.add(f"{module}.{name}")

    registered = {
        row.callable_path
        for row in RECOVERY_INTERFACES
        if "revert" in row.symbol.lower() and "." not in row.symbol
    }
    excluded = {
        row.callable_path
        for row in RECOVERY_NAME_EXCLUSIONS
        if "revert" in row.callable_path.rsplit(".", 1)[-1].lower()
    }
    assert observed == registered | excluded


def test_current_recovery_cli_core_operations_are_all_registered() -> None:
    expected = {
        "dcent_toolbox.core.recovery_media.produce_recovery_media",
        "dcent_toolbox.core.recovery_media.verify_recovery_media",
        "dcent_toolbox.core.am2_xilinx_recovery.analyze_am2_xilinx_recovery",
        "dcent_toolbox.core.am2_xilinx_recovery.prepare_am2_xilinx_recovery_artifact",
        "dcent_toolbox.core.am2_xilinx_held_media_census.analyze_xilinx_held_media",
    }
    assert expected <= {row.callable_path for row in RECOVERY_INTERFACES}


def test_authority_classes_are_fail_closed_and_distinct() -> None:
    for row in RECOVERY_INTERFACES:
        if row.kind in {
            RecoveryInterfaceKind.FORMAT_ANALYZER,
            RecoveryInterfaceKind.EVIDENCE_ANALYZER,
            RecoveryInterfaceKind.HOST_PLANNER,
        }:
            assert row.host_regular_file_write is False, row.interface_id
            assert row.host_only is True, row.interface_id
        elif row.kind is RecoveryInterfaceKind.HOST_MATERIALIZER:
            assert row.host_regular_file_write is True, row.interface_id
            assert row.host_only is True, row.interface_id
        elif row.kind is RecoveryInterfaceKind.RAW_MEDIA_WRITER:
            assert row.device_contact is True
            assert row.external_media_write is True
            assert row.network_contact is False
            assert row.target_persistent_write is False
            assert row.host_only is False
        elif row.kind is RecoveryInterfaceKind.DEVICE_VERIFIER:
            usb_only = row.module == "dcent_toolbox.core.nano3_fixture_k230_session_recovery"
            assert row.network_contact is (not usb_only), row.interface_id
            assert row.device_contact is True, row.interface_id
            assert row.external_media_write is False, row.interface_id
            assert row.target_persistent_write is False, row.interface_id
            assert row.recovery_code_execution is False, row.interface_id
            assert row.host_only is False, row.interface_id
        elif row.kind is RecoveryInterfaceKind.EXTERNAL_SCRIPT_ORCHESTRATOR:
            assert row.host_regular_file_write is True, row.interface_id
            assert row.network_contact is True, row.interface_id
            assert row.device_contact is True, row.interface_id
            assert row.external_media_write is False, row.interface_id
            assert row.target_persistent_write is True, row.interface_id
            assert row.recovery_code_execution is True, row.interface_id
            assert row.requires_operator_confirmation is True, row.interface_id
        elif row.kind is RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR:
            assert row.network_contact is True, row.interface_id
            assert row.device_contact is True, row.interface_id
            assert row.target_persistent_write is True, row.interface_id
            assert row.recovery_code_execution is True, row.interface_id
            assert row.host_only is False, row.interface_id
        elif row.kind is RecoveryInterfaceKind.UNIMPLEMENTED_STUB:
            assert row.implementation_state in {
                ImplementationState.LIVE_ACTION_UNIMPLEMENTED,
                ImplementationState.UNIMPLEMENTED,
            }
            assert row.host_only is True
            assert row.host_regular_file_write is False
        else:  # pragma: no cover - a new enum must add an explicit invariant
            raise AssertionError(f"unclassified authority kind: {row.kind}")


def test_dangerous_direct_call_boundaries_are_not_overstated() -> None:
    raw_writer = find_recovery_interface("external-media.write-raw")
    assert raw_writer is not None
    assert raw_writer.requires_explicit_execute is False
    assert raw_writer.requires_operator_confirmation is False
    assert raw_writer.external_media_write is True

    per_target = find_recovery_interface("install-cli-recovery.run-one")
    assert per_target is not None
    assert per_target.public_symbol is False
    assert per_target.requires_operator_confirmation is False
    assert "dry_run performs firmware detection" in per_target.authority_note

    batch = find_recovery_interface("install-cli-recovery.run-batch")
    assert batch is not None
    assert batch.requires_operator_confirmation is True
    assert batch.network_contact is True

    braiins = find_recovery_interface("braiins-recovery.execute-stub")
    assert braiins is not None
    assert braiins.implementation_state is ImplementationState.IMPLEMENTED
    assert braiins.network_contact is True
    assert braiins.device_contact is True

    auto_unlock = find_recovery_interface("install-cli-recovery.auto-unlock-phase")
    assert auto_unlock is not None
    assert auto_unlock.requires_operator_confirmation is True


def test_external_revert_script_bindings_are_exact_source_linked_and_fail_closed() -> None:
    assert len(EXTERNAL_RECOVERY_SCRIPT_BINDINGS) == 8
    assert list_external_recovery_script_bindings() is EXTERNAL_RECOVERY_SCRIPT_BINDINGS
    assert tuple(row.binding_id for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS) == tuple(
        sorted(row.binding_id for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS)
    )
    assert all(
        row.registry_dispatch_authorized is False for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS
    )
    assert all(
        row.support_promotion_authorized is False for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS
    )

    wizard_source = SOURCE_ROOT / "tui/widgets/revert_to_stock_wizard.py"
    wizard_tree = ast.parse(wizard_source.read_text(encoding="utf-8"))
    mapping_node = next(
        node
        for node in wizard_tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "_REVERT_SCRIPTS"
    )
    observed_mapping = ast.literal_eval(mapping_node.value)
    classified_mapping = {
        family: row.script_path.removeprefix("projects/dcentos/")
        for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS
        for family in row.mapped_families
    }
    assert classified_mapping == observed_mapping

    run_script = _class_method(
        wizard_source,
        "RevertToStockWizard",
        "_run_revert_script",
    )
    run_script_source = ast.unparse(run_script)
    assert "'--source'" in run_script_source
    assert "asyncio.create_subprocess_exec" in run_script_source
    assert "materialize_pinned_recovery_script" in run_script_source
    assert "load_stock_restore_source" in run_script_source
    assert "_run_verify_reachable" not in run_script_source

    resolver = _top_level_symbols(wizard_source)["_resolve_revert_script"]
    assert isinstance(resolver, ast.FunctionDef)
    resolver_source = ast.unparse(resolver)
    assert "_dcentos_source_root()" in resolver_source
    assert "read_pinned_recovery_script" in resolver_source

    common_path = WORKSPACE_ROOT / "projects/dcentos/scripts/lib/revert_common.sh"
    common_source = common_path.read_text(encoding="utf-8")
    assert "--firmware|--ramfs|--bootbin|--image" in common_source
    assert "--artifact" not in common_source

    for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS:
        if row.mapped_families:
            assert row.tui_artifact_option == "--source"
            assert row.tui_argument_contract_matches is True
            assert row.runtime_source_integrity_enforced is True
            assert row.state is ExternalRecoveryScriptState.HOST_SSH_EXECUTOR
        else:
            assert row.runtime_source_integrity_enforced is False
        assert tuple(path for path, _digest in row.source_sha256s) == tuple(
            sorted(path for path, _digest in row.source_sha256s)
        )
        for source_ref, expected_sha256 in row.source_sha256s:
            source = WORKSPACE_ROOT / source_ref
            assert source.is_file(), source_ref
            assert hashlib.sha256(source.read_bytes()).hexdigest() == expected_sha256

    by_state: dict[ExternalRecoveryScriptState, list] = {}
    for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS:
        by_state.setdefault(row.state, []).append(row)
    assert {state: len(rows) for state, rows in by_state.items()} == {
        ExternalRecoveryScriptState.ALWAYS_REFUSES: 3,
        ExternalRecoveryScriptState.LOCAL_DEVICE_EXECUTOR: 2,
        ExternalRecoveryScriptState.MANUAL_WRITER_RECIPE: 1,
        ExternalRecoveryScriptState.HOST_SSH_EXECUTOR: 2,
    }

    for row in by_state[ExternalRecoveryScriptState.ALWAYS_REFUSES]:
        source = (WORKSPACE_ROOT / row.script_path).read_text(encoding="utf-8")
        assert "exit " in source
        assert not any(
            token in source
            for token in ("flash_erase", "nandwrite", "fw_setenv", "revert_ssh_preflight")
        )
        assert row.host_regular_file_write is False
        assert row.local_device_contact is False
        assert row.local_persistent_write is False

    for row in by_state[ExternalRecoveryScriptState.LOCAL_DEVICE_EXECUTOR]:
        source = (WORKSPACE_ROOT / row.script_path).read_text(encoding="utf-8")
        assert 'revert_ssh_preflight "$REVERT_TARGET"' in source
        assert "read CONFIRM" in source
        assert "nandwrite" in source
        assert row.selected_target_network_contact is True
        assert row.local_device_contact is True
        assert row.local_persistent_write is True
        assert row.recovery_code_execution is True

    xil = next(
        row for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS if row.binding_id.endswith("am2-xil")
    )
    assert xil.missing_local_identity_refused is True
    xil_source = (WORKSPACE_ROOT / xil.script_path).read_text(encoding="utf-8")
    assert "must be an exact XIL S19-family target" in xil_source

    for binding_id in ("external-revert-script.am3-aml-s19jpro",):
        row = next(
            item for item in EXTERNAL_RECOVERY_SCRIPT_BINDINGS if item.binding_id == binding_id
        )
        source = (WORKSPACE_ROOT / row.script_path).read_text(encoding="utf-8")
        assert "proceeding on operator authorization alone" in source
        assert row.missing_local_identity_refused is False

    t21 = next(
        row
        for row in EXTERNAL_RECOVERY_SCRIPT_BINDINGS
        if row.binding_id == "external-revert-script.am3-aml-t21"
    )
    t21_source = (WORKSPACE_ROOT / t21.script_path).read_text(encoding="utf-8")
    assert "T21 stock revert is unavailable" in t21_source
    assert t21.state is ExternalRecoveryScriptState.ALWAYS_REFUSES
    assert t21.missing_local_identity_refused is True
    assert t21.mapped_families == ()
    assert "am3-aml-t21" not in observed_mapping

    recipe = by_state[ExternalRecoveryScriptState.MANUAL_WRITER_RECIPE][0]
    recipe_source = (WORKSPACE_ROOT / recipe.script_path).read_text(encoding="utf-8")
    assert "THIS SCRIPT DOES NOT EXECUTE THE REVERT" in recipe_source
    assert "dd if=braiins-bcb100-stock.img of=/dev/mmcblk0" in recipe_source
    assert recipe.host_regular_file_write is True
    assert recipe.selected_target_network_contact is False
    assert recipe.local_persistent_write is False
    assert recipe.publishes_manual_writer_recipe is True

    orchestrator = find_recovery_interface("revert-tui.external-script-orchestrator")
    assert orchestrator is not None
    assert orchestrator.kind is RecoveryInterfaceKind.EXTERNAL_SCRIPT_ORCHESTRATOR
    assert orchestrator.host_regular_file_write is True
    assert orchestrator.network_contact is True
    assert orchestrator.device_contact is True
    assert orchestrator.external_media_write is False
    assert orchestrator.target_persistent_write is True
    assert orchestrator.recovery_code_execution is True
    assert orchestrator.requires_operator_confirmation is True
    assert "Runtime verifies pinned" in orchestrator.authority_note
    assert "worker itself checks" in orchestrator.authority_note


def test_recover_and_tui_orchestrator_authority_is_linked_to_source() -> None:
    recover = find_recovery_interface("recover-cli.run-safe-chain")
    assert recover is not None
    assert recover.kind is RecoveryInterfaceKind.DEVICE_VERIFIER
    assert recover.network_contact is True
    assert recover.device_contact is True
    assert recover.target_persistent_write is False
    assert recover.recovery_code_execution is False

    recover_source = _module_path(recover.module)
    run_recover = _top_level_symbols(recover_source)[recover.symbol]
    assert isinstance(run_recover, ast.AsyncFunctionDef)
    called_names = {
        node.func.id
        for node in ast.walk(run_recover)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert "_step_doctor" in ast.unparse(run_recover)
    assert "_step_fingerprint" in ast.unparse(run_recover)
    assert "_step_install_plan" in ast.unparse(run_recover)
    assert "_safe_step" in called_names

    recovery_wizard = SOURCE_ROOT / "tui/widgets/recovery_wizard.py"
    backup_then_install = _class_method(
        recovery_wizard,
        "RecoveryWizard",
        "_run_backup_then_install",
    )
    orchestration_source = ast.unparse(backup_then_install)
    assert "await self._try_backup_submodal()" in orchestration_source
    assert "self._run_install_then_verify_inline()" in orchestration_source

    install_wizard = SOURCE_ROOT / "tui/widgets/install_wizard.py"
    run_execute = _class_method(install_wizard, "InstallWizard", "_run_execute")
    execute_source = ast.unparse(run_execute)
    assert "'yes': True" in execute_source
    assert "plan_only=False" in execute_source

    gap_by_surface = {row.surface: row for row in RECOVERY_INTERFACE_GAPS}
    gap = gap_by_surface[
        "dcent_toolbox.tui.widgets.recovery_wizard.RecoveryWizard._run_backup_then_install"
    ]
    assert gap.authority_granted is False
    assert "InstallWizard" in gap.reason

    install_source = SOURCE_ROOT / "cli/commands/install.py"
    auto_unlock_node = _top_level_symbols(install_source)["_run_auto_unlock_revert_phase"]
    assert isinstance(auto_unlock_node, ast.FunctionDef)
    auto_unlock_source = ast.get_source_segment(
        install_source.read_text(encoding="utf-8"),
        auto_unlock_node,
    )
    assert auto_unlock_source is not None
    assert "if revert_targets and not yes_set:" in auto_unlock_source
    assert "Rerun with --yes to execute." in auto_unlock_source


def test_gaps_and_name_exclusions_are_explicit_and_non_authorizing() -> None:
    assert {row.callable_path for row in RECOVERY_NAME_EXCLUSIONS} == {
        "dcent_toolbox.core.amlogic_window_geometry.recovery_flag_eb_guard_function",
        "dcent_toolbox.core.flash_readiness.dated_amlogic_stock_recovery_previews",
        "dcent_toolbox.core.installer.amlogic_recovery_steps",
        'dcent_toolbox.core.omniboard_rails.classify_recovery_rail',
        'dcent_toolbox.core.vendor_origin.render_revert_safety_md',
        "dcent_toolbox.locked_install.amlogic_otg_unlock.recovery_date_is_pre_lock",
        "dcent_toolbox.preflight.xil_install_gates.check_g7_ac_recovery_proof",
        "dcent_toolbox.tui.persona_bindings.app_action_open_recovery_wizard",
        "dcent_toolbox.cli.commands.install._print_revert_csv",
        "dcent_toolbox.tui.persona_bindings.app_action_open_revert_to_stock_wizard",
        "dcent_toolbox.tui.widgets.revert_to_stock_wizard._resolve_revert_script",
        "dcent_toolbox.core.stock_revert_transaction._drive_restore_or_revert",
    }
    assert {row.surface for row in RECOVERY_INTERFACE_GAPS} == {
        "dcent_toolbox.core.installer.execute_install",
        "dcent_toolbox.tui.widgets.recovery_wizard.RecoveryWizard._run_backup_then_install",
        "manual-physical-recovery-boot",
    }
    assert all(row.authority_granted is False for row in RECOVERY_INTERFACE_GAPS)


def test_registry_render_is_deterministic_and_json_safe() -> None:
    first = [row.to_dict() for row in RECOVERY_INTERFACES]
    second = [row.to_dict() for row in list_recovery_interfaces()]

    assert first == second
    assert json.loads(json.dumps(first, sort_keys=True)) == first
    assert find_recovery_interface("not-a-recovery-interface") is None


def test_registry_has_no_source_consumer_or_route_import() -> None:
    consumers: list[str] = []
    for source in SOURCE_ROOT.rglob("*.py"):
        if source == REGISTRY_SOURCE:
            continue
        tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == (
                "dcent_toolbox.core.recovery_interface_registry"
            ):
                consumers.append(str(source.relative_to(PROJECT_ROOT)))
            elif isinstance(node, ast.Import):
                if any(
                    alias.name == "dcent_toolbox.core.recovery_interface_registry"
                    for alias in node.names
                ):
                    consumers.append(str(source.relative_to(PROJECT_ROOT)))
    assert [Path(path).as_posix() for path in consumers] == [
        "src/dcent_toolbox/core/recovery_script_source.py"
    ]
    consumer = ast.parse((SOURCE_ROOT / "core/recovery_script_source.py").read_text(encoding="utf-8"))
    imports = [node for node in ast.walk(consumer) if isinstance(node, ast.ImportFrom)
               and node.module == "dcent_toolbox.core.recovery_interface_registry"]
    assert [[alias.name for alias in node.names] for node in imports] == [["EXTERNAL_RECOVERY_SCRIPT_BINDINGS"]]


def test_presentation_helpers_are_explicit_exclusions_without_dispatch() -> None:
    from types import SimpleNamespace

    from dcent_toolbox.core.omniboard_rails import classify_recovery_rail
    from dcent_toolbox.core.vendor_origin import render_revert_safety_md

    exclusions = {row.callable_path: row.reason for row in RECOVERY_NAME_EXCLUSIONS}
    helpers = {
        'dcent_toolbox.core.omniboard_rails.classify_recovery_rail',
        'dcent_toolbox.core.vendor_origin.render_revert_safety_md',
    }
    assert len(exclusions) == 12
    assert helpers <= exclusions.keys()
    assert all('pure presentation' in exclusions[path] for path in helpers)
    assert helpers.isdisjoint(row.callable_path for row in RECOVERY_INTERFACES)
    assert len(RECOVERY_INTERFACES) == 129 and len(EXTERNAL_RECOVERY_SCRIPT_BINDINGS) == 8
    assert all(row.registry_dispatch_authorized is False and row.support_promotion_authorized is False
               for row in (*RECOVERY_INTERFACES, *EXTERNAL_RECOVERY_SCRIPT_BINDINGS))
    for maturity in ('verified', 'evidence_only', 'unknown'):
        rail = classify_recovery_rail(SimpleNamespace(recovery_maturity=maturity), 'authored-runbook')
        assert rail.selectable is False
        assert rail.reasons == (f'recovery_maturity={maturity}',)
        assert rail.runbook_ref == 'authored-runbook'
        assert isinstance(rail.next_command, str)
    rendered = render_revert_safety_md()
    assert rendered.startswith('| origin | revert-to-stock route | transport | needs recovery | verdict |\n')
    assert rendered == render_revert_safety_md()
