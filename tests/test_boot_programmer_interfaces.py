# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import FrozenInstanceError, asdict
import ast
import hashlib
import json
from pathlib import Path
import re

import pytest

from dcent_toolbox.core.boot_programmer_interfaces import (
    BOOT_PROGRAMMER_INTERFACES,
    UNRESOLVED_BOOT_PROGRAMMER_SURFACES,
    ContactSurface,
    ImplementationState,
    InterfaceDomain,
    InterfaceId,
    OperatorGate,
    UnresolvedSurfaceId,
    boot_programmer_registry_document,
    find_boot_programmer_interface,
    iter_census_source_paths,
    list_boot_programmer_interfaces,
)


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _workspace_root() -> Path:
    root = Path(__file__).resolve().parents[3]
    if not (root / "projects" / "dcent-toolbox").is_dir():
        pytest.skip("workspace-level source/artifact drift checks need the monorepo")
    return root


def _interface(interface_id: InterfaceId):
    item = find_boot_programmer_interface(interface_id)
    assert item is not None
    return item


def _top_level_function(path: Path, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    node = next(
        item
        for item in tree.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name
    )
    return node


def test_interface_ids_domains_and_unresolved_ids_are_exhaustive() -> None:
    rows = BOOT_PROGRAMMER_INTERFACES
    assert len(rows) == len(InterfaceId)
    assert {row.interface_id for row in rows} == set(InterfaceId)
    assert len({row.interface_id.value for row in rows}) == len(rows)
    assert {row.domain for row in rows} == set(InterfaceDomain)

    gaps = UNRESOLVED_BOOT_PROGRAMMER_SURFACES
    assert len(gaps) == len(UnresolvedSurfaceId)
    assert {gap.surface_id for gap in gaps} == set(UnresolvedSurfaceId)
    assert len({gap.surface_id.value for gap in gaps}) == len(gaps)
    assert all(not gap.authority_granted for gap in gaps)


def test_registry_is_immutable_deterministic_and_non_authorizing() -> None:
    ordered = list_boot_programmer_interfaces()
    assert ordered == tuple(sorted(ordered, key=lambda row: row.interface_id.value))

    with pytest.raises(FrozenInstanceError):
        ordered[0].platform = "mutated"  # type: ignore[misc]

    for row in ordered:
        assert not any(asdict(row.registry_authority).values())
        assert row.source_refs
        assert row.proven_facts
        assert row.proof_limits
        assert all(
            callable_value is False
            for callable_value in (
                callable(row.interface_id),
                callable(row.existing_execution),
                callable(row.source_refs),
            )
        )

    first = json.dumps(
        boot_programmer_registry_document(),
        sort_keys=True,
        separators=(",", ":"),
    )
    second = json.dumps(
        boot_programmer_registry_document(),
        sort_keys=True,
        separators=(",", ":"),
    )
    assert first == second
    document = json.loads(first)
    assert document["schema"] == 1
    assert not any(value is True for value in document["proof_scope"].values())


def test_existing_execution_boundaries_do_not_collapse_into_support() -> None:
    immutable_states = {
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        ImplementationState.HELD_ARTIFACT_ONLY,
        ImplementationState.FAIL_CLOSED_UNIMPLEMENTED,
    }
    for row in BOOT_PROGRAMMER_INTERFACES:
        existing = row.existing_execution
        if row.implementation_state in immutable_states:
            assert not existing.can_write_persistent_media
            assert not existing.can_initiate_code_execution
        if row.implementation_state == ImplementationState.READ_ONLY_DEVICE_INSPECTOR:
            assert existing.contact_surface in {
                ContactSurface.TARGET_I2C,
                ContactSurface.TARGET_USB,
            }
            assert not existing.can_write_persistent_media
            assert not existing.can_initiate_code_execution
        if row.implementation_state == ImplementationState.OPERATOR_GATED_EXECUTABLE:
            assert existing.operator_gate == OperatorGate.EXPLICIT_CONFIRMATION
            assert existing.contact_surface != ContactSurface.NONE
        if row.implementation_state == ImplementationState.SHIPPED_DIRECT_EXECUTABLE:
            assert existing.operator_gate == OperatorGate.NONE
            assert existing.shipped_surface
            assert existing.contact_surface != ContactSurface.NONE
        if row.implementation_state == ImplementationState.LEGACY_LOCAL_EXECUTABLE:
            assert existing.operator_gate == OperatorGate.NONE
            assert not existing.shipped_surface
        if row.implementation_state == ImplementationState.RESEARCH_COMPILE_GATED_EXECUTABLE:
            assert existing.operator_gate == OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION
            assert not existing.shipped_surface
            assert existing.contact_surface == ContactSurface.TARGET_I2C

    k230 = _interface(InterfaceId.K230_KBURN_READ_ONLY)
    assert k230.existing_execution.contact_surface == ContactSurface.TARGET_USB
    assert not k230.existing_execution.can_write_persistent_media

    register_pic = _interface(InterfaceId.PIC1704_REGISTER_PROGRAMMER_RESEARCH)
    assert register_pic.existing_execution.can_write_persistent_media
    assert register_pic.existing_execution.can_initiate_code_execution

    framed_pic = _interface(InterfaceId.PIC1704_FRAMED_PROGRAMMER_RESEARCH)
    stock_pic = _interface(InterfaceId.PIC1704_STOCK_PROGRAMMER_RESEARCH)
    router = _interface(InterfaceId.PIC1704_PROTOCOL_ROUTER_RESEARCH)
    assert framed_pic.implementation_state == ImplementationState.RESEARCH_ONLY
    assert stock_pic.implementation_state == ImplementationState.RESEARCH_ONLY
    assert router.implementation_state == ImplementationState.RESEARCH_ONLY
    assert framed_pic.existing_execution.contact_surface == ContactSurface.NONE
    assert stock_pic.existing_execution.contact_surface == ContactSurface.NONE
    assert router.existing_execution.contact_surface == ContactSurface.NONE

    dspic = _interface(InterfaceId.DSPIC_FW86_PROGRAMMER_RESEARCH)
    assert dspic.implementation_state == ImplementationState.RESEARCH_COMPILE_GATED_EXECUTABLE
    assert dspic.existing_execution.can_initiate_code_execution
    assert not dspic.existing_execution.can_write_persistent_media


def test_zynq_bootgen_row_narrows_structure_without_identity_or_authority() -> None:
    row = _interface(InterfaceId.ZYNQ_BOOTGEN_FSBL_EVIDENCE)
    verifier_path = "projects/dcent-toolbox/src/dcent_toolbox/core/zynq_boot_image.py"
    assert verifier_path in row.source_refs
    assert row.implementation_state == ImplementationState.IMMUTABLE_HOST_VERIFIER
    assert row.existing_execution.contact_surface == ContactSurface.HOST_REGULAR_FILE
    assert not row.existing_execution.can_write_persistent_media
    assert not row.existing_execution.can_initiate_code_execution
    assert any("boot/IHT/image/PHT" in fact for fact in row.proven_facts)
    assert any("never cryptographically verified" in fact for fact in row.proven_facts)
    assert any("No payload materializer" in limit for limit in row.proof_limits)
    assert not any(asdict(row.registry_authority).values())

    gap = next(
        item
        for item in UNRESOLVED_BOOT_PROGRAMMER_SURFACES
        if item.surface_id == UnresolvedSurfaceId.ZYNQ_BOOTGEN_GENERIC_DECOMPOSITION
    )
    assert gap.state == "bounded-structure-covered-semantic-identity-unresolved"
    assert verifier_path in gap.source_refs
    assert "no payload materializer" in gap.exact_blocker
    assert "target-compatibility oracle" in gap.exact_blocker
    assert not gap.authority_granted


def test_direct_and_gated_executor_rows_match_their_exact_source_gates() -> None:
    root = _workspace_root()

    packaged_uart = _interface(InterfaceId.UBOOT_UART_CONSOLE)
    legacy_uart = _interface(InterfaceId.UBOOT_UART_LEGACY_CATCH)
    assert packaged_uart.implementation_state is ImplementationState.OPERATOR_GATED_EXECUTABLE
    assert packaged_uart.existing_execution.operator_gate is OperatorGate.EXPLICIT_CONFIRMATION
    assert "tools/uboot_catch.py" not in packaged_uart.source_refs
    assert legacy_uart.implementation_state is ImplementationState.LEGACY_LOCAL_EXECUTABLE
    assert legacy_uart.existing_execution.operator_gate is OperatorGate.NONE
    assert legacy_uart.existing_execution.can_write_persistent_media
    assert legacy_uart.existing_execution.can_initiate_code_execution
    assert legacy_uart.source_refs == ("tools/uboot_catch.py",)

    legacy_source = (root / "tools/uboot_catch.py").read_text(encoding="utf-8")
    assert "ser = serial.Serial(" in legacy_source
    assert "ser.send_break(0.3)" in legacy_source
    assert "ser.write(b'boot\\r')" in legacy_source
    assert "mount -o remount,rw /" in legacy_source
    assert "chpasswd" in legacy_source

    raw_writer = _interface(InterfaceId.ZYNQ_SD_RAW_MEDIA_WRITER)
    assert raw_writer.implementation_state is ImplementationState.SHIPPED_DIRECT_EXECUTABLE
    assert raw_writer.existing_execution.operator_gate is OperatorGate.NONE
    write_node = _top_level_function(
        root / "projects/dcent-toolbox/src/dcent_toolbox/core/sdcard_writer.py",
        "write_sdcard",
    )
    defaults = {
        arg.arg: default
        for arg, default in zip(
            write_node.args.args[-len(write_node.args.defaults) :],
            write_node.args.defaults,
        )
    }
    assert ast.literal_eval(defaults["yes"]) is False

    esp = _interface(InterfaceId.ESP_ROM_SERIAL_FLASH)
    assert esp.implementation_state is ImplementationState.SHIPPED_DIRECT_EXECUTABLE
    assert esp.existing_execution.operator_gate is OperatorGate.NONE
    assert esp.existing_execution.can_initiate_code_execution
    transport = _top_level_function(
        root / "projects/dcent-toolbox/src/dcent_toolbox/transport/esptool_flash.py",
        "usb_flash",
    )
    assert {arg.arg for arg in transport.args.args}.isdisjoint({"yes", "confirm"})

    flash_source = root / "projects/dcent-toolbox/src/dcent_toolbox/cli/commands/flash.py"
    usb_cli = _top_level_function(flash_source, "_usb_flash")
    hard_reset = _top_level_function(flash_source, "_hard_reset")
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_hard_reset"
        for node in ast.walk(usb_cli)
    )
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
        and any(
            isinstance(child, ast.Constant) and child.value == "run" for child in ast.walk(node)
        )
        for node in ast.walk(hard_reset)
    )


def test_machine_document_never_exposes_callable_or_action_fields() -> None:
    document = boot_programmer_registry_document()
    forbidden_keys = {
        "argv",
        "callable",
        "command",
        "confirm",
        "execute",
        "handler",
        "payload_bytes",
        "writer",
    }

    def walk(value):
        if isinstance(value, dict):
            assert forbidden_keys.isdisjoint(value)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(document)


def test_registry_module_imports_no_implementation_or_transport() -> None:
    module_path = (
        Path(__file__).resolve().parents[1] / "src/dcent_toolbox/core/boot_programmer_interfaces.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    imported_modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported_modules.add(node.module or "")
    assert imported_modules == {"__future__", "dataclasses", "enum", "typing"}


def test_held_artifact_pins_and_duplicate_scope() -> None:
    artifacts = [artifact for row in BOOT_PROGRAMMER_INTERFACES for artifact in row.held_artifacts]
    assert artifacts
    identities = {}
    for artifact in artifacts:
        assert artifact.size_bytes > 0
        assert SHA256_RE.fullmatch(artifact.sha256)
        assert artifact.path.startswith("research/")
        assert artifact.role
        identity = (artifact.size_bytes, artifact.sha256)
        if artifact.path in identities:
            assert identities[artifact.path] == identity
        identities[artifact.path] = identity

    by_path = {artifact.path: artifact for artifact in artifacts}
    s17 = by_path["research/extractions/pic-firmware/s17/S17PIC.hex"]
    s17e = by_path["research/extractions/pic-firmware/s17/S17ePIC.hex"]
    assert s17.sha256 == s17e.sha256
    assert "identity" in s17.role
    assert "identity" in s17e.role


def test_held_artifacts_match_exact_local_bytes_and_pic_hex_census() -> None:
    root = _workspace_root()
    artifacts = [artifact for row in BOOT_PROGRAMMER_INTERFACES for artifact in row.held_artifacts]
    for artifact in artifacts:
        path = root / artifact.path
        assert path.is_file(), artifact.path
        payload = path.read_bytes()
        assert len(payload) == artifact.size_bytes, artifact.path
        assert hashlib.sha256(payload).hexdigest() == artifact.sha256, artifact.path

    held_pic_paths = {
        path.relative_to(root).as_posix()
        for path in (root / "knowledge-base").rglob("*.hex")
        if not path.name.casefold().startswith(("eeprom_", "eeprom_dump"))
    }
    registered_pic_paths = {
        artifact.path for artifact in _interface(InterfaceId.PIC_HEX_HELD_INPUTS).held_artifacts
    }
    assert registered_pic_paths == held_pic_paths
    assert len(registered_pic_paths) == 37


def test_source_census_paths_exist_and_cover_programmer_drift_families() -> None:
    root = _workspace_root()
    represented = set(iter_census_source_paths())
    for path in represented:
        assert (root / path).exists(), path
        assert "hardware-supremacy-campaign" not in path
        assert "handoff" not in path.casefold()
        assert "vault" not in path.casefold()

    candidates = {
        "projects/dcent-toolbox/src/dcent_toolbox/core/uboot_legacy_image.py",
        "projects/dcent-toolbox/src/dcent_toolbox/core/fit_image.py",
        "projects/dcent-toolbox/src/dcent_toolbox/core/flattened_device_tree.py",
        "projects/dcent-toolbox/src/dcent_toolbox/core/uboot_env.py",
        "projects/dcent-toolbox/src/dcent_toolbox/locked_install/uboot_console.py",
        "projects/dcent-toolbox/src/dcent_toolbox/locked_install/amlogic_otg_unlock.py",
        "projects/dcent-toolbox/src/dcent_toolbox/transport/k230_kburn.py",
        "projects/dcent-toolbox/src/dcent_toolbox/transport/esptool_flash.py",
        "projects/dcent-toolbox/src/dcent_toolbox/unlocks/sd_card_builder.py",
        "projects/dcent-toolbox/src/dcent_toolbox/core/sdcard_writer.py",
        "projects/dcentos/dcentrald/pic-recovery/src/main.rs",
        "projects/dcentos/dcentrald/pic-recovery/src/dspic_flash_main.rs",
        "projects/dcentos/dcentrald/dcentrald-asic/src/dspic/recovery_fw86.rs",
        "projects/dcentos/dcentrald/dcentrald-asic/src/dspic/mod.rs",
        "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/mod.rs",
        "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/reflash.rs",
        "projects/dcentos/dcentrald/pic-recovery/Cargo.toml",
        "tools/dcent-web-flasher/src/webusb/k230-stub.ts",
    }
    candidates.update(
        path.relative_to(root).as_posix()
        for path in (root / "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704").glob(
            "programmer*.rs"
        )
    )
    candidates.update(
        path.relative_to(root).as_posix()
        for path in (root / "tools/deploy/s9").glob("*pic*")
        if path.is_file()
    )
    candidates.update(
        path.relative_to(root).as_posix() for path in (root / "tools").glob("pic*.py")
    )
    candidates.update(
        {
            "tools/diag_pic_uart.py",
            "tools/extract_i2c0_dspic_trace.py",
        }
    )
    assert candidates <= represented, sorted(candidates - represented)


def test_find_refuses_to_invent_unknown_interface() -> None:
    assert find_boot_programmer_interface("not-a-real-interface") is None
