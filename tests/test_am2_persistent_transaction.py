# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from pathlib import Path
import shutil
import socket
import subprocess

import pytest

from dcent_toolbox.core.am2_persistent_transaction import (
    LAYOUT_BRAIINS_DUAL_UBI,
    LAYOUT_DCENT_DUAL_UBI,
    LAYOUT_VNISH_LEGACY_RAMFS,
    LAYOUT_VNISH_XIL_ROOTFS,
    Am2PersistentPlanError,
    inventory_am2_persistence,
    plan_am2_persistent_transaction,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
S19J_WRITER = (
    "projects/dcentos/br2_external_dcentos/board/zynq/am2-s19jpro/"
    "rootfs-overlay/usr/sbin/sysupgrade"
)


def test_inventory_pins_exact_dcent_writers_and_distinct_storage_dialects() -> None:
    inventory = inventory_am2_persistence(REPO_ROOT)
    by_target = {writer.board_target: writer for writer in inventory.writers}

    # wave-19 s17-update +3 (2026-10-17): the remaining BM1397 17-series
    # writers (naming-clones of the am2-s17p writer) joined the inventory
    # alongside their toolbox route registration.
    assert set(by_target) == {
        "am2-s17p", "am2-s19j", "am2-s19pro",
        "am2-s17plus", "am2-t17", "am2-t17plus",
    }
    assert by_target["am2-s19j"].integrity_state == "exact-hash-verified"
    # 2026-09-15 re-pin: bytes follow the native AM2 OTA integration landed
    # by 05124af24 (see the _WRITER_SPECS note in
    # core/am2_persistent_transaction.py).
    assert by_target["am2-s19j"].actual_sha256 == (
        "1d9c60d0d75b7bfa9b976648d97cc1255bad201e20d33faa018ace7d6df6453d"
    )
    assert by_target["am2-s19j"].ubi_leb_template == (23, 179, 210)
    assert by_target["am2-s19j"].exact_field_layout_proven is True
    assert by_target["am2-s19pro"].exact_field_layout_proven is False
    assert by_target["am2-s17p"].exact_field_layout_proven is False
    # wave-19 writers: naming-clones with the INHERITED 23/179/210 template;
    # exact field layout stays unproven on every one of them (no live unit).
    for wave19_target in ("am2-s17plus", "am2-t17", "am2-t17plus"):
        assert by_target[wave19_target].ubi_leb_template == (23, 179, 210)
        assert by_target[wave19_target].exact_field_layout_proven is False
        assert by_target[wave19_target].integrity_state == "exact-hash-verified"
    assert all(writer.raw_mtd4_write_authorized is False for writer in inventory.writers)
    assert all(
        writer.automatic_boot_recovery_proven is False
        for writer in inventory.writers
    )
    assert any("six-partition ramfs layout" in item for item in inventory.storage_dialect_conflicts)
    assert inventory.device_contact == "none"
    assert inventory.network_contact == "none"
    assert inventory.execution_state == "not_started"
    assert inventory.persistent_write_authorized is False


def test_held_capsules_are_vendor_evidence_not_dcent_payload_authority() -> None:
    inventory = inventory_am2_persistence(REPO_ROOT)
    available = [
        capsule
        for capsule in inventory.capsules
        if capsule.integrity_state != "missing"
    ]
    if not available:
        pytest.skip("held offline AM2 capsules are absent")

    by_name = {capsule.filename: capsule for capsule in available}
    assert by_name[
        "Antminer-S17-awesome-incl-license-2.0.4.tar.gz"
    ].effective_writes == ("/dev/mtd1", "/dev/mtd4")
    assert by_name[
        "Antminer-T17-awesome-incl-license-2.0.4.tar.gz"
    ].effective_writes == ("/dev/mtd1", "/dev/mtd4")
    s19 = by_name["awesome-s19-xil-nand-v1.2.6-update.tar.gz"]
    assert s19.effective_writes == ("/dev/mtd1",)
    assert s19.migration_scope == "serial-number-only"
    assert all(item.vendor_contract_proven is True for item in available)
    assert all(
        item.dcent_payload_substitution_authorized is False for item in available
    )


def test_s19j_dcent_self_update_has_experimental_host_contract_only() -> None:
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        "am2-s19jpro-zynq",
        LAYOUT_DCENT_DUAL_UBI,
    )

    assert plan.board_target == "am2-s19j"
    assert plan.state == "experimental-host-contract-ready-live-witness-pending"
    assert plan.route == "existing-dcent-a-b-self-update"
    assert plan.writer_integrity_state == "exact-hash-verified"
    assert plan.exact_field_layout_proven is True
    assert plan.host_contract_supported is True
    assert plan.live_executor_selected is False
    assert plan.persistent_write_authorized is False
    assert plan.block_device_write_authorized is False
    assert plan.raw_mtd4_write_authorized is False
    assert plan.automatic_boot_recovery_proven is False
    assert plan.device_contact == "none"
    assert plan.network_contact == "none"
    assert plan.execution_state == "not_started"
    assert plan.lifecycle.index("external-recovery full-NAND backup and readback") < (
        plan.lifecycle.index("inactive-slot payload write and exact-byte readback")
    )
    assert plan.lifecycle.index("inactive-slot payload write and exact-byte readback") < (
        plan.lifecycle.index("single libubootenv selector transaction and verification")
    )
    assert any("never write the active slot" in item for item in plan.write_contract)
    assert any("never use dd" in item for item in plan.write_contract)
    assert any("automatic U-Boot rollback" in item for item in plan.rollback_contract)


def test_s19j_braiins_route_stays_blocked_on_identity_and_migration() -> None:
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        "am2-s19j",
        LAYOUT_BRAIINS_DUAL_UBI,
    )

    assert plan.state == "blocked-vendor-migration-contract-gap"
    assert plan.route == "existing-dcent-a-b-writer-candidate"
    assert plan.exact_field_layout_proven is True
    assert plan.host_contract_supported is False
    assert any("zynq-bm3-am2 is ambiguous" in blocker for blocker in plan.blockers)
    assert any("Braiins-to-DCENT" in item for item in plan.remaining_evidence)
    assert plan.persistent_write_authorized is False


@pytest.mark.parametrize("target", ("am2-s17", "am2-t17"))
def test_s17_t17_legacy_ramfs_never_promotes_to_dcent_ab_writer(target: str) -> None:
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        target,
        LAYOUT_VNISH_LEGACY_RAMFS,
    )

    assert plan.state == "blocked-incompatible-storage-dialect"
    assert plan.route == "none"
    assert plan.host_contract_supported is False
    assert any("MTD1" in blocker and "MTD4" in blocker for blocker in plan.blockers)
    assert any("must not be used" in blocker for blocker in plan.blockers)
    assert plan.persistent_write_authorized is False


def test_s19_xil_serial_only_capsule_never_authorizes_dcent_substitution() -> None:
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        "am2-s19-xil",
        LAYOUT_VNISH_XIL_ROOTFS,
    )

    assert plan.state == "blocked-incompatible-storage-dialect"
    assert plan.route == "none"
    assert any("only the stock serial" in blocker for blocker in plan.blockers)
    assert any("does not authorize" in blocker for blocker in plan.blockers)
    assert plan.persistent_write_authorized is False


@pytest.mark.parametrize("target", ("am2-s17p", "am2-s19pro"))
def test_inferred_ab_geometry_is_not_promoted_across_am2_targets(target: str) -> None:
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        target,
        LAYOUT_DCENT_DUAL_UBI,
    )

    assert plan.state == "blocked-exact-layout-evidence-gap"
    assert plan.route == "existing-dcent-a-b-writer-not-promoted"
    assert plan.exact_field_layout_proven is False
    assert plan.host_contract_supported is False
    assert plan.persistent_write_authorized is False


def test_writer_hash_drift_fails_closed(tmp_path: Path) -> None:
    copied_writer = tmp_path / S19J_WRITER
    copied_writer.parent.mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / S19J_WRITER, copied_writer)
    copied_writer.write_bytes(copied_writer.read_bytes() + b"\n# unreviewed drift\n")

    plan = plan_am2_persistent_transaction(
        tmp_path,
        "am2-s19j",
        LAYOUT_DCENT_DUAL_UBI,
    )

    assert plan.state == "blocked-writer-integrity-drift"
    assert plan.writer_integrity_state == "sha256-mismatch"
    assert plan.host_contract_supported is False
    assert plan.persistent_write_authorized is False


def test_planner_never_opens_network_or_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("no-contact planner attempted an external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    inventory = inventory_am2_persistence(REPO_ROOT)
    plan = plan_am2_persistent_transaction(
        REPO_ROOT,
        "am2-s19j",
        LAYOUT_DCENT_DUAL_UBI,
    )

    assert inventory.device_contact == "none"
    assert plan.device_contact == "none"
    assert plan.execution_state == "not_started"


def test_unknown_target_and_layout_are_typed_refusals() -> None:
    with pytest.raises(Am2PersistentPlanError, match="unsupported AM2 board_target"):
        plan_am2_persistent_transaction(
            REPO_ROOT,
            "am2-unknown",
            LAYOUT_DCENT_DUAL_UBI,
        )
    with pytest.raises(Am2PersistentPlanError, match="unsupported source_layout"):
        plan_am2_persistent_transaction(
            REPO_ROOT,
            "am2-s19j",
            "guess-from-family",
        )
