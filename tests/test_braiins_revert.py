"""Tests for BraiinsOS revert-to-stock orchestration (offline, no hardware).

Covers command construction, the planner's method/transport/blocker logic, the
proof-ladder vocabulary, and the fail-closed execution envelope — including
the I05 transaction body driven against the pure-Python flash/env model. No
live miner is contacted (with no transport adapter the executor refuses).
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import braiins_revert as br
from dcent_toolbox.core.braiins_revert import (
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_LOCAL_ARTIFACT_ONLY,
    RevertMethod,
    RevertTransport,
    build_recovery_entry_commands,
    build_restore2factory_command,
    execute_revert_to_stock,
    plan_revert_to_stock,
)


# --- command construction --------------------------------------------------

def test_restore2factory_backup_command_verbatim():
    cmd = build_restore2factory_command(
        ip="192.168.1.50",
        method=RevertMethod.NAND_BACKUP_RESTORE,
        backup_dir="backup/2ce9c4aab53c-2018-09-19/",
    )
    assert cmd == (
        "python3 restore2factory.py backup/2ce9c4aab53c-2018-09-19/ 192.168.1.50"
    )


def test_restore2factory_factory_image_command_verbatim():
    cmd = build_restore2factory_command(
        ip="10.0.0.9",
        method=RevertMethod.FACTORY_IMAGE_RESTORE,
        factory_image="Antminer-S9-all-201812051512.tar.gz",
    )
    assert cmd == (
        "python3 restore2factory.py --factory-image "
        "Antminer-S9-all-201812051512.tar.gz 10.0.0.9"
    )


def test_restore2factory_windows_python_exe():
    cmd = build_restore2factory_command(
        ip="10.0.0.9",
        method=RevertMethod.NAND_BACKUP_RESTORE,
        backup_dir="backup/x/",
        python_exe="python",
    )
    assert cmd.startswith("python restore2factory.py ")


def test_restore2factory_requires_backup_dir():
    with pytest.raises(ValueError):
        build_restore2factory_command(
            ip="1.2.3.4", method=RevertMethod.NAND_BACKUP_RESTORE
        )


def test_restore2factory_requires_factory_image():
    with pytest.raises(ValueError):
        build_restore2factory_command(
            ip="1.2.3.4", method=RevertMethod.FACTORY_IMAGE_RESTORE
        )


def test_recovery_entry_commands_shape():
    cmds = build_recovery_entry_commands("pl35x-nand:...")
    assert cmds[0].startswith("fw_setenv recovery_mtdparts ")
    assert cmds[1] == "miner run_recovery"


def test_recovery_path_never_emits_a_raw_nand_write():
    """Load-bearing.

    The recovery / revert-to-stock path must re-point the U-Boot recovery
    partition via fw_setenv and delegate the actual NAND rewrite to the Braiins
    recovery rootfs (`miner run_recovery` -> restore2factory) — it must NEVER
    issue a raw dd/nandwrite/flash_erase on the weak-ECC env/NAND from the operator
    host, which corrupts read+write and bit-rots at rest. Pin that neither the
    recovery-entry commands nor the restore2factory invocation contains one.
    """
    forbidden = ("nandwrite", "flash_erase", "dd if=", "dd of=", "mtd_debug write", "mtd_write")

    cmds = build_recovery_entry_commands("pl35x-nand:0x100000@0x0(boot)")
    assert any(c.startswith("fw_setenv recovery_mtdparts ") for c in cmds)
    assert any(c == "miner run_recovery" for c in cmds)
    for c in cmds:
        for bad in forbidden:
            assert bad not in c, f"recovery-entry command '{c}' issues a forbidden raw NAND write '{bad}'"

    for method, kw in [
        (RevertMethod.NAND_BACKUP_RESTORE, {"backup_dir": "backup/AA-2026"}),
        (RevertMethod.FACTORY_IMAGE_RESTORE, {"factory_image": "stock.tar.gz"}),
    ]:
        cmd = build_restore2factory_command(ip="1.2.3.4", method=method, **kw)
        assert "restore2factory.py" in cmd
        for bad in forbidden:
            assert bad not in cmd, f"restore2factory command issues a forbidden raw NAND write '{bad}'"


# --- planner: path A (NAND backup) -----------------------------------------

def test_plan_nand_backup_is_executable_ssh():
    plan = plan_revert_to_stock(
        ip="192.168.1.50",
        model="Antminer S9",
        has_nand_backup=True,
        backup_dir="backup/abc-2018/",
    )
    assert plan.method == RevertMethod.NAND_BACKUP_RESTORE
    assert plan.transport == RevertTransport.SSH_RECOVERY
    assert plan.executable is True
    assert plan.proof_ladder_state == PROOF_DRY_RUN_READY
    assert not plan.blockers
    # The restore2factory invocation is embedded in the restore_firmware step.
    restore_step = next(s for s in plan.steps if s.name == "restore_firmware")
    assert "restore2factory.py backup/abc-2018/ 192.168.1.50" in restore_step.command
    assert restore_step.destructive is True
    # Lands on the install-time backup, not necessarily a clean stock image.
    assert "backed up off this unit" in plan.lands_on


def test_plan_modern_model_with_backup_carries_live_validation_note():
    plan = plan_revert_to_stock(
        ip="203.0.113.79",
        model="Antminer S19j Pro",
        has_nand_backup=True,
        backup_dir="backup/s19-2024/",
    )
    assert plan.executable is True
    assert any("requiring live-hardware validation" in n for n in plan.notes)


# --- planner: path B (S9 factory image) ------------------------------------

def test_plan_factory_image_s9_executable():
    plan = plan_revert_to_stock(
        ip="10.0.0.9",
        model="Antminer S9j",
        has_nand_backup=False,
        factory_image="stock-s9.tar.gz",
    )
    assert plan.method == RevertMethod.FACTORY_IMAGE_RESTORE
    assert plan.transport == RevertTransport.SSH_RECOVERY
    assert plan.executable is True
    assert "clean stock Bitmain factory image" in plan.lands_on


def test_plan_factory_image_rejected_for_non_s9():
    plan = plan_revert_to_stock(
        ip="10.0.0.19",
        model="Antminer S19j Pro",
        has_nand_backup=False,
        factory_image="stock-s9.tar.gz",
    )
    assert plan.method == RevertMethod.TOOLBOX_GUI_REQUIRED
    assert plan.executable is False
    assert any(b.code == "factory_image_s9_only" for b in plan.blockers)
    assert plan.proof_ladder_state == PROOF_LOCAL_ARTIFACT_ONLY


# --- planner: blocked (no usable backup) -----------------------------------

def test_plan_no_backup_blocks_with_honest_message():
    plan = plan_revert_to_stock(
        ip="192.168.1.77",
        model="Antminer S19 Pro",
        has_nand_backup=False,
    )
    assert plan.method == RevertMethod.TOOLBOX_GUI_REQUIRED
    assert plan.transport == RevertTransport.TOOLBOX_GUI
    assert plan.executable is False
    blocker = next(b for b in plan.blockers if b.code == "no_nand_backup")
    assert "--no-nand-backup" in blocker.message
    # Toolbox-GUI guidance step present, but not an executable SSH path.
    assert any(s.name == "toolbox_uninstall" for s in plan.steps)


def test_plan_backup_flagged_but_dir_missing_blocks():
    plan = plan_revert_to_stock(
        ip="192.168.1.77",
        model="Antminer S9",
        has_nand_backup=True,
        backup_dir=None,
    )
    assert plan.executable is False
    assert any(b.code == "backup_dir_missing" for b in plan.blockers)


def test_plan_to_dict_is_serializable():
    plan = plan_revert_to_stock(
        ip="1.2.3.4", model="Antminer S9", has_nand_backup=True,
        backup_dir="backup/x/",
    )
    d = plan.to_dict()
    assert d["executable"] is True
    assert d["proof_ladder_state"] == PROOF_DRY_RUN_READY
    assert isinstance(d["steps"], list) and d["steps"]
    assert "method" in d and d["method"] == "nand_backup_restore"


# --- execution envelope: fail-closed ---------------------------------------

def test_execute_dry_run_never_contacts_and_is_ready():
    plan = plan_revert_to_stock(
        ip="1.2.3.4", model="Antminer S9", has_nand_backup=True,
        backup_dir="backup/x/",
    )
    res = asyncio.run(execute_revert_to_stock(plan, dry_run=True))
    assert res.success is True
    assert res.proof_ladder_state == PROOF_DRY_RUN_READY


def test_execute_without_confirm_is_confirmation_required():
    plan = plan_revert_to_stock(
        ip="1.2.3.4", model="Antminer S9", has_nand_backup=True,
        backup_dir="backup/x/",
    )
    res = asyncio.run(
        execute_revert_to_stock(plan, dry_run=False, skip_confirm=False)
    )
    assert res.success is False
    assert res.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED


def test_execute_non_executable_plan_refuses_local_artifact_only():
    plan = plan_revert_to_stock(
        ip="1.2.3.4", model="Antminer S19 Pro", has_nand_backup=False,
    )
    res = asyncio.run(
        execute_revert_to_stock(plan, dry_run=False, skip_confirm=True)
    )
    assert res.success is False
    assert res.proof_ladder_state == PROOF_LOCAL_ARTIFACT_ONLY


def test_execute_live_run_without_adapter_refuses_instead_of_raising():
    """The I05 transaction body replaced the NotImplementedError placeholder:
    a real run without a transport adapter now returns an honest refusal
    envelope (no exception, no contact) instead of raising."""
    plan = plan_revert_to_stock(
        ip="1.2.3.4", model="Antminer S9", has_nand_backup=True,
        backup_dir="backup/x/",
    )
    res = asyncio.run(
        execute_revert_to_stock(plan, dry_run=False, skip_confirm=True)
    )
    assert res.success is False
    assert res.proof_ladder_state == PROOF_LOCAL_ARTIFACT_ONLY
    assert "No on-device transport adapter" in res.error
    assert res.reboot_sent is False


def test_execute_with_model_adapter_runs_the_real_transaction(tmp_path):
    """With a StockRevertAdapter + verified backup + workspace, the executor
    drives the modeled revert end to end (Classic AML 7-MTD windows) and
    never claims rollback_committed before the post-reboot fingerprint."""
    from tests.revert_flash_model import build_installed_unit, FAMILIES

    adapter, source = build_installed_unit(
        FAMILIES["classic"], board_target="am3-s19jpro-aml",
        model="Antminer S19j Pro", compatible=["bitmain,amlogic-s19jpro"],
        mac="02:00:00:00:00:79",
        stock_env_entries=[("bootcmd", "run stock_boot"), ("upgrade_stage", "0")],
        third_party_env_entries=[("bootcmd", "run braiins_boot"),
                                 ("upgrade_stage", "2")],
        expected_stock_fingerprint="stock_bitmain_cgminer",
    )
    plan = plan_revert_to_stock(
        ip="203.0.113.79", model="Antminer S19j Pro", has_nand_backup=True,
        backup_dir="backup/2ce9c4aab53c-2026-09-11/",
    )
    res = asyncio.run(execute_revert_to_stock(
        plan, dry_run=False, skip_confirm=True, adapter=adapter, source=source,
        workspace=tmp_path / "ws",
    ))
    assert res.success is True
    assert res.proof_ladder_state == "stock_restored_boot_pending"
    assert res.reboot_sent is False
    assert res.fingerprint_after == "third-party"
    assert "operator reboot" in res.log
    # Windows restored to the exact factory bytes; env flipped to stock.
    assert adapter.nand.capture(6).equals(source.images[6])
    assert adapter.fw_printenv() == {"bootcmd": "run stock_boot",
                                     "upgrade_stage": "0"}

    # The reboot is the operator's action; confirmation is a separate
    # observed-fingerprint step that is the ONLY rollback_committed state.
    from dcent_toolbox.core import stock_revert_transaction as tx
    adapter.reboot()
    confirm = tx.confirm_stock_boot(
        adapter, tmp_path / "ws", observed_fingerprint="stock_bitmain_cgminer")
    assert confirm["proof_ladder_state"] == "rollback_committed_observed"


def test_execute_with_adapter_but_no_backup_refuses_without_mutation(tmp_path):
    from tests.revert_flash_model import build_installed_unit, FAMILIES

    adapter, _source = build_installed_unit(
        FAMILIES["classic"], board_target="am3-s19jpro-aml",
        model="Antminer S19j Pro", compatible=["bitmain,amlogic-s19jpro"],
        mac="02:00:00:00:00:79",
        stock_env_entries=[("bootcmd", "run stock_boot")],
        third_party_env_entries=[("bootcmd", "run braiins_boot")],
    )
    plan = plan_revert_to_stock(
        ip="203.0.113.79", model="Antminer S19j Pro", has_nand_backup=True,
        backup_dir="backup/2ce9c4aab53c-2026-09-11/",
    )
    # An executable plan, but the verified backup artifact itself is missing.
    res = asyncio.run(execute_revert_to_stock(
        plan, dry_run=False, skip_confirm=True, adapter=adapter, source=None,
        workspace=tmp_path / "ws",
    ))
    assert res.success is False
    assert res.proof_ladder_state == PROOF_LOCAL_ARTIFACT_ONLY
    assert "full-NAND backup" in res.error
    assert adapter.mutations == []  # refused before the first mutation


def test_default_passwords_and_user_match_braiins():
    assert br.BRAIINS_SSH_USER == "root"
    assert "" in br.BRAIINS_SSH_PASSWORDS and "root" in br.BRAIINS_SSH_PASSWORDS
