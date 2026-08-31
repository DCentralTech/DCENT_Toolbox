"""Unit tests for the Wave-3 locked-stock install vector planners.

All offline, no network, no real hardware, no serial/USB. These assert the
command-construction + planning + proof-ladder logic and the confirmation gate.
"""

from __future__ import annotations

from datetime import date

import pytest

from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)
from dcent_toolbox.locked_install.amlogic_otg_unlock import (
    AMLOGIC_LOCK_START,
    AMLOGIC_USB_BLOCK_START,
    PRE_LOCK_RECOVERY_WINDOWS,
    AmlogicUnlockContext,
    OtgSubRail,
    OtgUnlockVerdict,
    build_aml_burn_tool_argv,
    build_aml_sdc_burn_ini,
    classify_otg_unlock,
    plan_amlogic_otg_unlock,
    recovery_date_is_pre_lock,
    render_aml_burn_tool_cmdline,
)
from dcent_toolbox.locked_install.uboot_console import (
    UartBoardClass,
    build_fw_setenv_argv,
    build_root_shell_envflip,
    build_tftp_boot_without_flash,
    get_uart_pinout,
    plan_uboot_console_session,
)
from dcent_toolbox.locked_install.zynq_unlock_state import (
    RouteState,
    ZynqFwGen,
    assess_routes,
    recommend_cascade,
    unlocker2_iv_derivation_closed,
)


# --------------------------------------------------------------------------
# Amlogic OTG downgrade-unlock
# --------------------------------------------------------------------------


def test_amlogic_pre_lock_is_not_locked():
    ctx = AmlogicUnlockContext(ip="10.0.0.1", board_variant="C76",
                               stock_fw_date=date(2023, 6, 1))
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.NOT_LOCKED
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.proof_ladder_state == PROOF_PLAN_ONLY
    assert plan.chains_into == ""


def test_amlogic_locked_window_is_otg_unlockable():
    ctx = AmlogicUnlockContext(ip="10.0.0.2", board_variant="C81",
                               miner_model="S21",
                               stock_fw_date=date(2024, 7, 1),
                               recovery_image_path="/tmp/s21-prelock.img",
                               recovery_image_model="S21")
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.UNLOCKABLE_OTG
    plan = plan_amlogic_otg_unlock(ctx)
    # Default = confirmation required (destructive), not auto-ready.
    assert plan.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED
    assert plan.confirmation_state == "required"
    assert plan.sub_rail is OtgSubRail.SD_OTG_CARD_FLASH  # no burn parts → card flash
    # OTG evidence never selects a persistent writer.
    assert plan.chains_into == ""
    # The live boundary is named in the final step.
    assert any(LIVE_EXECUTION_BOUNDARY in s.title for s in plan.steps)
    # A destructive step exists and is flagged.
    assert any(s.destructive for s in plan.steps)


@pytest.mark.parametrize(
    "target_model,recovery_model",
    [
        ("S19k Pro", "S19k Pro"),
        ("Antminer S19K PRO", "s19k-pro"),
        ("Bitmain S19K Pro", "19k pro"),
        ("S21", "S19k Pro"),
    ],
)
def test_s19k_otg_is_evidence_only_without_validated_a113d_bundle(
    target_model, recovery_model
):
    ctx = AmlogicUnlockContext(
        ip="10.0.0.19",
        board_variant="C81",
        miner_model=target_model,
        stock_fw_date=date(2024, 7, 1),
        recovery_image_path="/tmp/s19k-named.img",
        recovery_image_model=recovery_model,
        burn_image_parts=(("bootloader", "u-boot.bin"),),
    )
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.EVIDENCE_GAP
    plan = plan_amlogic_otg_unlock(ctx, confirm=True)
    assert plan.verdict is OtgUnlockVerdict.EVIDENCE_GAP
    assert plan.proof_ladder_state == PROOF_EVIDENCE_GAP
    assert plan.device_contact == "none"
    assert plan.sub_rail is None
    assert plan.chains_into == ""
    evidence = " ".join((*plan.caveats, plan.detail)).lower()
    assert "zynq" in evidence
    assert "a113d" in evidence
    assert "full erase" in evidence
    with pytest.raises(ValueError, match="evidence-only"):
        build_aml_burn_tool_argv(ctx)


def test_amlogic_confirm_flips_to_dry_run_ready_not_executed():
    ctx = AmlogicUnlockContext(ip="10.0.0.2", board_variant="C81",
                               stock_fw_date=date(2024, 7, 1),
                               recovery_image_path="/tmp/x.img")
    plan = plan_amlogic_otg_unlock(ctx, confirm=True)
    assert plan.proof_ladder_state == PROOF_DRY_RUN_READY
    assert plan.confirmation_state == "acknowledged_yes"
    # device_contact stays none — confirm does NOT execute.
    assert plan.device_contact == "none"


def test_amlogic_sept_2025_is_blocked_usb_fused():
    ctx = AmlogicUnlockContext(ip="10.0.0.3", board_variant="CBE",
                               stock_fw_date=date(2025, 10, 1))
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.BLOCKED_USB_FUSED
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.proof_ladder_state == PROOF_BLOCKED
    assert "swap" in plan.chains_into


def test_amlogic_usb_absent_is_blocked_regardless_of_date():
    ctx = AmlogicUnlockContext(ip="10.0.0.4", stock_fw_date=date(2024, 5, 1),
                               micro_usb_present=False)
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.BLOCKED_USB_FUSED


def test_amlogic_unknown_date_is_evidence_gap_never_optimistic():
    ctx = AmlogicUnlockContext(ip="10.0.0.5", stock_fw_date=None)
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.EVIDENCE_GAP
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.proof_ladder_state == PROOF_EVIDENCE_GAP


def test_amlogic_world_mode_selected_when_burn_parts_present():
    ctx = AmlogicUnlockContext(
        ip="10.0.0.6", board_variant="C81", stock_fw_date=date(2024, 7, 1),
        recovery_image_path="/tmp/prelock.img",
        burn_image_parts=(("bootloader", "u-boot.bin"), ("rootfs", "rootfs.img")),
    )
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.sub_rail is OtgSubRail.AML_BURN_TOOL_WORLD_MODE
    ini = build_aml_sdc_burn_ini(ctx)
    assert "bootloader = u-boot.bin" in ini
    assert "rootfs = rootfs.img" in ini


def test_amlogic_burn_argv_is_list_and_quotes_safely():
    ctx = AmlogicUnlockContext(ip="10.0.0.7", board_variant="C81",
                               recovery_image_path="/tmp/a b/prelock.img")
    argv = build_aml_burn_tool_argv(ctx, wipe=True)
    assert isinstance(argv, list)
    assert argv[0] == "aml_burn_tool"
    assert "/tmp/a b/prelock.img" in argv
    assert "-w" in argv and "1" in argv
    rendered = render_aml_burn_tool_cmdline(ctx, wipe=True)
    # space in the path must be quoted in the rendered cmdline.
    assert "'/tmp/a b/prelock.img'" in rendered


def test_amlogic_burn_argv_refuses_without_image():
    ctx = AmlogicUnlockContext(ip="10.0.0.8", recovery_image_path="")
    with pytest.raises(ValueError):
        build_aml_burn_tool_argv(ctx)


# --------------------------------------------------------------------------
# ePIC-derived corrections (2026-06-02): two pre-lock windows, slot-less rail,
# running-fw-state nuance, anti-rollback risk. BRICK-SAFETY UNCHANGED — these
# improve accuracy/honesty, never loosen a safety gate.
# --------------------------------------------------------------------------


# --- Correction #1: Sept-2025+ stock STILL BLOCKED, enum name stable ---------


def test_sept2025_stock_still_hard_blocked_enum_name_stable():
    # The accuracy/honesty fix must NOT loosen the verdict: a unit RUNNING
    # Sept-2025+ STOCK is still BLOCKED (board-swap / bench-gated eMMC only).
    ctx = AmlogicUnlockContext(ip="10.1.0.1", board_variant="CBE",
                               running_firmware="stock",
                               stock_fw_date=date(2025, 10, 1))
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.BLOCKED_USB_FUSED
    # enum string value stays stable for consumers/tests keying on it.
    assert OtgUnlockVerdict.BLOCKED_USB_FUSED.value == "blocked_usb_fused"
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.proof_ladder_state == PROOF_BLOCKED
    assert "swap" in plan.chains_into
    # Mechanism is bench-gated, anti-rollback risk surfaced.
    joined = " ".join(plan.caveats).lower()
    assert "bench proof" in joined
    assert "anti-rollback" in joined
    # No longer asserts eFuse-as-fact; "conservative assumption" framing only.
    assert "conservative assumption" in joined


def test_sept2025_stock_no_default_micro_usb_still_blocked_by_explicit_fuse():
    # An explicitly-fused-off board (micro_usb_present=False) stays BLOCKED
    # regardless of date — unchanged safety behaviour.
    ctx = AmlogicUnlockContext(ip="10.1.0.2", stock_fw_date=date(2024, 5, 1),
                               micro_usb_present=False)
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.BLOCKED_USB_FUSED


# --- Correction #2: BOTH pre-lock recovery windows are valid -----------------


def test_recovery_date_is_pre_lock_accepts_both_windows():
    # Window A: pre-Mar-2024.
    assert recovery_date_is_pre_lock(date(2023, 6, 1)) is True
    assert recovery_date_is_pre_lock(date(2024, 2, 28)) is True
    # Window B: Jul-2024 .. Feb-2025.
    assert recovery_date_is_pre_lock(date(2024, 7, 1)) is True
    assert recovery_date_is_pre_lock(date(2025, 2, 28)) is True
    # The gap between the windows (Mar-2024..Jun-2024) is NOT a recovery target.
    assert recovery_date_is_pre_lock(date(2024, 5, 1)) is False
    # After the second window closes (Mar-2025+) is NOT pre-lock.
    assert recovery_date_is_pre_lock(date(2025, 3, 1)) is False
    # Unknown date is conservatively NOT pre-lock (fail-closed).
    assert recovery_date_is_pre_lock(None) is False


def test_pre_lock_recovery_windows_constant_shape():
    # Two windows, second strictly after the lock cutover (the new info).
    assert len(PRE_LOCK_RECOVERY_WINDOWS) == 2
    (a_lo, a_hi), (b_lo, b_hi) = PRE_LOCK_RECOVERY_WINDOWS
    assert a_lo is None and a_hi == AMLOGIC_LOCK_START
    assert b_lo > AMLOGIC_LOCK_START
    assert b_hi <= AMLOGIC_USB_BLOCK_START


def test_jul2024_feb2025_board_not_misclassified_as_permanently_locked():
    # A board whose CURRENT stock sits in the Jul-2024..Feb-2025 window is still
    # below the Sept-2025 block → UNLOCKABLE_OTG (recoverable), NOT blocked.
    ctx = AmlogicUnlockContext(ip="10.1.0.3", board_variant="C81",
                               miner_model="S21",
                               running_firmware="stock",
                               stock_fw_date=date(2024, 9, 1),
                               recovery_image_path="/tmp/prelock.img",
                               recovery_image_model="S21")
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.UNLOCKABLE_OTG
    plan = plan_amlogic_otg_unlock(ctx)
    # Step-1 documents BOTH valid downgrade windows.
    step1 = next(s for s in plan.steps if s.order == 1)
    assert "Jul-2024" in step1.detail and "Feb-2025" in step1.detail


def test_unlockable_plan_caveats_mention_both_windows_and_anti_rollback():
    ctx = AmlogicUnlockContext(ip="10.1.0.4", board_variant="C81",
                               miner_model="S21",
                               stock_fw_date=date(2024, 7, 1),
                               recovery_image_path="/tmp/prelock.img",
                               recovery_image_model="S21")
    plan = plan_amlogic_otg_unlock(ctx)
    joined = " ".join(plan.caveats).lower()
    assert "jul-2024" in joined and "feb-2025" in joined
    assert "anti-rollback" in joined


# --- Correction #3: slot-less A113D routes to world-mode, not SD -------------


def test_slotless_a113d_cbe_routes_to_world_mode_not_sd():
    # The fused/late-generation CBE A113D class has NO microSD slot → the
    # SD/OTG card-flash sub-rail is structurally invalid → world-mode (eMMC).
    ctx = AmlogicUnlockContext(ip="10.1.0.5", board_variant="CBE",
                               miner_model="S21",
                               stock_fw_date=date(2024, 7, 1),
                               recovery_image_path="/tmp/prelock.img",
                               recovery_image_model="S21")
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.sub_rail is OtgSubRail.AML_BURN_TOOL_WORLD_MODE


def test_has_sd_slot_false_routes_to_world_mode_even_for_c81():
    # Explicit has_sd_slot=False overrides the older SD-equipped default.
    ctx = AmlogicUnlockContext(ip="10.1.0.6", board_variant="C81",
                               miner_model="S19j Pro",
                               stock_fw_date=date(2024, 7, 1),
                               has_sd_slot=False,
                               recovery_image_path="/tmp/prelock.img",
                               recovery_image_model="S19j Pro")
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.sub_rail is OtgSubRail.AML_BURN_TOOL_WORLD_MODE


def test_sd_equipped_class_keeps_card_flash_default():
    # The older SD-equipped C76/C81/C83 class still defaults to the no-PC
    # SD/OTG card-flash sub-rail (no regression).
    ctx = AmlogicUnlockContext(ip="10.1.0.7", board_variant="C76",
                               miner_model="S19j Pro",
                               stock_fw_date=date(2024, 7, 1),
                               recovery_image_path="/tmp/prelock.img",
                               recovery_image_model="S19j Pro")
    plan = plan_amlogic_otg_unlock(ctx)
    assert plan.sub_rail is OtgSubRail.SD_OTG_CARD_FLASH


# --- Correction #4: running-fw-state nuance — custom-fw NOT auto-blocked -----


def test_custom_firmware_board_not_auto_blocked_by_sept2025_date():
    # A board on CUSTOM firmware is microSD/OTG-recoverable with an old Bitmain
    # image — a Sept-2025+ manufacture/date heuristic must NOT auto-BLOCK it.
    for fw in ("vnish", "braiinsos", "luxos", "dcentos", "custom"):
        ctx = AmlogicUnlockContext(ip="10.1.0.8", board_variant="C81",
                                   running_firmware=fw,
                                   stock_fw_date=date(2025, 10, 1))
        assert classify_otg_unlock(ctx) is OtgUnlockVerdict.UNLOCKABLE_OTG, fw


def test_custom_firmware_board_unknown_date_is_unlockable_not_evidence_gap():
    # Custom-fw board with no resolvable stock date is already opened — the
    # card-recovery rail is live → unlockable, not an evidence gap.
    ctx = AmlogicUnlockContext(ip="10.1.0.9", board_variant="C81",
                               running_firmware="vnish", stock_fw_date=None)
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.UNLOCKABLE_OTG


def test_stock_board_sept2025_still_blocked_running_fw_does_not_open_it():
    # Defense: a STOCK-running Sept-2025+ board is NOT opened by the nuance.
    ctx = AmlogicUnlockContext(ip="10.1.0.10", board_variant="CBE",
                               running_firmware="stock_bitmain",
                               stock_fw_date=date(2025, 10, 1))
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.BLOCKED_USB_FUSED


def test_stock_board_unknown_date_stays_evidence_gap():
    # No running-fw signal + unknown date → still EVIDENCE_GAP (unchanged).
    ctx = AmlogicUnlockContext(ip="10.1.0.11", board_variant="C81",
                               stock_fw_date=None)
    assert classify_otg_unlock(ctx) is OtgUnlockVerdict.EVIDENCE_GAP


# --------------------------------------------------------------------------
# U-Boot UART console
# --------------------------------------------------------------------------


def test_uart_pinout_table_bb18_safe_wiring():
    pin = get_uart_pinout(UartBoardClass.AM335X_BB18)
    assert pin.header_label == "J1"
    assert pin.baud == 115200
    assert pin.voltage == "3.3V"
    wiring = pin.crossover_wiring()
    # VCC must be explicitly NOT connected.
    assert any("DO NOT CONNECT" in w for w in wiring)
    # TX/RX must be crossed.
    assert any("TX" in w and "board RX" in w for w in wiring)


def test_uart_pinout_table_covers_all_classes():
    for bc in UartBoardClass:
        pin = get_uart_pinout(bc)
        assert pin.board_class is bc
        assert "GND" in pin.pin_order


def test_root_shell_oneshot_is_non_destructive():
    seq = build_root_shell_envflip(save=False)
    assert seq.destructive is False
    assert any("init=/bin/sh" in c for c in seq.commands)
    assert "saveenv" not in " ".join(seq.commands)


def test_root_shell_persistent_is_destructive():
    seq = build_root_shell_envflip(save=True)
    assert seq.destructive is True
    assert "saveenv" in seq.commands


def test_tftp_boot_without_flash_never_writes_storage():
    seq = build_tftp_boot_without_flash(serverip="192.168.1.100",
                                        ipaddr="192.168.1.200")
    assert seq.destructive is False
    joined = " ".join(seq.commands)
    assert "tftpboot" in joined and "bootm" in joined
    # boot-without-flash: no nand/mmc write.
    assert "nand write" not in joined and "mmc write" not in joined


def test_fw_setenv_argv_is_list_and_validates():
    argv = build_fw_setenv_argv("bootcmd", "run sdboot")
    assert argv == ["fw_setenv", "bootcmd", "run sdboot"]
    with pytest.raises(ValueError):
        build_fw_setenv_argv("", "x")


def test_uboot_plan_default_requires_confirmation_and_no_contact():
    plan = plan_uboot_console_session(UartBoardClass.AM335X_BB18)
    assert plan.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED
    assert plan.device_contact == "none"
    # Default sequences are the non-destructive levers only.
    assert all(not s.destructive for s in plan.sequences)
    d = plan.to_dict()
    assert d["terminal"]["mode"] == "8N1"
    assert d["terminal"]["interrupt_keystroke"] == "SPACE"


def test_uboot_plan_confirm_is_dry_run_ready_not_executed():
    plan = plan_uboot_console_session(UartBoardClass.AM335X_BB18, confirm=True)
    assert plan.proof_ladder_state == PROOF_DRY_RUN_READY
    assert plan.confirmation_state == "acknowledged_yes"


# --------------------------------------------------------------------------
# Zynq July-2019+ unlock state assessor
# --------------------------------------------------------------------------


def test_iv_derivation_gap_is_closed():
    # CRACKED 2026-06-02: the VNish Unlocker2 signature.exe first-stage payload
    # was decrypted to a verified tar.gz (unlocks.unlocker2_decrypt), so the
    # gate is now closed → runme patcher is PROVEN/WORKING.
    assert unlocker2_iv_derivation_closed() is True


def test_gen1_cgi_overwrite_works():
    routes = {a.route_id: a for a in assess_routes(ZynqFwGen.GEN1_NO_SIG)}
    assert routes["cgi_overwrite"].state is RouteState.WORKING
    cas = recommend_cascade(ZynqFwGen.GEN1_NO_SIG)
    assert cas.ordered_routes[0] == "cgi_overwrite"
    assert cas.ordered_routes[-1] == "sd_boot"


def test_gen2_cgi_overwrite_patched_runme_proven_ping_leads():
    routes = {a.route_id: a for a in assess_routes(ZynqFwGen.GEN2_SHELL_RSA)}
    assert routes["cgi_overwrite"].state is RouteState.PATCHED
    # runme is now WORKING (PROVEN) — IV/salt/password derivation cracked
    # 2026-06-02; no residual gap remains.
    assert routes["runme_patcher"].state is RouteState.WORKING
    assert routes["runme_patcher"].residual_gap == ""
    # ping injection is the strongest remote vector and does not reboot.
    assert routes["ping_injection"].state is RouteState.WORKING
    assert routes["ping_injection"].triggers_reboot is False
    cas = recommend_cascade(ZynqFwGen.GEN2_SHELL_RSA)
    assert cas.ordered_routes[0] == "ping_injection"
    assert "sd_boot" in cas.ordered_routes


def test_gen2_sd_boot_is_hardware_fallback_working():
    routes = {a.route_id: a for a in assess_routes(ZynqFwGen.GEN2_SHELL_RSA)}
    assert routes["sd_boot"].state is RouteState.WORKING
    assert "RSA_EN" in routes["sd_boot"].summary


def test_unknown_gen_leads_with_sd_and_is_evidence_gap():
    cas = recommend_cascade(ZynqFwGen.UNKNOWN)
    assert cas.ordered_routes[0] == "sd_boot"
    assert cas.proof_ladder_state == PROOF_EVIDENCE_GAP


def test_cascade_to_dict_is_serializable():
    cas = recommend_cascade(ZynqFwGen.GEN2_SHELL_RSA)
    d = cas.to_dict()
    assert d["device_contact"] == "none"
    assert isinstance(d["assessments"], list)
