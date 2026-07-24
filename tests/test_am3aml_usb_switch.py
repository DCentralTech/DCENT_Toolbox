# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Tests for the post-2025 AML ``bitmain_usb_switch`` USB-download-mode unlock
planner (``core.am3aml_install.plan_uboot_usb_switch_unlock``).

Pure/offline: the planner contacts no device. These tests assert (a) it is
fail-closed on an un-identified board, (b) it emits the vendor USB-switch runbook
for a positively-identified Amlogic-AXG board, and (c) it never claims fleet
verification (OSINT-sourced) and never emits a raw-dd step.
"""
from __future__ import annotations

from dcent_toolbox.core.am3aml_install import (
    UBOOT_USB_SWITCH_ENV,
    ROUTE_UBOOT_USB_SWITCH,
    plan_uboot_usb_switch_unlock,
)


def test_env_var_constant():
    assert UBOOT_USB_SWITCH_ENV == "bitmain_usb_switch"
    assert ROUTE_UBOOT_USB_SWITCH.rank == 3  # stays a fallback, not preferred


def test_unidentified_board_is_refused_fail_closed():
    # A non-amlogic board (e.g. a Zynq S9) must be refused with no runbook.
    res = plan_uboot_usb_switch_unlock({"board_family": "xilinx", "model": "S9"})
    assert res["ok_to_proceed"] is False
    assert res["runbook"] == []
    assert any("BLOCKER" in g for g in res["gates"])
    assert res["device_contact"] == "none"


def test_amlogic_axg_board_gets_usb_switch_runbook():
    # A supported Amlogic-AXG SKU (S19K on the BHB56xx AXG controller).
    res = plan_uboot_usb_switch_unlock(
        {
            "board_family": "amlogic",
            "model": "Antminer S19K Pro",
            "board_target": "amlogic-s19k",
            "markers": ["axg_s400", "bhb56", "0x0811"],
        }
    )
    assert res["ok_to_proceed"] is True
    assert res["method"] == "am3aml-uboot-usb-switch"
    assert res["env_var"] == "bitmain_usb_switch"
    # Verify-first gates present + the runbook drives the vendor toggle.
    assert res["gates"], "verify-first gates must be present"
    joined = " ".join(res["runbook"]).lower()
    assert "bitmain_usb_switch" in joined
    assert "usb burning tool" in joined
    assert "saveenv" in joined


def test_never_claims_fleet_verification():
    res = plan_uboot_usb_switch_unlock(
        {"board_family": "amlogic", "model": "S19K", "board_target": "amlogic-s19k"}
    )
    # OSINT-sourced method: must never assert it is fleet-verified.
    assert res["verified_on_fleet"] is False


def test_runbook_never_raw_dds_the_env():
    res = plan_uboot_usb_switch_unlock(
        {"board_family": "amlogic", "model": "S19K", "board_target": "amlogic-s19k"}
    )
    joined = " ".join(res["runbook"]).lower()
    # The load-bearing NAND rule: fw_setenv path, never raw dd of /dev/nand_env.
    assert "dd " not in joined or "never raw-dd" in joined
    assert "fw_setenv" in joined or "setenv" in joined
