# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact AM2 identity survives detection, package gating and offline advice."""

import argparse
import shlex

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix
from dcent_toolbox.core.installer import InstallPlan
from dcent_toolbox.core.miner import FirmwareType, Miner, PlatformProfile
from dcent_toolbox.core.preflight import MinerState, detect_board_family, detect_board_target


SAME_BOARD_ALIASES = {
    "am2-s17p": "am2-s17",
    "am2-s19j": "am2-s19jpro-zynq",
}


def test_every_matrix_am2_identity_round_trips_without_base_model_collapse():
    for row in load_enablement_matrix():
        if row.board_target.startswith("am2-"):
            assert installer._canonical_board_target(row.board_target) == (
                SAME_BOARD_ALIASES.get(row.board_target, row.board_target)
            )


@pytest.mark.parametrize("target", [
    "am2-s19a", "am2-s19plus", "am2-s19proa", "am2-s19pro-hydro",
    "am2-s19j-classic", "am2-s21xp-hydro", "am2-s19-future-variant",
])
def test_explicit_hwid_cannot_be_replaced_by_a_coarse_model(target):
    state = MinerState(arch="armv7l", soc="zynq", hwid=target, model="Antminer S19")
    assert detect_board_target(state) == target
    assert installer._canonical_board_target(target) == target


@pytest.mark.parametrize(("model", "target"), [
    ("Antminer S17e", "am2-s17e"), ("Antminer S17 E", "am2-s17e"),
    ("Antminer T17e", "am2-t17e"), ("Antminer T17 E", "am2-t17e"),
    ("Antminer S17+", "am2-s17plus"), ("Antminer S17 Plus", "am2-s17plus"),
    ("Antminer T17+", "am2-t17plus"), ("Antminer T17 Plus", "am2-t17plus"),
    ("Antminer T17", "am2-t17"),
])
def test_human_model_is_discriminated_after_zynq_family_observation(model, target):
    state = MinerState(arch="armv7l", soc="zynq", model=model)
    assert detect_board_target(state) == target
    assert installer._canonical_board_target(model) == target


@pytest.mark.parametrize(("model", "target"), [
    ("Antminer S19a", "am2-s19a"), ("Antminer S19+", "am2-s19plus"),
    ("Antminer S19 A Pro", "am2-s19apro"), ("Antminer S19 Pro A", "am2-s19proa"),
    ("Antminer S19 Pro Hydro", "am2-s19pro-hydro"),
    ("Antminer S19 Pro Hyd.", "am2-s19pro-hydro"),
    ("Antminer S21 XP Hydro", "am2-s21xp-hydro"),
    ("Antminer S21+ Hydro", "am2-s21plus-hydro"),
    ("Antminer S21e XP Hydro", "am2-s21e-xp-hydro"),
    ("Antminer U3S21EXPH", "am2-u3s21exph"),
    ("Antminer S19 Pro+ Hydro", "am2-s19pro-plus-hydro"),
    ("Antminer S19j Classic", "am2-s19j-classic"),
])
def test_exact_human_longtail_model_joins_matrix_after_am2_observation(model, target):
    state = MinerState(arch="armv7l", soc="zynq", model=model)
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == target
    assert not installer._package_target_matches_detected("am2-s19", target)


def test_longtail_model_does_not_override_an_amlogic_controller():
    state = MinerState(arch="aarch64", soc="amlogic", model="Antminer S19+")
    assert not detect_board_target(state).startswith("am2-")


def test_unknown_zynq_model_still_does_not_select_am2():
    state = MinerState(arch="armv7l", soc="zynq", model="Antminer Future Hydro")
    assert detect_board_family(state) == "zynq-unknown"
    assert detect_board_target(state) == "unknown"


@pytest.mark.parametrize(("manifest", "detected"), [
    ("am2-s17p", "am2-s17e"), ("am2-t17", "am2-t17e"),
    ("am2-s19", "am2-s19a"), ("am2-s19", "am2-s19plus"),
    ("am2-s19pro", "am2-s19pro-hydro"),
    ("am2-s19j", "am2-s19j-classic"),
    ("am2-s19", "am2-s19-future-variant"),
])
def test_distinct_variant_cannot_pass_base_model_package_gate(manifest, detected):
    assert not installer._package_target_matches_detected(manifest, detected)
    assert not installer._package_target_matches_detected(detected, manifest)
    assert installer._package_target_matches_detected(detected, detected)


@pytest.mark.parametrize(("alias", "target"), [
    ("am2-s17p", "am2-s17"), ("am2-s17pro", "am2-s17"),
    ("am2-s17pro-zynq", "am2-s17"),
    ("am2-s19j", "am2-s19jpro-zynq"),
    ("am2-s19jpro", "am2-s19jpro-zynq"),
    ("am2-s19pro-zynq", "am2-s19pro"),
    ("am2-xil-s17", "am2-s17"), ("am2-xil-t17", "am2-t17"),
    ("am2-xil-s19", "am2-s19"), ("am2-xil-s19pro", "am2-s19pro"),
    ("am2-xil-s19jpro", "am2-s19jpro-zynq"),
])
def test_existing_exact_same_board_aliases_still_match(alias, target):
    assert installer._package_target_matches_detected(alias, target)


@pytest.mark.parametrize("target", ["am2-s17e", "am2-t17e", "am2-s19-future-variant"])
def test_identity_preservation_does_not_borrow_a_persistent_writer(target):
    plan = InstallPlan(
        miner=Miner(ip="192.0.2.1"), method=None, source_firmware="dcentos",
        board_family="am2", board_target=target,
    )
    assert installer._matched_install_support_fact(plan) is None


@pytest.mark.parametrize("target", [
    "am2-s17e", "am2-t17e", "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
    "am2-s19a", "am2-s19plus",
])
def test_offline_sd_hint_is_a_real_parser_accepted_inspection_command(target):
    from dcent_toolbox.cli.commands import sdcard

    plan = InstallPlan(
        miner=Miner(ip="192.0.2.1"), method=None, source_firmware="stock",
        board_family="am2", board_target=target,
    )
    hint = installer.external_media_inspection_hint(plan.board_family, plan.board_target)
    assert hint
    command = hint.split("`")[1]
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(shlex.split(command)[1:])
    assert args.board_target == target
    assert not getattr(args, "output", None)
    if getattr(args, "operation", "") != "inspect":
        assert args.sd_first_dry_run
    assert "--yes" not in command
    assert "--device" not in command
    assert plan.method is None


def test_sd_hint_requires_the_independent_external_media_policy(monkeypatch):
    plan = InstallPlan(
        miner=Miner(ip="192.0.2.1"), method=None, source_firmware="stock",
        board_family="am2", board_target="am2-s17e",
    )
    monkeypatch.setattr(installer, "policy_for", lambda target: None)
    assert installer.external_media_inspection_hint(plan.board_family, plan.board_target) == ""


@pytest.mark.parametrize("issue", ["closed", "auth-rejected"])
def test_missing_ssh_keeps_sd_inspection_visible_and_persistent_install_blocked(issue):
    miner = Miner(
        ip="192.0.2.1", model="Antminer T17e", firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am2", board_target="am2-t17e"),
    )
    plan = InstallPlan(
        miner=miner, method=None, source_firmware="stock",
        board_family="am2", board_target="am2-t17e",
    )
    result = installer._handle_missing_ssh_access(plan, issue=issue)
    assert result.board_target == "am2-t17e"
    assert any("sdcard bm1396 inspect" in warning for warning in result.warnings)
    assert result.blockers
    assert result.method is None
    assert result.planner_outcome != "supported"


@pytest.mark.parametrize("ambiguous", (False, True))
def test_missing_ssh_offers_local_stock_boot_inputs_for_an_exact_controller(monkeypatch, ambiguous):
    target = "am2-t19pro-hydro"
    miner = Miner(
        ip="192.0.2.1", model="Antminer T19 Pro Hydro", firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am2", board_target=target),
    )
    plan = InstallPlan(miner=miner, method=None, source_firmware="stock", board_family="am2", board_target=target)
    if ambiguous:
        monkeypatch.setattr(installer, "_attach_capability_profile", lambda plan: setattr(plan, "capability", {"status": "ambiguous"}))
    result = installer._handle_missing_ssh_access(plan, issue="auth-rejected")
    assert result.board_target == target and result.method is None
    assert result.planner_outcome != "supported"
    warnings = [warning for warning in result.warnings if "exact stock boot inputs" in warning]
    if ambiguous:
        assert not warnings
        return
    warning, = warnings
    assert f"sdcard install --board-target {target} --payload <stock.bmu> --dry-run" in warning
    assert "--device" not in warning and "--yes" not in warning
