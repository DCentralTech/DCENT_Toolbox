# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed stock base-S19 first-install. Not Pro / j Pro / k / S21."""

from __future__ import annotations

import argparse
import json

import asyncio

from dcent_toolbox.core.installer import InstallPlan, execute_install
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile
from dcent_toolbox.core.stock_s19_first_install import (
    ROUTE_STOCK_AM2_S19,
    ROUTE_STOCK_AM2_S19JPRO,
    ROUTE_STOCK_AM2_S19PRO,
    SKU_BASE_S19,
    SKU_S19J_PRO,
    SKU_S19K,
    SKU_S19_PRO,
    SKU_S19_XP,
    SKU_S21,
    SKU_T19,
    SKU_T21,
    classify_s19_sku,
    first_install_write_block,
    plan_stock_s19_first_install_from_mapping,
)


def test_model_only_s19_is_ambiguous():
    plan = plan_stock_s19_first_install_from_mapping(
        {"ip": "203.0.113.40", "model": "Antminer S19", "firmware": "stock"}
    )
    assert plan.status == "ambiguous"
    assert plan.board_target == ""
    assert plan.route_id == ""
    assert plan.customer_writable is False
    assert plan.execution_allowed is False
    assert plan.inherits_s19pro is False
    assert "--yes" not in plan.next_action
    assert "fingerprint" in plan.next_action


def test_homer_am2_s19_refuses_pro_jpro_package_substitution():
    from dcent_toolbox.core.install_ux import build_homer_plan

    plan = build_homer_plan(
        "am2-s19",
        network_reachable=True,
        expected_filenames=(),
        artifact_status="missing",
    )
    firmware = next(s for s in plan.steps if s.title == "Get the right firmware")
    assert firmware.status == "blocked"
    assert "S19 Pro" in firmware.detail or "S19j" in firmware.detail
    assert "XIL3" in firmware.detail
    assert "--yes" not in plan.next_action


def test_homer_am2_s19_ignores_poisoned_pro_filename():
    from dcent_toolbox.core.install_ux import build_homer_plan

    plan = build_homer_plan(
        "am2-s19",
        network_reachable=True,
        expected_filenames=("DCENTOS_XIL3_S19jPro_beta20260617.tar",),
        artifact_status="missing",
    )
    firmware = next(s for s in plan.steps if s.title == "Get the right firmware")
    assert firmware.status == "blocked"
    assert "DCENTOS_XIL3" not in firmware.detail
    assert "S19j" in firmware.detail or "XIL3" in firmware.detail


def test_unique_am2_s19_is_named_evidence_gap():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "ip": "203.0.113.40",
            "model": "Antminer S19",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        }
    )
    assert plan.status == "evidence-gap"
    assert plan.board_target == "am2-s19"
    assert plan.route_id == ROUTE_STOCK_AM2_S19
    assert plan.customer_writable is False
    assert plan.execution_allowed is False
    assert plan.inherits_s19pro is False
    assert "fingerprint" in plan.next_action
    assert "install" not in plan.next_action
    assert "--yes" not in plan.next_action
    assert plan.lane == "first-install"
    assert "S19 Pro" in plan.reason or "S19j" in plan.reason


def test_s19pro_is_refused():
    plan = plan_stock_s19_first_install_from_mapping(
        {"board_target": "am2-s19pro", "model": "Antminer S19 Pro"}
    )
    assert plan.status == "refused"
    assert plan.route_id == ""
    assert plan.execution_allowed is False


def test_s19jpro_is_refused():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "model": "Antminer S19j Pro",
            "board_target": "am2-s19jpro-zynq",
            "board_family": "am2",
        }
    )
    assert plan.status == "refused"
    assert "S19j" in plan.reason
    assert plan.execution_allowed is False


def test_s19k_is_refused():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "model": "S19k Pro",
            "board_target": "amlogic-s19k",
            "board_family": "amlogic",
        }
    )
    assert plan.status == "refused"
    assert "S19k" in plan.reason
    assert plan.execution_allowed is False


def test_s21_is_refused():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "model": "Antminer S21",
            "board_target": "amlogic-s21",
            "board_family": "amlogic",
        }
    )
    assert plan.status == "refused"
    assert "S21" in plan.reason


def test_write_block_hits_evidence_gap_and_ambiguous_not_s9():
    assert first_install_write_block({"status": "evidence-gap", "reason": "gap"})
    assert first_install_write_block({"status": "ambiguous", "reason": "many boards"})
    assert first_install_write_block({"status": "unsupported"}) is None
    assert first_install_write_block(
        {"status": "unsupported"},
        capability={"customer_writable": False},
    )


def test_write_block_hits_refused_s21_and_s19pro_not_s19j_upgrade():
    assert first_install_write_block(
        {"status": "refused", "sku_class": "s21", "signed_package_status": "not-applicable"}
    )
    assert first_install_write_block(
        {"status": "refused", "sku_class": "s19-pro", "signed_package_status": "none"}
    )
    assert first_install_write_block(
        {
            "status": "refused",
            "sku_class": "s19j-pro",
            "signed_package_status": "named-not-stock-first-install",
        }
    ) is None


def _poison_stage(monkeypatch):
    async def _must_not_stage(**kwargs):
        raise AssertionError("stage writer ran despite first_install refuse")

    monkeypatch.setattr(
        "dcent_toolbox.core.stock_installer.install_stock_to_dcentos",
        _must_not_stage,
    )


def test_execute_install_am2_s19_refuses_yes(monkeypatch):
    _poison_stage(monkeypatch)
    plan = InstallPlan(
        miner=Miner(ip="203.0.113.40"),
        method=None,
        source_firmware="stock",
        board_family="am2",
        board_target="am2-s19",
    )
    plan.planner_outcome = "supported"
    plan.first_install = plan_stock_s19_first_install_from_mapping(
        {
            "ip": "203.0.113.40",
            "model": "Antminer S19",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        }
    ).to_dict()
    result = asyncio.run(execute_install(plan.miner, plan, package=None, password="x"))
    assert result.success is False
    assert "first_install" in (result.error or "")
    assert "refuses execution" in (result.error or "")


def test_execute_install_model_only_s19_refuses_yes(monkeypatch):
    _poison_stage(monkeypatch)
    plan = InstallPlan(
        miner=Miner(
            ip="203.0.113.41",
            make=MinerMake.BITMAIN,
            model="Antminer S19",
            firmware=FirmwareType.STOCK_BITMAIN,
            platform=PlatformProfile(),
        ),
        method=None,
        source_firmware="stock",
    )
    plan.planner_outcome = "supported"
    plan.first_install = plan_stock_s19_first_install_from_mapping(
        {"ip": "203.0.113.41", "model": "Antminer S19", "firmware": "stock"}
    ).to_dict()
    result = asyncio.run(execute_install(plan.miner, plan, package=None, password="x"))
    assert result.success is False
    assert "ambiguous" in (result.error or "")
    assert "refuses execution" in (result.error or "")


def test_execute_install_unstamped_s21_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.80",
        make=MinerMake.BITMAIN,
        model="Antminer S21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="amlogic", board_target="amlogic-s21"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-s21",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    assert first_install_write_block(
        None, miner=miner, board_target="amlogic-s21"
    )
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "first_install" in (result.error or "")
    assert "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_write_block_board_target_without_miner_still_refuses_t21():
    assert first_install_write_block(None, board_target="amlogic-t21")
    assert first_install_write_block(None, board_target="cv1835-s21")
    assert first_install_write_block(None, board_target="am1-s9") is None


def test_execute_install_unstamped_s9_is_not_s19_class_write_block(monkeypatch):
    miner = Miner(
        ip="203.0.113.36",
        make=MinerMake.BITMAIN,
        model="Antminer S9",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am1", board_target="am1-s9"),
    )
    assert (
        first_install_write_block(None, miner=miner, board_target="am1-s9")
        is None
    )


def test_execute_install_unstamped_s19k_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.78",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="amlogic", board_target="amlogic-s19k"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-s19k",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_resume_install_unstamped_s21_still_refuses(monkeypatch):
    from dcent_toolbox.core.installer import resume_install

    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.80",
        make=MinerMake.BITMAIN,
        model="Antminer S21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="amlogic", board_target="amlogic-s21"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-s21",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(resume_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")


def test_execute_install_unstamped_am2_s19_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.40",
        make=MinerMake.BITMAIN,
        model="Antminer S19",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am2", board_target="am2-s19"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="am2",
        board_target="am2-s19",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "first_install" in (result.error or "")
    assert "refuses execution" in (result.error or "")


def test_resume_install_am2_s19_refuses(monkeypatch):
    from dcent_toolbox.core.installer import resume_install

    _poison_stage(monkeypatch)
    plan = InstallPlan(
        miner=Miner(ip="203.0.113.40"),
        method=None,
        source_firmware="stock",
        board_family="am2",
        board_target="am2-s19",
    )
    plan.planner_outcome = "supported"
    plan.first_install = plan_stock_s19_first_install_from_mapping(
        {
            "ip": "203.0.113.40",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        }
    ).to_dict()
    result = asyncio.run(resume_install(plan.miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses execution" in (result.error or "")


def test_create_install_plan_am2_s19_is_blocked(monkeypatch):
    from dcent_toolbox.core import installer

    async def _ssh_open(_ip, timeout=3.0):
        return False

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    miner = Miner(
        ip="203.0.113.40",
        make=MinerMake.BITMAIN,
        model="Antminer S19",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am2", board_target="am2-s19"),
    )
    plan = asyncio.run(installer.create_install_plan(miner, package=None, password=""))
    assert plan.first_install is not None
    assert plan.first_install["status"] == "evidence-gap"
    assert plan.is_blocked
    assert any("first_install" in b for b in plan.blockers)
    assert "--yes" not in " ".join(plan.blockers)


def test_install_simple_am2_s19_json_is_plan_only(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am2-s19",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    fi = payload["first_install"]
    assert fi["status"] == "evidence-gap"
    assert fi["route_id"] == ROUTE_STOCK_AM2_S19
    assert fi["customer_writable"] is False
    assert fi["execution_allowed"] is False
    assert fi["inherits_s19pro"] is False
    assert "--yes" not in json.dumps(payload)
    assert fi["sku_class"] == SKU_BASE_S19
    assert fi["stock_route_id"] == ROUTE_STOCK_AM2_S19
    assert fi["signed_package_names"] == []
    assert fi["signed_package_status"] == "none"
    assert fi["no_customer_stock_capsule"] is True
    assert fi["inherits_s19jpro"] is False
    assert any("S19 Pro" in item or "S19j" in item for item in fi["required_next_observations"])


def test_classify_s19_sku_does_not_collapse_variants():
    assert classify_s19_sku(model="Antminer S19") == SKU_BASE_S19
    assert classify_s19_sku(board_target="am2-s19") == SKU_BASE_S19
    assert classify_s19_sku(model="Antminer S19 Pro") == SKU_S19_PRO
    assert classify_s19_sku(board_target="am2-s19pro") == SKU_S19_PRO
    assert classify_s19_sku(model="Antminer S19j Pro") == SKU_S19J_PRO
    assert classify_s19_sku(model="S19k Pro") == SKU_S19K
    assert classify_s19_sku(model="Antminer S19 XP") == SKU_S19_XP
    assert classify_s19_sku(model="Antminer S21") == SKU_S21
    assert classify_s19_sku(board_target="amlogic-s21") == SKU_S21
    assert classify_s19_sku(model="Antminer T21") == SKU_T21
    assert classify_s19_sku(board_target="amlogic-t21") == SKU_T21
    assert classify_s19_sku(board_target="cv1835-t21") == SKU_T21
    assert classify_s19_sku(board_target="t21-xil") == SKU_T21
    assert classify_s19_sku(board_target="cv1835-s21") == SKU_S21
    assert classify_s19_sku(board_target="s21-hydro-xil") == SKU_S21
    assert classify_s19_sku(model="Antminer T21") != SKU_S21
    assert classify_s19_sku(model="Antminer T19") == SKU_T19
    assert classify_s19_sku(board_target="cv1835-t19") == SKU_T19
    assert classify_s19_sku(board_target="am2-xil-t19") == SKU_T19


def test_model_only_s19_lists_candidate_families_and_no_package():
    plan = plan_stock_s19_first_install_from_mapping(
        {"ip": "203.0.113.40", "model": "Antminer S19", "firmware": "stock"}
    )
    assert plan.status == "ambiguous"
    assert plan.sku_class == SKU_BASE_S19
    assert plan.signed_package_names == ()
    assert plan.signed_package_status == "none"
    assert plan.no_customer_stock_capsule is True
    assert "am2" in plan.candidate_board_families
    assert plan.required_next_observations
    assert "--yes" not in plan.next_action


def test_s19pro_names_stock_gap_without_write_or_jpro_package():
    plan = plan_stock_s19_first_install_from_mapping(
        {"board_target": "am2-s19pro", "model": "Antminer S19 Pro"}
    )
    assert plan.status == "refused"
    assert plan.route_id == ""
    assert plan.sku_class == SKU_S19_PRO
    assert plan.stock_route_id == ROUTE_STOCK_AM2_S19PRO
    assert plan.execution_allowed is False
    assert plan.inherits_s19pro is False
    assert plan.inherits_s19jpro is False
    assert plan.no_customer_stock_capsule is True
    assert all("xil3" not in name.lower() for name in plan.signed_package_names)
    assert all("s19j" not in name.lower() for name in plan.signed_package_names)
    assert plan.lane == "first-install"
    assert first_install_write_block(plan.to_dict())


def test_s19jpro_names_stock_gap_and_does_not_write_block_upgrade_lane():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "model": "Antminer S19j Pro",
            "board_target": "am2-s19jpro-zynq",
            "board_family": "am2",
        }
    )
    assert plan.status == "refused"
    assert plan.sku_class == SKU_S19J_PRO
    assert plan.stock_route_id == ROUTE_STOCK_AM2_S19JPRO
    assert plan.execution_allowed is False
    assert plan.no_customer_stock_capsule is True
    assert plan.lane == "upgrade"
    assert first_install_write_block(plan.to_dict()) is None


def test_am2_s19_plus_s19pro_model_is_write_blocked():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "board_target": "am2-s19",
            "board_family": "am2",
            "model": "Antminer S19 Pro",
        }
    )
    assert plan.status in {"incomplete", "refused", "ambiguous"}
    assert plan.route_id == ""
    assert plan.execution_allowed is False
    assert plan.sku_class == SKU_S19_PRO
    assert plan.inherits_s19pro is False
    assert first_install_write_block(plan.to_dict())


def test_s19_xp_is_not_base_s19():
    plan = plan_stock_s19_first_install_from_mapping(
        {"model": "Antminer S19 XP", "firmware": "stock"}
    )
    assert plan.status in {"ambiguous", "incomplete"}
    assert plan.sku_class == SKU_S19_XP
    assert plan.execution_allowed is False
    assert plan.route_id == ""
    assert first_install_write_block(plan.to_dict())


def test_model_only_s19k_and_s21_stay_write_blocked():
    k = plan_stock_s19_first_install_from_mapping({"model": "S19k Pro"})
    assert k.status in {"ambiguous", "incomplete"}
    assert k.sku_class == SKU_S19K
    assert first_install_write_block(k.to_dict())
    s21 = plan_stock_s19_first_install_from_mapping({"model": "Antminer S21"})
    assert s21.status in {"ambiguous", "incomplete"}
    assert s21.sku_class == SKU_S21
    assert first_install_write_block(s21.to_dict())
    assert "s19k" not in (s21.reason + s21.sku_class).lower() or s21.sku_class == SKU_S21


def test_model_only_s19j_stays_ambiguous_write_block():
    plan = plan_stock_s19_first_install_from_mapping(
        {"model": "Antminer S19j Pro", "firmware": "stock"}
    )
    assert plan.status == "ambiguous"
    assert plan.sku_class == SKU_S19J_PRO
    assert plan.route_id == ""
    assert first_install_write_block(plan.to_dict())


def test_t21_is_refused_and_is_not_s21():
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "model": "Antminer T21",
            "board_target": "amlogic-t21",
            "board_family": "amlogic",
        }
    )
    assert plan.status == "refused"
    assert plan.sku_class == SKU_T21
    assert plan.sku_class != SKU_S21
    assert "T21" in plan.reason
    assert "S21" not in plan.reason
    assert plan.execution_allowed is False
    assert "--yes" not in plan.next_action
    assert first_install_write_block(plan.to_dict())


def test_leftover_s21_aliases_are_refused_write_block():
    for mapping, sku, needle in (
        (
            {
                "model": "Antminer S21",
                "board_target": "cv1835-s21",
                "board_family": "cv1835",
            },
            SKU_S21,
            "S21",
        ),
        (
            {
                "model": "Antminer S21 Hydro",
                "board_target": "s21-hydro-xil",
                "board_family": "am2",
            },
            SKU_S21,
            "S21",
        ),
        (
            {
                "model": "Antminer T21",
                "board_target": "cv1835-t21",
                "board_family": "cv1835",
            },
            SKU_T21,
            "T21",
        ),
        (
            {
                "model": "Antminer T21",
                "board_target": "t21-xil",
                "board_family": "am2",
            },
            SKU_T21,
            "T21",
        ),
        (
            {
                "model": "Antminer T19",
                "board_target": "cv1835-t19",
                "board_family": "cv1835",
            },
            SKU_T19,
            "T19",
        ),
        (
            {
                "model": "Antminer T19",
                "board_target": "am2-xil-t19",
                "board_family": "am2",
            },
            SKU_T19,
            "T19",
        ),
    ):
        plan = plan_stock_s19_first_install_from_mapping(mapping)
        assert plan.status == "refused", mapping
        assert plan.sku_class == sku
        assert needle in plan.reason
        assert plan.execution_allowed is False
        assert first_install_write_block(plan.to_dict())


def test_unsupported_block_sku_still_write_blocks():
    assert first_install_write_block(
        {
            "status": "unsupported",
            "sku_class": SKU_T21,
            "signed_package_status": "not-applicable",
        }
    )
    assert first_install_write_block(
        {
            "status": "unsupported",
            "sku_class": SKU_S21,
            "signed_package_status": "none",
        }
    )
    assert first_install_write_block({"status": "unsupported"}) is None


def test_model_only_t21_is_ambiguous_write_block_not_s19():
    plan = plan_stock_s19_first_install_from_mapping({"model": "Antminer T21"})
    assert plan.status == "ambiguous"
    assert plan.sku_class == SKU_T21
    assert "T21" in plan.reason
    assert "S19 name" not in plan.reason
    assert first_install_write_block(plan.to_dict())
    miner = Miner(
        ip="203.0.113.91",
        make=MinerMake.BITMAIN,
        model="Antminer T21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(),
    )
    assert first_install_write_block(None, miner=miner)


def test_execute_install_unstamped_t21_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.91",
        make=MinerMake.BITMAIN,
        model="Antminer T21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="amlogic", board_target="amlogic-t21"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-t21",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    assert first_install_write_block(
        None, miner=miner, board_target="amlogic-t21"
    )
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "first_install" in (result.error or "") or "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_execute_install_unstamped_cv1835_s21_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.82",
        make=MinerMake.BITMAIN,
        model="Antminer S21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="cv1835", board_target="cv1835-s21"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="cv1835",
        board_target="cv1835-s21",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_execute_install_unstamped_s21_hydro_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.83",
        make=MinerMake.BITMAIN,
        model="Antminer S21 Hydro",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="am2", board_target="s21-hydro-xil"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="am2",
        board_target="s21-hydro-xil",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_execute_install_unstamped_t19_still_refuses(monkeypatch):
    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.92",
        make=MinerMake.BITMAIN,
        model="Antminer T19",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="cv1835", board_target="cv1835-t19"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="cv1835",
        board_target="cv1835-t19",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(execute_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")
    assert "Persistent install requires a firmware package" not in (result.error or "")


def test_resume_install_unstamped_t21_still_refuses(monkeypatch):
    from dcent_toolbox.core.installer import resume_install

    _poison_stage(monkeypatch)
    miner = Miner(
        ip="203.0.113.91",
        make=MinerMake.BITMAIN,
        model="Antminer T21",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(board_family="amlogic", board_target="amlogic-t21"),
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-t21",
    )
    plan.planner_outcome = "supported"
    plan.first_install = None
    result = asyncio.run(resume_install(miner, plan, package=None, password="x"))
    assert result.success is False
    assert "refuses" in (result.error or "")


def test_stock_am2_s19_capsule_stays_empty_and_does_not_inherit_xil3():
    from dcent_toolbox.core.stock_s19_first_install import _signed_package_names

    assert _signed_package_names("am2-s19") == ()
    plan = plan_stock_s19_first_install_from_mapping(
        {
            "ip": "203.0.113.40",
            "model": "Antminer S19",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        }
    )
    assert plan.status == "evidence-gap"
    assert plan.signed_package_names == ()
    assert plan.signed_package_status == "none"
    assert plan.no_customer_stock_capsule is True
    assert all("xil3" not in name.lower() for name in plan.signed_package_names)
    assert all("s19j" not in name.lower() for name in plan.signed_package_names)
    assert all("s19pro" not in name.lower() for name in plan.signed_package_names)
    assert first_install_write_block(plan.to_dict())


def test_homer_t21_and_leftover_s21_refuse_stock_capsule():
    from dcent_toolbox.core.install_ux import build_homer_plan

    for board in ("amlogic-t21", "cv1835-s21", "s21-hydro-xil"):
        plan = build_homer_plan(
            board,
            network_reachable=True,
            expected_filenames=("dcentos-sysupgrade-am3-t21.tar",),
            artifact_status="missing",
        )
        firmware = next(s for s in plan.steps if s.title == "Get the right firmware")
        assert firmware.status == "blocked"
        assert "first-install" in firmware.detail.lower() or "not S19" in firmware.detail
        assert "Need a local signed package named" not in firmware.detail
        assert "--yes" not in plan.next_action
