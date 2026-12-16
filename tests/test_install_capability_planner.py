# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""create_install_plan uses the fail-closed capability profile (G3)."""

from __future__ import annotations

import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile


def _closed_ssh(monkeypatch):
    async def _ssh_open(_ip, timeout=3.0):
        return False

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)


def test_create_install_plan_s19j_pro_model_only_does_not_guess_amlogic(monkeypatch):
    _closed_ssh(monkeypatch)
    miner = Miner(
        ip="203.0.113.50",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(),
    )
    plan = asyncio.run(installer.create_install_plan(miner, package=None, password=""))
    assert plan.capability is not None
    assert plan.capability["status"] == "ambiguous"
    assert plan.prepare is not None
    assert plan.prepare["strategy"] == "observe"
    assert plan.prepare["execution_allowed"] is False
    assert plan.capability["identity"]["board_target"] == ""
    assert plan.board_target in ("", "unknown")
    assert plan.board_family in ("", "unknown")
    assert "amlogic-s19j" not in (plan.board_target or "")
    assert plan.planner_outcome != "supported"
    payload = plan.to_dict()
    assert payload["capability"]["status"] == "ambiguous"
    assert payload["artifact"]["status"] == "ambiguous"
    assert payload["artifact"]["expected_filenames"] == []
    assert payload["artifact"]["fetch"] is False
    assert payload["artifact"]["execution_allowed"] is False
    assert "--yes" not in (payload["artifact"].get("next_action") or "")
    assert "--yes" not in " ".join(plan.blockers)


def test_create_install_plan_s9_model_resolves_without_ssh(monkeypatch):
    _closed_ssh(monkeypatch)
    miner = Miner(
        ip="203.0.113.36",
        make=MinerMake.BITMAIN,
        model="Antminer S9",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(),
    )
    plan = asyncio.run(installer.create_install_plan(miner, package=None, password=""))
    assert plan.capability is not None
    assert plan.capability["identity"]["board_target"] == "am1-s9"
    assert plan.board_target == "am1-s9"
    assert plan.board_family == "am1"
    assert plan.capability["status"] == "beta"
    next_cmd = (plan.capability.get("next_action") or {}).get("command", "")
    assert "--yes" not in next_cmd
    assert "--plan" in next_cmd or "unlock" in " ".join(plan.blockers)


def test_create_install_plan_explicit_am2_target_is_not_rewritten_to_amlogic(monkeypatch):
    _closed_ssh(monkeypatch)
    miner = Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        platform=PlatformProfile(
            board_family="am2",
            board_target="am2-s19jpro-zynq",
        ),
    )
    plan = asyncio.run(installer.create_install_plan(miner, package=None, password=""))
    assert plan.board_target == "am2-s19jpro-zynq"
    assert plan.board_family == "am2"
    assert plan.capability["identity"]["asic"] == "BM1362"
    assert plan.capability["identity"]["board_target"] == "am2-s19jpro-zynq"


def test_create_install_plan_s19k_braiins_track1_not_stock_evidence_gap(monkeypatch):
    """Detect-authenticated Braiins S19k AML names Track1. Stock first-install
    refuse and a second planner SSH miss are not evidence-gap.
    """

    async def _ssh_open(_ip, timeout=3.0):
        return True

    async def _ssh_connect(_ip, password="", credentials=None, include_stock_s9_default=True):
        return None

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _ssh_connect)
    miner = Miner(
        ip="203.0.113.88",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=FirmwareType.BRAIINSOS,
        firmware_version="26.01-plus",
        ports_open=[80, 22, 4028],
        credentials=("root", ""),
        platform=PlatformProfile(
            board_family="amlogic",
            board_target="amlogic-s19k",
            asic="BM1366",
            firmware_family="braiinsos",
            capabilities=["detect", "auth-ssh"],
            evidence=["ssh:root@203.0.113.88", "ssh:soc=amlogic"],
        ),
    )
    plan = asyncio.run(
        installer.create_install_plan(
            miner,
            package=None,
            password="",
            route_id_override="braiinsos-amlogic-s19k-runtime",
        )
    )
    assert plan.board_target == "amlogic-s19k"
    assert plan.s19k_aml_install is not None
    assert plan.s19k_aml_install["track"] == "track1_braiins"
    assert plan.s19k_aml_install["route_id"] == "braiinsos-amlogic-s19k-runtime"
    assert plan.s19k_aml_install["flash_allowed"] is False
    assert plan.s19k_aml_install["execution_allowed"] is False
    assert plan.execution_mode == "runtime_only"
    assert plan.planner_outcome == "runtime-only"
    assert plan.route_id == "braiinsos-amlogic-s19k-runtime"
    joined = " ".join(plan.blockers)
    assert "credentials were rejected" not in joined
    assert "first_install status=" not in joined
    assert "--yes" not in joined
    assert "https://" not in joined
    assert "s21" not in (plan.route_id or "")


def test_s19k_track1_honesty_drops_empty_slot_eeprom_blocker():
    miner = Miner(
        ip="203.0.113.88",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.BRAIINSOS,
        credentials=("root", ""),
    )
    plan = installer.InstallPlan(
        miner=miner,
        method=None,
        source_firmware="braiinsos",
        board_target="amlogic-s19k",
        board_family="amlogic",
        s19k_aml_install={"track": "track1_braiins"},
        blockers=[
            "EEPROM at 0x50 untrusted header: XX XX",
            "Missing NAND tools: ubiupdatevol",
            "Persistent install blocked",
        ],
    )
    installer._apply_s19k_track1_runtime_honesty(plan)
    assert plan.blockers == []
    assert plan.execution_mode == "runtime_only"
