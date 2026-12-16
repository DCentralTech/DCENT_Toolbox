# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-only Prepare/Unlock stage — consumes the fail-closed capability profile."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.core.device_capabilities import observations_from_mapping
from dcent_toolbox.core.prepare_access import (
    PREPARE_STATE_BLOCKED,
    PREPARE_STATE_DRY_RUN_READY,
    PREPARE_STATE_NOT_NEEDED,
    PREPARE_STATE_OBSERVE,
    plan_access_preparation,
    plan_access_preparation_from_mapping,
)


FIXTURE_AM2 = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_am2.json"
FIXTURE_MODEL = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_model_only.json"


def test_s9_stock_no_ssh_plans_zynq_cascade_without_yes():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.36",
        "model": "Antminer S9",
        "firmware": "stock",
        "ssh_authenticated": False,
        "ssh_port_open": False,
        "ports": [80],
    })
    assert plan.state == PREPARE_STATE_DRY_RUN_READY
    assert plan.strategy == "stock-ssh-enable"
    assert plan.execution_allowed is False
    assert plan.destructive is False
    assert "--yes" not in plan.command
    assert "--plan" in plan.command
    ids = [m["id"] for m in plan.methods]
    assert ids == ["pre-july", "july2019", "config-restore", "ping", "hostname"]


def test_s19j_pro_model_only_does_not_plan_generic_unlock():
    raw = json.loads(FIXTURE_MODEL.read_text(encoding="utf-8"))
    plan = plan_access_preparation_from_mapping(raw)
    assert plan.state == PREPARE_STATE_OBSERVE
    assert plan.strategy == "observe"
    assert "unlock" not in plan.command
    assert "--yes" not in plan.command
    assert plan.methods == ()


def test_s19j_pro_am2_stock_plans_unlock_not_amlogic_otg():
    raw = json.loads(FIXTURE_AM2.read_text(encoding="utf-8"))
    plan = plan_access_preparation_from_mapping(raw)
    assert plan.strategy == "stock-ssh-enable"
    assert "amlogic-unlock" not in plan.command
    assert "--plan" in plan.command
    assert "--yes" not in plan.command


def test_s19k_amlogic_stock_refuses_unproven_otg_and_web_cascade():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.78",
        "model": "S19k Pro",
        "board_family": "amlogic",
        "firmware": "stock",
        "ssh_authenticated": False,
        "ssh_port_open": False,
    })
    assert plan.state == PREPARE_STATE_BLOCKED
    assert plan.strategy == "s19k-aml-access-evidence-gap"
    assert "amlogic-unlock" not in plan.command
    assert "board-advisor --board-target am3-s19k" in plan.command
    assert "unlock 203.0.113.78 --plan" not in plan.command
    assert "--yes" not in plan.command


def test_s9_pre_july_firmware_recommends_cgi_not_yes():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.36",
        "model": "Antminer S9",
        "firmware": "stock",
        "firmware_version": "Tue May 14 11:00:00 CST 2019",
        "ssh_authenticated": False,
        "ssh_port_open": False,
        "ports": [80],
    })
    assert plan.state == PREPARE_STATE_DRY_RUN_READY
    assert plan.recommended_method == "pre-july"
    assert plan.verdict == "FLASHABLE"
    assert "--method pre-july" in plan.command
    assert "--yes" not in plan.command
    roles = {m["id"]: m["role"] for m in plan.methods}
    assert roles["pre-july"] == "recommended"
    assert roles["july2019"] == "fallback"


def test_s9_july31_firmware_recommends_runme_not_yes():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.36",
        "model": "Antminer S9",
        "firmware": "stock",
        "firmware_version": "Wed Jul 31 16:18:27 CST 2019",
        "ssh_authenticated": False,
        "ssh_port_open": False,
        "ports": [80],
    })
    assert plan.recommended_method == "july2019"
    assert plan.verdict == "CONDITIONAL"
    assert "--method july2019" in plan.command
    assert "--yes" not in plan.command


def test_s9_aug_2019_redirects_to_sd_not_web_unlock():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.36",
        "model": "Antminer S9",
        "firmware": "stock",
        "firmware_version": "Thu Aug 15 10:00:00 CST 2019",
        "ssh_authenticated": False,
        "ssh_port_open": False,
        "ports": [80],
    })
    assert plan.recommended_method == "sd-card"
    assert plan.verdict == "RAIL_SHIFT"
    assert "sdcard" in plan.command
    assert "--dry-run" in plan.command
    assert "--yes" not in plan.command
    assert all(m["role"] == "wrong-rail" for m in plan.methods)


def test_s19_base_prepare_does_not_become_a_write():
    plan = plan_access_preparation_from_mapping({
        "ip": "203.0.113.40",
        "model": "Antminer S19",
        "board_target": "am2-s19",
        "board_family": "am2",
        "firmware": "stock",
        "firmware_version": "Tue May 14 11:00:00 CST 2019",
        "ssh_authenticated": False,
        "ssh_port_open": False,
    })
    assert plan.execution_allowed is False
    assert plan.to_dict()["execution_allowed"] is False
    assert "--yes" not in plan.command
    from dcent_toolbox.core.first_install_readiness import (
        READINESS_BLOCKED,
        plan_first_install_readiness_from_mapping,
    )
    ready = plan_first_install_readiness_from_mapping({
        "ip": "203.0.113.40",
        "model": "Antminer S19",
        "board_target": "am2-s19",
        "board_family": "am2",
        "firmware": "stock",
    })
    assert ready.status == READINESS_BLOCKED
    assert ready.write_allowed is False


def test_authenticated_ssh_skips_prepare():
    plan = plan_access_preparation(observations_from_mapping({
        "ip": "203.0.113.36",
        "board_target": "am1-s9",
        "firmware": "braiinsos",
        "ssh_authenticated": True,
        "ssh_user": "root",
    }))
    assert plan.state == PREPARE_STATE_NOT_NEEDED
    assert plan.strategy == "none"
    assert plan.command == ""


def test_cli_prepare_from_facts_s9(capsys):
    from dcent_toolbox.cli.commands import prepare

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_am2.json"
    # Use a stock S9 facts dict via a temp-less mapping through --board.
    ns = argparse.Namespace(from_facts=None, board="am1-s9", output_format="json")
    rc = prepare.run(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["execution_allowed"] is False
    assert payload["destructive"] is False
    assert "--yes" not in (payload.get("command") or "")


def test_cli_prepare_model_only_is_observe(capsys):
    from dcent_toolbox.cli.commands import prepare

    ns = argparse.Namespace(
        from_facts=str(FIXTURE_MODEL),
        board=None,
        output_format="json",
    )
    rc = prepare.run(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == PREPARE_STATE_OBSERVE
    assert payload["strategy"] == "observe"
    assert "unlock" not in payload["command"]


def test_cli_unlock_from_facts_is_plan_only(capsys):
    from dcent_toolbox.cli.commands import unlock

    ns = argparse.Namespace(
        from_facts=str(FIXTURE_AM2),
        targets=[],
        output_format="json",
        dry_run=True,
        method="auto",
    )
    unlock.run(ns)
    payload = json.loads(capsys.readouterr().out)
    prepare = payload["prepare"]
    assert prepare["strategy"] == "stock-ssh-enable"
    assert prepare["execution_allowed"] is False
    assert "--yes" not in prepare["command"]


def test_install_simple_json_includes_prepare(capsys):
    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert "prepare" in payload
    assert payload["prepare"]["destructive"] is False
    assert payload["prepare"]["execution_allowed"] is False
    assert "--yes" not in (payload["prepare"].get("command") or "")
    assert payload["artifact"]["board_target"] == "am1-s9"
    assert payload["artifact"]["fetch"] is False
    assert payload["artifact"]["execution_allowed"] is False
    assert "--yes" not in (payload["artifact"].get("next_action") or "")


def _console():
    from rich.console import Console

    return Console()
