# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G20: unlock rehearsal builds shipped payloads and never uploads."""

from __future__ import annotations

import hashlib
import json
from argparse import Namespace
from pathlib import Path

from dcent_toolbox.core.unlock_rehearsal import (
    REHEARSAL_BUILT,
    REHEARSAL_NO_ARCHIVE,
    REHEARSAL_SKIPPED,
    plan_unlock_rehearsal_from_mapping,
)
from dcent_toolbox.unlocks.signature_bypass import (
    build_july2019_bypass,
    build_signature_bypass,
)


def _assert_safe(plan) -> None:
    assert plan.uploaded is False
    assert plan.network is False
    assert plan.execution_allowed is False
    assert plan.destructive is False
    payload = plan.to_dict()
    assert payload["uploaded"] is False
    assert payload["network"] is False
    assert payload["execution_allowed"] is False
    assert "--yes" not in (plan.next_action or "")


def test_s9_pre_july_builds_cgi_payload_matching_shipped_builder():
    plan = plan_unlock_rehearsal_from_mapping(
        {
            "ip": "203.0.113.36",
            "model": "Antminer S9",
            "firmware": "stock",
            "firmware_version": "Tue May 14 11:00:00 CST 2019",
            "ssh_authenticated": False,
            "ssh_port_open": False,
            "ports": [80],
        }
    )
    expected = hashlib.sha256(build_signature_bypass()).hexdigest()
    assert plan.status == REHEARSAL_BUILT
    assert plan.method == "pre-july"
    assert plan.filename == "signature.tar.gz"
    assert plan.sha256 == expected
    assert plan.bytes == len(build_signature_bypass())
    _assert_safe(plan)


def test_s9_july31_builds_runme_payload_matching_shipped_builder():
    plan = plan_unlock_rehearsal_from_mapping(
        {
            "ip": "203.0.113.36",
            "model": "Antminer S9",
            "firmware": "stock",
            "firmware_version": "Wed Jul 31 16:18:27 CST 2019",
            "ssh_authenticated": False,
            "ssh_port_open": False,
            "ports": [80],
        }
    )
    expected = hashlib.sha256(build_july2019_bypass()).hexdigest()
    assert plan.status == REHEARSAL_BUILT
    assert plan.method == "july2019"
    assert plan.sha256 == expected
    _assert_safe(plan)


def test_s9_aug_does_not_build_web_payload():
    plan = plan_unlock_rehearsal_from_mapping(
        {
            "ip": "203.0.113.36",
            "model": "Antminer S9",
            "firmware": "stock",
            "firmware_version": "Thu Aug 15 10:00:00 CST 2019",
            "ssh_authenticated": False,
            "ssh_port_open": False,
            "ports": [80],
        }
    )
    assert plan.status == REHEARSAL_NO_ARCHIVE
    assert plan.method == "sd-card"
    assert plan.sha256 == ""
    assert plan.bytes == 0
    _assert_safe(plan)


def test_s19j_model_only_skips_rehearsal():
    facts = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_model_only.json"
    raw = json.loads(facts.read_text(encoding="utf-8"))
    plan = plan_unlock_rehearsal_from_mapping(raw)
    assert plan.status == REHEARSAL_SKIPPED
    assert plan.sha256 == ""
    _assert_safe(plan)


def test_s19k_does_not_build_zynq_archive():
    plan = plan_unlock_rehearsal_from_mapping(
        {
            "ip": "203.0.113.78",
            "model": "S19k Pro",
            "board_family": "amlogic",
            "firmware": "stock",
            "ssh_authenticated": False,
            "ssh_port_open": False,
        }
    )
    assert plan.status == REHEARSAL_SKIPPED
    assert plan.method == ""
    assert "board-advisor --board-target am3-s19k" in plan.next_action
    assert plan.sha256 == ""
    _assert_safe(plan)


def test_stock_s19_rehearsal_is_not_a_write():
    from dcent_toolbox.core.first_install_readiness import (
        READINESS_BLOCKED,
        plan_first_install_readiness_from_mapping,
    )

    facts = {
        "ip": "203.0.113.40",
        "model": "Antminer S19",
        "board_target": "am2-s19",
        "board_family": "am2",
        "firmware": "stock",
        "firmware_version": "Tue May 14 11:00:00 CST 2019",
        "ssh_authenticated": False,
        "ssh_port_open": False,
    }
    plan = plan_unlock_rehearsal_from_mapping(facts)
    ready = plan_first_install_readiness_from_mapping(facts)
    assert ready.status == READINESS_BLOCKED
    assert ready.write_allowed is False
    assert plan.uploaded is False
    _assert_safe(plan)


def test_install_simple_json_includes_rehearsal(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    install._handle_simple_plan(
        Namespace(
            simple=True,
            from_facts=None,
            board="am1-s9",
            assume_offline=False,
            output_format="json",
        ),
        Console(),
        "json",
    )
    payload = json.loads(capsys.readouterr().out)
    assert "unlock_rehearsal" in payload
    assert payload["unlock_rehearsal"]["uploaded"] is False
    assert payload["unlock_rehearsal"]["execution_allowed"] is False
    assert "--yes" not in json.dumps(payload)


def test_unlock_from_facts_json_includes_rehearsal(tmp_path: Path, capsys):
    from dcent_toolbox.cli.commands import unlock

    facts = tmp_path / "s9.json"
    facts.write_text(
        json.dumps(
            {
                "ip": "203.0.113.36",
                "model": "Antminer S9",
                "firmware": "stock",
                "firmware_version": "Tue May 14 11:00:00 CST 2019",
                "ssh_authenticated": False,
                "ssh_port_open": False,
                "ports": [80],
            }
        ),
        encoding="utf-8",
    )
    unlock.run(
        Namespace(
            from_facts=str(facts),
            output_format="json",
            method="auto",
            dry_run=True,
        )
    )
    payload = json.loads(capsys.readouterr().out)
    rehearsal = payload["rehearsal"]
    assert rehearsal["status"] == REHEARSAL_BUILT
    assert rehearsal["sha256"] == hashlib.sha256(build_signature_bypass()).hexdigest()
    assert rehearsal["uploaded"] is False
    assert rehearsal["execution_allowed"] is False
    assert "--yes" not in json.dumps(payload)
