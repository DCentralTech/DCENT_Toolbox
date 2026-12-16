# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-gated fetch + inspect (G6). No invented URL, no --yes, no miner write."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.core.artifact_catalog import pinned_package_for
from dcent_toolbox.core.artifact_fetch import (
    FETCH_STATUS_BLOCKED,
    FETCH_STATUS_NO_VERIFIED_URL,
    FETCH_STATUS_NOT_NEEDED,
    FETCH_STATUS_REFUSED,
    INSPECT_STATUS_HASH_MISMATCH,
    INSPECT_STATUS_NOT_PRESENT,
    INSPECT_STATUS_UNREADABLE,
    build_artifact_stage,
    inspect_located_artifact,
    plan_artifact_fetch,
)
from dcent_toolbox.core.artifact_locator import locate_signed_artifact_from_mapping
from dcent_toolbox.core.install_ux import build_homer_plan


FIXTURE_AM2 = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_am2.json"
FIXTURE_MODEL = (
    Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_model_only.json"
)
S9_PIN = "f2aaf9baef709126b7da124898b3d7243569b60f70481d22d35b582f23e70f63"


def test_s9_pin_has_hash_and_no_url():
    pin = pinned_package_for(
        board_target="am1-s9",
        expected_filenames=("DCENTOS_XIL1_S9_beta20260617.tar",),
    )
    assert pin is not None
    assert pin.sha256 == S9_PIN
    assert pin.url is None
    assert pin.url_status == "unpublished"


def test_s9_fetch_plan_has_no_verified_url():
    locate = locate_signed_artifact_from_mapping({"board_target": "am1-s9"})
    fetch = plan_artifact_fetch(locate)
    assert fetch.status == FETCH_STATUS_NO_VERIFIED_URL
    assert fetch.url is None
    assert fetch.expected_filename == "DCENTOS_XIL1_S9_beta20260617.tar"
    assert fetch.expected_sha256 == S9_PIN
    assert fetch.execution_allowed is False
    assert fetch.download is False
    assert fetch.destructive is False
    assert "--yes" not in fetch.next_action
    assert "github.com" not in (fetch.reason + fetch.next_action).lower()


def test_model_only_fetch_is_blocked():
    raw = json.loads(FIXTURE_MODEL.read_text(encoding="utf-8"))
    locate = locate_signed_artifact_from_mapping(raw)
    fetch = plan_artifact_fetch(locate)
    assert fetch.status == FETCH_STATUS_BLOCKED
    assert fetch.url is None
    assert fetch.expected_filename == ""
    payload = fetch.to_dict()
    assert payload["url"] is None
    assert payload["execution_allowed"] is False


def test_s19k_fetch_is_not_s21_and_has_no_url():
    locate = locate_signed_artifact_from_mapping(
        {
            "model": "S19k Pro",
            "board_family": "amlogic",
            "board_target": "amlogic-s19k",
        }
    )
    fetch = plan_artifact_fetch(locate)
    assert fetch.url is None
    assert fetch.execution_allowed is False
    assert "s21" not in fetch.expected_filename.lower()
    assert fetch.status == FETCH_STATUS_NO_VERIFIED_URL


def test_operator_https_url_is_refused_when_not_in_catalog():
    locate = locate_signed_artifact_from_mapping({"board_target": "am1-s9"})
    fetch = plan_artifact_fetch(
        locate,
        url="https://github.com/DCentralTech/DCENT_OS/releases/download/x/"
        "DCENTOS_XIL1_S9_beta20260617.tar",
    )
    assert fetch.status == FETCH_STATUS_REFUSED
    assert fetch.url is None
    assert fetch.download is False
    assert "not invent" in fetch.reason.lower() or "not the catalog" in fetch.reason.lower()


def test_operator_s21_url_refused_for_s19k():
    locate = locate_signed_artifact_from_mapping(
        {
            "model": "S19k Pro",
            "board_family": "amlogic",
            "board_target": "amlogic-s19k",
        }
    )
    fetch = plan_artifact_fetch(
        locate,
        url="https://example.invalid/dcentos-sysupgrade-am3-s21.tar",
    )
    assert fetch.status == FETCH_STATUS_REFUSED
    assert fetch.url is None
    assert "s21" in fetch.reason.lower() or "not an expected" in fetch.reason.lower()


def test_file_scheme_url_is_refused():
    locate = locate_signed_artifact_from_mapping({"board_target": "am1-s9"})
    fetch = plan_artifact_fetch(
        locate,
        url="file:///tmp/DCENTOS_XIL1_S9_beta20260617.tar",
    )
    assert fetch.status == FETCH_STATUS_REFUSED
    assert fetch.url is None


def test_missing_file_is_not_inspected_ok():
    locate = locate_signed_artifact_from_mapping({"board_target": "am1-s9"})
    inspect = inspect_located_artifact(locate)
    assert inspect.present is False
    assert inspect.inspected is False
    assert inspect.inspect_ok is False
    assert inspect.status == INSPECT_STATUS_NOT_PRESENT


def test_dummy_found_file_inspect_fails_closed(tmp_path):
    blob = b"not-a-tar"
    (tmp_path / "DCENTOS_XIL1_S9_beta20260617.tar").write_bytes(blob)
    stage = build_artifact_stage(
        __obs_s9(),
        search_roots=[tmp_path],
    )
    assert stage.locate.status == "found"
    assert stage.inspect.present is True
    assert stage.inspect.inspected is True
    assert stage.inspect.inspect_ok is False
    assert stage.inspect.status in {
        INSPECT_STATUS_UNREADABLE,
        INSPECT_STATUS_HASH_MISMATCH,
    }
    assert stage.fetch.status == FETCH_STATUS_NOT_NEEDED
    assert stage.fetch.url is None
    assert stage.to_dict()["fetch_plan"]["download"] is False


def test_homer_missing_blocks_steps_5_7():
    plan = build_homer_plan(
        "am1-s9",
        expected_filenames=("DCENTOS_XIL1_S9_beta20260617.tar",),
        artifact_status="missing",
        artifact_present=False,
        artifact_inspected=False,
        artifact_inspect_ok=False,
        fetch_status=FETCH_STATUS_NO_VERIFIED_URL,
    )
    steps = {s.number: s for s in plan.steps}
    assert steps[5].status == "blocked"
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in steps[5].detail
    assert "will not invent" in steps[5].detail.lower()
    assert steps[6].status == "blocked"
    assert steps[7].status == "blocked"
    assert "inspected" in steps[7].detail
    assert "--yes" not in plan.next_action


def test_homer_present_uninspected_ok_still_blocks_6_7():
    plan = build_homer_plan(
        "am1-s9",
        expected_filenames=("DCENTOS_XIL1_S9_beta20260617.tar",),
        artifact_status="found",
        artifact_present=True,
        artifact_inspected=True,
        artifact_inspect_ok=False,
        fetch_status=FETCH_STATUS_NOT_NEEDED,
    )
    steps = {s.number: s for s in plan.steps}
    assert steps[5].status == "ok"
    assert steps[6].status == "blocked"
    assert steps[7].status == "blocked"


def test_cli_artifact_json_includes_fetch_plan(capsys):
    from dcent_toolbox.cli.commands import artifact

    ns = argparse.Namespace(
        from_facts=None,
        board="am1-s9",
        search=None,
        url=None,
        output_format="json",
    )
    rc = artifact.run(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["fetch"] is False
    assert payload["download"] is False
    assert payload["fetch_plan"]["url"] is None
    assert payload["fetch_plan"]["status"] == FETCH_STATUS_NO_VERIFIED_URL
    assert payload["fetch_plan"]["expected_sha256"] == S9_PIN
    assert payload["inspect"]["inspect_ok"] is False
    assert "--yes" not in json.dumps(payload)


def test_install_simple_json_fetch_and_blocked_steps(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    art = payload["artifact"]
    assert art["fetch_plan"]["url"] is None
    assert art["fetch_plan"]["download"] is False
    assert art["inspect"]["inspect_ok"] is False
    steps = {s["number"]: s for s in payload["steps"]}
    assert steps[5]["status"] == "blocked"
    assert steps[6]["status"] == "blocked"
    assert steps[7]["status"] == "blocked"
    assert "--yes" not in json.dumps(payload)


def __obs_s9():
    from dcent_toolbox.core.device_capabilities import observations_from_mapping

    return observations_from_mapping(
        {"ip": "203.0.113.36", "model": "Antminer S9", "board_target": "am1-s9"}
    )
