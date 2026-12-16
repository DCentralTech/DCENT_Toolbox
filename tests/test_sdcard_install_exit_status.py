# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""SD-first exit status through the real app dispatch; no media writes."""
from __future__ import annotations

import csv
import io
import json
from copy import deepcopy

import pytest

from dcent_toolbox.cli import app
from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import beta_enrollment, sd_first_install, sdcard_writer


SUCCESS_STATES = (
    "dry_run_ready",
    "image_built",
    "media_written",
    "artifact_plan_ready",
    "artifact_built_unverified",
    "vendor_inputs_verified",
    "vendor_inputs_exported",
)
FAILURE_STATES = (
    "structural_refusal",
    "unregistered_install_target",
    "payload_required",
    "donor_missing",
    "donor_hash_mismatch",
    "payload_invalid",
    "artifact_output_required",
    "device_write_not_authorized",
    "external_media_policy_refused",
    "lab_ack_required",
    "media_build_failed",
    "write_refused",
)


@pytest.fixture(autouse=True)
def dispatch_scope(monkeypatch):
    # Keep the real main/parser/handler path, register only this command.
    monkeypatch.setattr(app, "register_all", sdcard.register)
    monkeypatch.setattr(beta_enrollment, "status", lambda: False)
    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    calls = []

    async def forbidden_writer(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("dispatch tests must not call any media writer")

    for module in (sdcard, sd_first_install, sdcard_writer):
        monkeypatch.setattr(module, "write_sdcard", forbidden_writer)
    yield calls
    assert calls == []


def _exit_status(argv):
    try:
        assert app.main(argv) is None
    except SystemExit as exc:
        assert type(exc.code) is int
        return exc.code
    return 0


def _argv(fmt="json"):
    prefix = [] if fmt == "table" else ["--" + fmt]
    return prefix + ["sdcard", "install", "--board-target", "am2-s17plus", "--dry-run"]


def test_s21_copy_failure_names_the_independently_pinned_resume(tmp_path, capsys):
    source = tmp_path / "original.img"
    source.write_bytes(b"ordinary local source")
    output = tmp_path / "interrupted"
    output.mkdir(mode=0o700)
    retained = output / "management-base.img"
    retained.write_bytes(b"retained prefix")
    before = retained.stat()

    argv = ["--json", "sdcard", "install", "--board-target", "am3-s21",
            "--payload", str(source), "--output", str(output)]
    assert _exit_status(argv) == 1
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["sd_first_state"] == sd_first_install.SdFirstState.PAYLOAD_INVALID
    assert result["device_contact"] == "none"
    assert "dcent s21-management-media resume-copy" in result["message"]
    assert "--expected-image-sha256 from independent release or preparation evidence" in result["message"]
    assert {entry.name for entry in output.iterdir()} == {retained.name}
    assert retained.stat().st_ino == before.st_ino
    assert retained.read_bytes() == b"retained prefix"


@pytest.mark.parametrize("state", SUCCESS_STATES + FAILURE_STATES)
def test_declared_state_dispatch_status_and_exact_json(state, monkeypatch, capsys):
    result = {
        "sd_first_state": state,
        "board_target": "am2-s17plus",
        "proof_scope": "local_artifact_only",
        "device_contact": "none",
        "build_plan": {"nested": [1, "unchanged"]},
        "message": "typed dispatch fixture, not an actual media operation",
    }
    before = deepcopy(result)
    calls = []

    def plan(target, **kwargs):
        calls.append((target, kwargs))
        return result

    monkeypatch.setattr(sd_first_install, "plan_sd_first_install", plan)
    assert _exit_status(_argv()) == (0 if state in SUCCESS_STATES else 1)
    assert json.loads(capsys.readouterr().out) == {"result": before}
    assert result == before
    assert len(calls) == 1
    assert calls[0][0] == "am2-s17plus"
    assert calls[0][1]["dry_run"] is True
    assert calls[0][1]["device"] is None


def test_state_census_tracks_core_enum():
    actual = {
        value for name, value in vars(sd_first_install.SdFirstState).items()
        if name.isupper()
    }
    assert len(actual) == 19
    assert actual == set(SUCCESS_STATES + FAILURE_STATES)
    assert set(SUCCESS_STATES).isdisjoint(FAILURE_STATES)


@pytest.mark.parametrize("result", [
    {}, {"sd_first_state": None}, {"sd_first_state": ""},
    {"sd_first_state": "future_unclassified"}, {"sd_first_state": False},
    {"sd_first_state": ["dry_run_ready"]},
])
def test_unknown_or_missing_state_is_nonzero(result, monkeypatch, capsys):
    before = deepcopy(result)
    monkeypatch.setattr(sd_first_install, "plan_sd_first_install", lambda *a, **k: result)
    assert _exit_status(_argv()) == 1
    assert json.loads(capsys.readouterr().out) == {"result": before}
    assert result == before


@pytest.mark.parametrize("fmt", ["json", "csv", "table"])
def test_real_missing_s17plus_payload_exits_one(fmt, tmp_path, capsys):
    missing = tmp_path / "missing-current-s17plus.img"
    assert not missing.exists()
    assert not missing.with_name(missing.name + ".manifest.json").exists()
    argv = _argv(fmt) + ["--payload", str(missing)]
    assert _exit_status(argv) == 1
    text = capsys.readouterr().out
    if fmt == "json":
        result = json.loads(text)["result"]
    elif fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == 1
        result = rows[0]
    else:
        assert "payload_invalid" in text
        assert "State:" in text
        return
    assert result["sd_first_state"] == "payload_invalid"
    assert result["board_target"] == "am2-s17plus"
    assert result["device_contact"] == "none"


@pytest.mark.parametrize("fmt", ["json", "csv", "table"])
def test_successful_analysis_renders_without_authority_promotion(fmt, monkeypatch, capsys):
    result = {
        "sd_first_state": "artifact_built_unverified",
        "proof_scope": "local_artifact_only",
        "board_target": "am2-s17plus",
        "device_contact": "none",
        "supported": False,
        "message": "analysis only",
    }
    monkeypatch.setattr(sd_first_install, "plan_sd_first_install", lambda *a, **k: result)
    assert _exit_status(_argv(fmt)) == 0
    text = capsys.readouterr().out
    if fmt == "json":
        assert json.loads(text) == {"result": result}
    elif fmt == "csv":
        row, = csv.DictReader(io.StringIO(text))
        assert row["sd_first_state"] == "artifact_built_unverified"
        assert row["proof_scope"] == "local_artifact_only"
        assert row["supported"] == "False"
    else:
        assert "SD Artifact Analysis" in text
        assert "artifact_built_unverified" in text
        assert "not installable or bootable media" in text


def test_inventory_listing_retains_success(capsys):
    assert _exit_status(["--json", "sdcard", "install", "--list"]) == 0
    assert json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("scope,heading", [
    ("s21_configured_management_media_local_verification", "S21 Configured Image Verification"),
    ("signed_whole_card_and_exact_resident_recovery_contract", "Classic S19j Pro Image Verification"),
])
def test_exact_amlogic_preview_labels_physical_write_as_unadmitted(scope, heading, monkeypatch, capsys):
    result = {"sd_first_state": "artifact_plan_ready", "proof_scope": scope, "supported": False}
    monkeypatch.setattr(sd_first_install, "plan_sd_first_install", lambda *a, **k: result)
    assert _exit_status(_argv("table")) == 0
    printed = capsys.readouterr().out
    assert heading in printed
    assert "Physical write admitted: False" in printed
