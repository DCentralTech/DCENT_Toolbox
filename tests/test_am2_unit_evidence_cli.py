# SPDX-License-Identifier: GPL-3.0-only
"""CLI wiring controls with inert owner/transport doubles; no contact or crypto."""
import argparse
import json
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import am2_first_install as cli
from dcent_toolbox.core import am2_first_install_executor as executor
from dcent_toolbox.core import am2_unit_layout_evidence as evidence

TARGET = "am2-s19jpro-zynq"
SOURCE = "luxos-dual-ubi-mtd7-mtd8"
MAC = "02:00:00:00:00:02"


def parse(*words):
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers(dest="command", required=True))
    return parser.parse_args(["am2-first-install", *words])


def prep_words(tmp_path):
    return ["prepare-unit-evidence", "--board-target", TARGET, "--capsule", str(tmp_path / "capsule"),
            "--artifact-dir", str(tmp_path / "backup"), "--output", str(tmp_path / "public.json"),
            "--host", "192.0.2.20", "--known-hosts", str(tmp_path / "known-hosts")]


def install_words(tmp_path):
    return ["execute", "--capsule", str(tmp_path / "capsule"), "--board-target", TARGET,
            "--source", SOURCE, "--mac", MAC, "--hwid", "authored-hwid",
            "--artifact-dir", str(tmp_path / "backup"), "--recovery-image", str(tmp_path / "recovery"),
            "--recovery-sha256", "a" * 64, "--config", str(tmp_path / "config"),
            "--session", str(tmp_path / "session"), "--host", "192.0.2.20",
            "--known-hosts", str(tmp_path / "known-hosts")]


@pytest.fixture
def doubles(monkeypatch):
    events = []
    def fail(*a, **k): pytest.fail("unexpected contact/write/capture/extra close")
    def transport(**kwargs):
        events.append(("transport", kwargs))
        return SimpleNamespace(open=fail, close=fail, stage=fail, run=fail)
    monkeypatch.setattr(executor, "ParamikoAm2TargetTransport", transport)
    monkeypatch.setenv("COLUMNS", "40")
    monkeypatch.setenv("DCENT_TEST_AUTHORED_PASSWORD", "AUTHORED-not-a-real-credential")
    return events


def summary():
    return {"evidence_path": "/authored/" + "long-public-record-" * 8 + ".json",
            "authorizes_execution": False, "persistent_write_authorized": False,
            "retained_report": {"global_dialect_proven": False, "current_unit_verified": False,
                                "remote_readback_authenticated": False}}


def test_prepare_missing_opt_in_refuses_before_transport_or_owner(tmp_path, doubles, monkeypatch, capsys):
    monkeypatch.setattr(evidence, "prepare_am2_unit_layout_evidence", lambda **k: pytest.fail("owner reached"))
    args = parse(*prep_words(tmp_path))
    assert cli.run(args) == 2
    assert doubles == [] and "--confirm-read-only-contact" in capsys.readouterr().err
    assert not (tmp_path / "public.json").exists()


@pytest.mark.parametrize("extra", [["--yes"], ["--confirm-read-only-contact", "false"]])
def test_install_yes_or_string_is_not_read_only_opt_in(tmp_path, extra):
    with pytest.raises(SystemExit): parse(*prep_words(tmp_path), *extra)


@pytest.mark.parametrize("ack", [False, True])
def test_prepare_passes_exact_inputs_and_retains_false_authority(tmp_path, doubles, monkeypatch, capsys, ack):
    seen = []
    def prepare(**kwargs):
        seen.append(kwargs)
        assert len(doubles) == 1
        return SimpleNamespace(to_dict=summary)
    monkeypatch.setattr(evidence, "prepare_am2_unit_layout_evidence", prepare)
    words = prep_words(tmp_path) + ["--confirm-read-only-contact", "--password-env", "DCENT_TEST_AUTHORED_PASSWORD", "--identity-file", "authored-key-path"]
    if ack: words += ["--confirm-non-fan-install"]
    assert cli.run(parse(*words)) == 0
    got = seen[0]
    assert {k: v for k, v in got.items() if k != "transport"} == {
        "target": TARGET, "capsule_path": tmp_path / "capsule", "artifact_dir": tmp_path / "backup",
        "output_path": tmp_path / "public.json", "confirm_read_only_contact": True,
        "confirm_non_fan_install": ack}
    assert doubles[0][1] == {"target_host": "192.0.2.20", "known_hosts": tmp_path / "known-hosts",
                              "password": "AUTHORED-not-a-real-credential", "key_filename": "authored-key-path"}
    out = capsys.readouterr().out
    assert json.loads(out) == summary() and "AUTHORED-not-a-real-credential" not in out
    assert not (tmp_path / "public.json").exists()  # owner is deliberately inert


@pytest.mark.parametrize("error", [ValueError("owner refusal"), OSError("owner I/O refusal")])
def test_prepare_refusal_preserves_no_install_path(tmp_path, doubles, monkeypatch, capsys, error):
    def prepare(**kwargs): raise error
    monkeypatch.setattr(evidence, "prepare_am2_unit_layout_evidence", prepare)
    monkeypatch.setattr(executor, "execute_am2_first_install", lambda *a, **k: pytest.fail("install reached"))
    assert cli.run(parse(*prep_words(tmp_path), "--confirm-read-only-contact")) == 2
    assert len(doubles) == 1 and "owner" in capsys.readouterr().err


def test_offline_inspection_uses_exact_existing_owner_without_transport(tmp_path, doubles, monkeypatch, capsys):
    seen = []
    def inspect(path, **kwargs):
        seen.append((path, kwargs)); return SimpleNamespace(to_dict=summary)
    monkeypatch.setattr(evidence, "inspect_am2_unit_layout_evidence", inspect)
    args = parse("inspect-unit-evidence", "--board-target", TARGET, "--capsule", str(tmp_path / "capsule"),
                 "--artifact-dir", str(tmp_path / "backup"), "--evidence", str(tmp_path / "public.json"))
    assert cli.run(args) == 0 and doubles == []
    assert seen == [(tmp_path / "public.json", {"artifact_dir": tmp_path / "backup", "capsule_path": tmp_path / "capsule",
                                               "expected_target": TARGET, "expected_source": SOURCE})]
    assert json.loads(capsys.readouterr().out) == summary()


@pytest.mark.parametrize("error", [ValueError("capsule/backup mismatch"), OSError("missing record")])
def test_offline_inspection_refusal_has_no_contact(tmp_path, doubles, monkeypatch, capsys, error):
    def inspect(*a, **k): raise error
    monkeypatch.setattr(evidence, "inspect_am2_unit_layout_evidence", inspect)
    args = parse("inspect-unit-evidence", "--board-target", TARGET, "--capsule", str(tmp_path / "capsule"),
                 "--artifact-dir", str(tmp_path / "backup"), "--evidence", str(tmp_path / "public.json"))
    assert cli.run(args) == 2 and doubles == [] and capsys.readouterr().err


def test_existing_execute_does_not_consult_unsigned_record(tmp_path, doubles, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(evidence, "inspect_am2_unit_layout_evidence", lambda *a, **k: pytest.fail("unexpected record"))
    def execute(inputs, transport, session, **kwargs):
        seen.append((inputs, session, kwargs)); return {"state": "authored-unchanged-result"}
    monkeypatch.setattr(executor, "execute_am2_first_install", execute)
    args = parse(*install_words(tmp_path), "--yes")
    assert not hasattr(args, "unit_layout_evidence")
    assert cli.run(args) == 0 and len(doubles) == 1
    inputs, session, kwargs = seen[0]
    assert (inputs.capsule, inputs.board_target, inputs.source_layout, inputs.mac, inputs.hwid) == (
        tmp_path / "capsule", TARGET, SOURCE, MAC, "authored-hwid")
    assert (inputs.artifact_dir, inputs.recovery_image, inputs.recovery_sha256, inputs.config) == (
        tmp_path / "backup", tmp_path / "recovery", "a" * 64, tmp_path / "config")
    assert session == tmp_path / "session" and kwargs == {"confirm": True}
    assert json.loads(capsys.readouterr().out) == {"state": "authored-unchanged-result"}
