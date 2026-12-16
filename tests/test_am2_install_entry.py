"""Actual backup identity decoding and ordinary install entry composition."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import zlib

import pytest

from dcent_toolbox.core import am2_install_entry as core
from dcent_toolbox.core.am2_first_install_executor import Am2FirstInstallError, Am2FirstInstallInputs
from dcent_toolbox.cli.commands import am2_install_entry as cli


def record(hwid="unit-123", *, duplicate=False):
    data = b"firmware=1\0miner_hwid=" + hwid.encode() + b"\0"
    if duplicate:
        data += b"miner_hwid=other\0"
    data += b"\0"
    data = data.ljust(131072 - 5, b"\0")
    return struct.pack("<I", zlib.crc32(data)) + b"\x06" + data


def environment(first=None, second=None):
    return (record() if first is None else first) + (record() if second is None else second) + b"\xff" * 262144


def test_identity_uses_crc_valid_records_and_requires_agreement():
    assert core.backup_hardware_id(environment()) == "unit-123"
    assert core.backup_hardware_id(environment(first=b"\xff" * 131072)) == "unit-123"
    for data in (environment(second=record("different")), environment(first=record(duplicate=True)),
                 b"bad size", environment(first=b"\xff" * 131072, second=b"\xff" * 131072)):
        with pytest.raises(Am2FirstInstallError):
            core.backup_hardware_id(data)


def test_held_am2_backup_confirms_record_grammar_without_exposing_identity():
    workspace = Path(__file__).resolve().parents[3]
    capture = workspace / "research/extractions/s19j-am2-139/mtd4-uboot_env.bin"
    if not capture.exists():
        pytest.skip("private held environment is not shipped in the standalone Toolbox")
    assert core.backup_hardware_id(capture.read_bytes())


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    full = tmp_path / "full_nand"
    full.mkdir()
    env = full / "uboot_env.bin"
    env.write_bytes(environment())
    manifest = {"miner": {"board_target": "am2-s19pro", "mac": "02:11:22:33:44:55", "firmware": "braiinsos"},
                "partitions": [{"dev": "/dev/mtd4", "path": str(env), "sha256": hashlib.sha256(env.read_bytes()).hexdigest()}]}
    (tmp_path / core.AM2_FULL_NAND_MANIFEST).write_text(json.dumps(manifest))
    recovery = tmp_path / "recovery.img"
    recovery.write_bytes(b"recovery test bytes")
    config = tmp_path / "dcentrald.toml"
    config.write_text('[mining]\nenabled=false\n')
    calls = []
    monkeypatch.setattr(core, "validate_recovery_inputs", lambda *a: calls.append(("backup", a)))
    monkeypatch.setattr(core, "executable_capsule_members", lambda *a: calls.append(("capsule", a)) or ({}, "f" * 64))
    kwargs = dict(capsule=tmp_path / "capsule.tar", artifact_dir=tmp_path, recovery_image=recovery,
                  recovery_sha256=hashlib.sha256(recovery.read_bytes()).hexdigest(), config=config)
    return kwargs, manifest, env, calls


def test_offline_entry_derives_exact_unit_and_source_after_full_verification(prepared):
    kwargs, _, _, calls = prepared
    inputs = core.prepare_install_entry(**kwargs)
    assert (inputs.board_target, inputs.hwid, inputs.mac, inputs.source_layout) == (
        "am2-s19pro", "unit-123", "02:11:22:33:44:55", "braiins-dual-ubi-mtd7-mtd8")
    assert [c[0] for c in calls] == ["backup", "capsule"]


@pytest.mark.parametrize("fault", ["changed_env", "wrong_recovery", "unknown_source", "missing_mac", "escape"])
def test_entry_rejects_input_drift_and_ambiguous_identity(prepared, tmp_path, fault):
    kwargs, manifest, env, _ = prepared
    if fault == "changed_env":
        env.write_bytes(environment(first=record("other")))
    elif fault == "wrong_recovery":
        kwargs["recovery_sha256"] = "0" * 64
    elif fault == "unknown_source":
        manifest["miner"]["firmware"] = "stock"
    elif fault == "missing_mac":
        manifest["miner"]["mac"] = ""
    elif fault == "escape":
        outside = tmp_path / "outside.bin"
        outside.write_bytes(environment())
        manifest["partitions"][0]["path"] = str(outside)
    (tmp_path / core.AM2_FULL_NAND_MANIFEST).write_text(json.dumps(manifest))
    with pytest.raises(Am2FirstInstallError):
        core.prepare_install_entry(**kwargs)


def test_normal_install_parser_exposes_capsule_inputs():
    from dcent_toolbox.cli.commands import install
    parser = argparse.ArgumentParser()
    install.register(parser.add_subparsers())
    args = parser.parse_args(["install", "192.0.2.1", "--first-install-capsule", "candidate.tar",
                              "--install-config", "miner.toml", "--known-hosts", "hosts"])
    assert args.first_install_capsule == "candidate.tar"
    assert args.install_config == "miner.toml"


def test_stock_entry_uses_source_specific_backup_identity_and_capsule(prepared, monkeypatch):
    kwargs, _, _, calls = prepared
    root = kwargs["artifact_dir"]
    (root / core.AM2_FULL_NAND_MANIFEST).unlink()
    (root / core.STOCK8_BACKUP_MANIFEST).write_text(json.dumps({
        "board_target": "am2-s19pro", "mac": "02:11:22:33:44:55",
    }))
    monkeypatch.setattr(core, "validated_stock8_hwid",
                        lambda *args: calls.append(("stock_identity", args)) or "unit-stock")
    monkeypatch.setattr(core, "executable_stock8_members",
                        lambda *args: calls.append(("stock_capsule", args)) or ({}, "f" * 64))
    inputs = core.prepare_install_entry(**kwargs)
    assert isinstance(inputs, core.Am2Stock8Inputs)
    assert inputs.source_layout == core.SOURCE_STOCK_8PART
    assert inputs.hwid == "unit-stock"
    assert [call[0] for call in calls] == ["stock_identity", "stock_capsule"]


def test_simultaneous_stock_and_dual_backups_are_not_guessed(prepared):
    kwargs, _, _, calls = prepared
    (kwargs["artifact_dir"] / core.STOCK8_BACKUP_MANIFEST).write_text("{}")
    with pytest.raises(Am2FirstInstallError, match="conflicting"):
        core.prepare_install_entry(**kwargs)
    assert calls == []


def test_stock_cli_explicit_stop_after_commit_keeps_boot_verification_pending(tmp_path, monkeypatch, capsys):
    hosts = tmp_path / "known_hosts"
    hosts.write_text("fixture")
    inputs = core.Am2Stock8Inputs(tmp_path / "capsule", "am2-s19pro", core.SOURCE_STOCK_8PART,
                                  "02:11:22:33:44:55", "unit-stock", tmp_path,
                                  tmp_path / "recovery", "a" * 64, tmp_path / "config")
    calls = []
    monkeypatch.setattr(cli, "prepare_install_entry", lambda **kwargs: inputs)
    monkeypatch.setattr(cli, "enrollment_status", lambda: True)
    monkeypatch.setattr(cli, "ParamikoAm2TargetTransport", lambda *a, **k: object())
    monkeypatch.setattr(cli, "execute_am2_first_install", lambda *a, **k: pytest.fail("dual executor reached"))
    monkeypatch.setattr(cli, "execute_install_journey",
                        lambda **kwargs: calls.append(kwargs) or {"state": "committed_boot_pending", "reboots": 0})
    args = SimpleNamespace(targets=["192.0.2.1"], first_install_capsule="capsule", artifact_dir=str(tmp_path),
                           recovery_image="recovery", recovery_sha256="a"*64, install_config="config",
                           known_hosts=str(hosts), yes=True, dry_run=False, first_install_stop_after_commit=True)
    cli.run_am2_capsule_install(args, None, "json")
    result = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0]["confirm"] is True and calls[0]["stop_after_commit"] is True
    assert result["state"] == "committed_boot_pending"
    assert result["proof_scope"] == "committed_boot_pending"
    assert result["results"][0]["reboot_performed"] is False


@pytest.mark.parametrize("yes,dry_run,executes", [(False,False,False),(True,True,False),(True,False,True)])
def test_cli_plan_has_no_transport_and_confirmed_entry_uses_real_executor_hook(tmp_path, monkeypatch, capsys, yes, dry_run, executes):
    hosts = tmp_path / "known_hosts"
    hosts.write_text("test fixture")
    inputs = Am2FirstInstallInputs(tmp_path / "capsule", "am2-s19pro", "braiins-dual-ubi-mtd7-mtd8",
                                  "02:11:22:33:44:55", "unit-123", tmp_path, tmp_path / "recovery", "a" * 64, tmp_path / "config")
    calls = []
    monkeypatch.setattr(cli, "prepare_install_entry", lambda **kwargs: inputs)
    monkeypatch.setattr(cli, "enrollment_status", lambda: True)
    monkeypatch.setattr(cli, "ParamikoAm2TargetTransport", lambda *a, **k: calls.append("transport") or object())
    monkeypatch.setattr(cli, "execute_install_journey", lambda **kwargs: calls.append(("execute", kwargs)) or {"state":"installed_idle_verified", "reboots": 1, "original": {"environment": {"password": "private-original"}}})
    args = SimpleNamespace(targets=["192.0.2.1"], first_install_capsule="capsule", artifact_dir=str(tmp_path),
                           recovery_image="recovery", recovery_sha256="a"*64, install_config="config",
                           known_hosts=str(hosts), yes=yes, dry_run=dry_run, output_format="json")
    from dcent_toolbox.cli.commands import install
    install.run(args)
    result = json.loads(capsys.readouterr().out)
    assert result["success"]
    assert bool(calls) is executes
    if executes:
        assert calls[1][0] == "execute"
        assert calls[1][1]["confirm"] is True and calls[1][1]["stop_after_commit"] is False
        assert result["results"][0]["reboot_performed"] is True
        assert result["state"] == "installed_idle_verified"
        assert "private-original" not in json.dumps(result)
    else:
        assert result["proof_scope"] == "not_target_contacted"


def test_beta_journey_requires_enrollment_before_transport(tmp_path, monkeypatch, capsys):
    hosts = tmp_path / "known_hosts"; hosts.write_text("fixture")
    monkeypatch.setattr(cli, "enrollment_status", lambda: False)
    monkeypatch.setattr(cli, "ParamikoAm2TargetTransport", lambda *a, **k: pytest.fail("unenrolled contact"))
    args = SimpleNamespace(targets=["192.0.2.1"], first_install_capsule="capsule", artifact_dir=str(tmp_path),
        recovery_image="recovery", install_config="config", known_hosts=str(hosts), yes=True, dry_run=False)
    with pytest.raises(SystemExit):
        cli.run_am2_capsule_install(args, None, "json")
    result = json.loads(capsys.readouterr().out)
    assert not result["success"] and "beta enroll" in result["errors"][0]["message"]
