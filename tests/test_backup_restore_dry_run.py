"""SSH configuration restore preview through the normal backup argument parser."""

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import backup
from dcent_toolbox.core.miner import FirmwareType, Miner


@pytest.mark.parametrize("confirmed", [False, True])
def test_ssh_config_restore_dry_run_previews_without_prompt_or_contact(tmp_path, monkeypatch, confirmed):
    ip = "192.0.2.42"
    path = tmp_path / "backup.json"
    document = {
        "ip": ip,
        "firmware": FirmwareType.DCENTOS.value,
        "timestamp": "2026-11-20T12:00:00",
        "files": {"/etc/dcentrald.toml": "[mining]\nenabled = false\n"},
    }
    original = json.dumps(document)
    path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(backup, "get_targets", lambda args: [Miner(ip=ip)])

    def must_not_run(*args, **kwargs):
        raise AssertionError("SSH configuration restore dry run entered confirmation or execution")

    monkeypatch.setattr("builtins.input", must_not_run)
    monkeypatch.setattr(backup, "run_batch", must_not_run)
    monkeypatch.setattr(backup, "detect_firmware", must_not_run)
    monkeypatch.setattr(backup, "restore_config", must_not_run)

    parser = argparse.ArgumentParser()
    parser.add_argument("--yes", action="store_true")
    backup.register(parser.add_subparsers())
    arguments = ["backup", "restore", ip, "--file", str(path), "--dry-run"]
    args = parser.parse_args(["--yes", *arguments] if confirmed else arguments)
    console = backup.Console(record=True, force_terminal=False)
    backup._run_restore(args, console)

    preview = console.export_text()
    assert "/etc/dcentrald.toml" in preview
    assert "Dry run" in preview
    assert path.read_text(encoding="utf-8") == original
