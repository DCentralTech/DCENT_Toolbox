"""Replacement input must be rejected before discovery, cleanup or packaging."""

import argparse
import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from dcent_toolbox.cli.commands import clean
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import payload_builder, vnish_cleaner


@pytest.mark.parametrize("value", [None, "", "   ", "dcentral", "a\nb", "a\0b"])
def test_payload_refuses_unsafe_replacement_before_build(value, monkeypatch):
    build = Mock(return_value=b"fixture")
    monkeypatch.setattr(payload_builder, "build_runme_tar", build)
    with pytest.raises(ValueError, match="replacement password"):
        if value is None:
            vnish_cleaner.build_vnish_cleaner_payload()
        else:
            vnish_cleaner.build_vnish_cleaner_payload(new_password=value)
    build.assert_not_called()


@pytest.mark.parametrize("value", ["", "   ", "dcentral", "a\nb", "a\0b"])
def test_live_rejects_replacement_before_any_work(value, monkeypatch):
    lookup = AsyncMock(return_value=(None, None))
    monkeypatch.setattr(vnish_cleaner, "_get_ssh_creds", lookup)
    with pytest.raises(ValueError, match="replacement password"):
        asyncio.run(vnish_cleaner.clean_miner(Miner(ip="192.0.2.1"), set_password=value))
    lookup.assert_not_awaited()
    # Omitting a live replacement still allows the ordinary cleanup to start.
    asyncio.run(vnish_cleaner.clean_miner(Miner(ip="192.0.2.1")))
    lookup.assert_awaited_once()


def test_clean_dry_run_rejects_empty_before_target_resolution(monkeypatch):
    parser = argparse.ArgumentParser()
    clean.register(parser.add_subparsers())
    args = parser.parse_args(["clean", "192.0.2.1", "--set-password", "", "--dry-run"])
    targets = Mock(return_value=[])
    monkeypatch.setattr(clean, "get_targets", targets)
    with pytest.raises(SystemExit) as exc:
        args.func(args)
    assert exc.value.code == 2
    targets.assert_not_called()


def test_build_requires_explicit_input_and_keeps_secret_private(monkeypatch, tmp_path, capsys):
    import getpass
    import json
    from dcent_toolbox.cli.commands import build

    cleaner = Mock(return_value=b"synthetic private archive")
    monkeypatch.setattr(build, "build_vnish_cleaner_payload", cleaner)
    monkeypatch.setattr(build, "DEFAULT_PACKAGES", [("other", lambda: b"ok"), ("cleaner", cleaner)])
    args = argparse.Namespace(output_dir=str(tmp_path), output_format="json", dry_run=False)
    build.run(args)
    assert json.loads(capsys.readouterr().out)["build_state"] == "packages_partial"
    cleaner.assert_not_called()
    assert not (tmp_path / "cleaner").exists()
    prompt = Mock(return_value="synthetic-input")
    monkeypatch.setattr(getpass, "getpass", prompt)
    args.prompt_cleaner_password = True
    build.run(args)
    output = capsys.readouterr()
    assert json.loads(output.out)["build_state"] == "packages_built"
    assert "synthetic-input" not in output.out + output.err
    assert (tmp_path / "cleaner").stat().st_mode & 0o077 == 0
    cleaner.assert_called_once_with(new_password="synthetic-input")
