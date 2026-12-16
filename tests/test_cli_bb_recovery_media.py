"""Public local recovery CLI behavior; no miner/device interfaces."""
import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.app import main
from dcent_toolbox.cli.commands import bb_recovery_media as command


def parser():
    root = argparse.ArgumentParser()
    command.register(root.add_subparsers(dest="command"))
    return root


def test_registered_public_command_generates_private_keys_and_public_only_json(tmp_path, capsys):
    output = tmp_path / "keys"
    main(["--json", "bb-recovery-media", "keys", "--output", str(output)])
    data = json.loads(capsys.readouterr().out)
    assert data["state"] == "keys_created"
    assert output.stat().st_mode & 0o777 == 0o700
    for name in ("operator_ed25519", "operator.pub", "ssh_host_ed25519_key"):
        assert (output / name).stat().st_mode & 0o777 == 0o600
    assert "PRIVATE KEY" not in json.dumps(data)
    assert "host_public_key" in data
    assert data["native_install_authority"] is False
    assert data["device_contact"] == data["block_device_write"] == "none"


@pytest.mark.parametrize("mode,required", [("keys", ["--output", "new"]),
                                          ("inspect", ["--image", "card.img"]),
                                          ("compose", ["--bundle", "bundle", "--operator-key", "pub",
                                                       "--host-key", "host", "--output", "card.img"])])
@pytest.mark.parametrize("forbidden", ["--device", "--miner", "--native-install", "--execute"])
def test_no_device_miner_or_install_authority_flags(mode, required, forbidden):
    with pytest.raises(SystemExit) as error:
        parser().parse_args(["bb-recovery-media", mode, *required, forbidden, "unused"])
    assert error.value.code == 2


def test_inspect_error_is_structured_json_nonzero(capsys, tmp_path):
    with pytest.raises(SystemExit) as error:
        main(["--json", "bb-recovery-media", "inspect", "--image", str(tmp_path / "missing")])
    assert error.value.code == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "refused"
    assert result["native_install_authority"] is False


def test_compose_forwards_explicit_preparation_and_returns_observed_facts(monkeypatch, capsys):
    calls = []

    def compose(bundle, output, **kwargs):
        calls.append((bundle, output, kwargs))
        return {"state": "composed", "signature_state": "awaiting_release_signature",
                "native_install_authority": False, "authentication_scope": "retained_recovery_bundle"}

    monkeypatch.setattr(command, "compose_recovery_media", compose)
    args = parser().parse_args(["bb-recovery-media", "compose", "--bundle", "bundle",
                                "--output", "card.img", "--operator-key", "operator.pub",
                                "--host-key", "host", "--signing-preparation"])
    args.output_format = "json"
    assert command.run(args) == 0
    assert calls[0][0:2] == (Path("bundle"), Path("card.img"))
    assert calls[0][2]["signing_preparation"] is True
    assert json.loads(capsys.readouterr().out)["signature_state"] == "awaiting_release_signature"
