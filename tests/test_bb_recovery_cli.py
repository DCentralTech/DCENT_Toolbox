import json
import argparse
from types import SimpleNamespace
import uuid

import pytest

from dcent_toolbox.cli import bb_recovery as cli


def arguments(tmp_path, action, *, native=False, operation=None):
    receipt = tmp_path/"card.json"
    receipt.write_text(json.dumps({"schema": "dcentos.am3-bb-nand-recovery-media/v2", "board_target": "am3-bb-s19jpro",
                                  "transport": {"host_key_sha256": "a"*64}, "helper_sha256": "b"*64,
                                  "native_install_capsule_retained": native}))
    key = tmp_path/"operator-private"; key.write_bytes(b"non-executable mocked transport fixture")
    return SimpleNamespace(action=action, host="192.0.2.1", mac="02:00:00:00:00:01", media_receipt=receipt,
                           operator_private_key=key, transaction=str(uuid.uuid4()), operation=operation,
                           nonce=str(uuid.uuid4()), token=None)


def test_recovery_only_card_refuses_install_before_network_contact(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "connect", lambda *_: pytest.fail("network contact forbidden"))
    for action in ("prepare", "challenge", "execute"):
        args = arguments(tmp_path, action, operation="install")
        args.token = "reviewed"
        with pytest.raises(ValueError, match="no native installation capsule"):
            cli.run(args)


def test_missing_token_or_bad_unit_address_refuse_before_network_contact(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "connect", lambda *_: pytest.fail("network contact forbidden"))
    args = arguments(tmp_path, "execute", native=True, operation="restore")
    with pytest.raises(ValueError, match="confirmation token"):
        cli.run(args)
    args = arguments(tmp_path, "identity"); args.host = "host; arbitrary-command"
    with pytest.raises(ValueError):
        cli.run(args)


def test_identity_only_and_explicit_restore_have_exact_calls_and_close(tmp_path, monkeypatch):
    calls = []
    class Connection:
        def close(self): calls.append("close")
    class Client:
        def __init__(self, connection, **pins):
            assert pins == {"host_key_sha256": "a"*64, "helper_sha256": "b"*64, "mac": "02:00:00:00:00:01"}
        def identity(self): calls.append("identity"); return {"boot_id": "reviewed fixture"}
        def execute(self, transaction, operation, nonce, token):
            calls.append((transaction, operation, nonce, token)); return {"state": "fixture_only"}
    monkeypatch.setattr(cli, "connect", lambda *_: Connection())
    monkeypatch.setattr(cli, "BbRecoveryClient", Client)
    args = arguments(tmp_path, "identity")
    cli.run(args)
    assert calls == ["identity", "close"]
    calls.clear()
    args = arguments(tmp_path, "execute", operation="restore"); args.token = "explicit reviewed token"
    cli.run(args)
    assert calls == ["identity", (args.transaction, "restore", args.nonce, args.token), "close"]


def test_registered_recovery_entry_routes_and_preserves_existing_subcommands(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import recovery
    parser = argparse.ArgumentParser()
    recovery.register(parser.add_subparsers())
    args = arguments(tmp_path, "identity")
    routed = parser.parse_args(["recovery", "bb-runtime", "identity", "--host", args.host,
                               "--mac", args.mac, "--media-receipt", str(args.media_receipt),
                               "--operator-private-key", str(args.operator_private_key)])
    calls = []
    monkeypatch.setattr(cli, "run", lambda value: calls.append(value) or {"identity": "offline fixture"})
    assert routed.func(routed) == 0
    assert calls == [routed]
    assert json.loads(capsys.readouterr().out) == {"identity": "offline fixture"}
    assert parser.parse_args(["recovery", "list"]).func is recovery.run_list
    assert parser.parse_args(["recovery", "media", "am2-s19j"]).func is recovery.run_media
    assert parser.parse_args(["recovery", "xilinx", "am2-xil-s19j"]).func is recovery.run_xilinx


def test_registered_recovery_only_install_refuses_before_connect(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import recovery
    parser = argparse.ArgumentParser()
    recovery.register(parser.add_subparsers())
    args = arguments(tmp_path, "prepare")
    routed = parser.parse_args(["recovery", "bb-runtime", "prepare", "--host", args.host,
                               "--mac", args.mac, "--media-receipt", str(args.media_receipt),
                               "--operator-private-key", str(args.operator_private_key), "--transaction", args.transaction])
    monkeypatch.setattr(cli, "connect", lambda *_: pytest.fail("network contact forbidden"))
    assert routed.func(routed) == 2
    assert "no native installation capsule" in json.loads(capsys.readouterr().err)["error"]
