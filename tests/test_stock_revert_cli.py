# SPDX-License-Identifier: GPL-3.0-only
import argparse
from dataclasses import replace
import hashlib
import json

import pytest

from dcent_toolbox.cli import stock_revert as cli
from dcent_toolbox.core import stock_revert_transaction as tx
from dcent_toolbox.core.stock_revert_ssh import ParamikoStockRevertAdapter
from tests.test_stock_revert_ssh import Peer, Key, ERASE


@pytest.fixture
def saved_source(tmp_path, monkeypatch):
    family = replace(tx.S19K_AML_6MTD,
                     rows=tuple(replace(row, size=2 * ERASE) for row in tx.S19K_AML_6MTD.rows))
    monkeypatch.setattr(tx, "FAMILY_LAYOUTS", (family,))
    peer = Peer(family)
    source = tx.build_stock_restore_source(family_key=family.key, unit=peer.unit,
        images={5: tx.SparseImage.from_bytes(b"S" * 2 * ERASE)},
        stock_env=(("bootcmd", "run stock"), ("new_stock_key", "1")),
        expected_stock_fingerprint="ID=offline-stock")
    directory = tx.save_stock_restore_source(source, tmp_path / "source")
    return peer, source, directory


def parsed(saved_source, tmp_path, action, *extra):
    parser = argparse.ArgumentParser()
    cli.add_arguments(parser)
    return parser.parse_args([action, "--source", str(saved_source[2]),
        "--workspace", str(tmp_path / "transaction"), "--host", "192.0.2.79",
        "--known-hosts", str(tmp_path / "known_hosts"),
        "--host-key-sha256", hashlib.sha256(Key().asbytes()).hexdigest(), *extra])


def adapter_factory(peer):
    return lambda config: ParamikoStockRevertAdapter(config, transport=peer)


def test_actual_cli_prepare_execute_and_rollback_keep_original_source(saved_source, tmp_path):
    peer, source, _ = saved_source
    before = bytes(peer.nand[5])
    environment = dict(peer.env)
    args = parsed(saved_source, tmp_path, "execute", "--yes")
    result = cli.run(args, adapter_factory=adapter_factory(peer))
    assert result["state"] == "stock_restored_boot_pending"
    assert bytes(peer.nand[5]) == source.images[5].read()
    assert peer.env["new_stock_key"] == "1"
    args.action = "rollback"
    result = cli.run(args, adapter_factory=adapter_factory(peer))
    assert result["state"] == "restored_factory_state_after_fault"
    assert bytes(peer.nand[5]) == before
    assert peer.env == environment  # introduced stock key must be deleted


def test_cli_transport_loss_resumes_same_retained_workspace(saved_source, tmp_path):
    peer, source, _ = saved_source
    peer.fault = "drop-after-erase"
    args = parsed(saved_source, tmp_path, "execute", "--yes")
    with pytest.raises(ConnectionError):
        cli.run(args, adapter_factory=adapter_factory(peer))
    args.action = "resume"
    result = cli.run(args, adapter_factory=adapter_factory(peer))
    assert result["state"] == "stock_restored_boot_pending"
    assert bytes(peer.nand[5]) == source.images[5].read()


@pytest.mark.parametrize("action", ["execute", "resume", "rollback"])
def test_cli_confirmation_refuses_before_target_contact(saved_source, tmp_path, action):
    args = parsed(saved_source, tmp_path, action)
    with pytest.raises(tx.RevertTransactionError, match="--yes"):
        cli.run(args, adapter_factory=lambda *_a: pytest.fail("unauthorized target contact"))


@pytest.mark.parametrize("change", ["source", "image", "sizes", "window", "family", "identity"])
def test_saved_source_tampering_is_detected_before_contact(saved_source, tmp_path, change):
    _peer, _source, directory = saved_source
    manifest = directory / "source.json"
    data = json.loads(manifest.read_bytes())
    if change == "source":
        manifest.write_bytes(b"{}")
    elif change == "image":
        (directory / "mtd5" / "b00000000.bin").write_bytes(b"X" * ERASE)
    else:
        if change == "sizes": data["image_sizes"]["5"] += ERASE
        if change == "window": data["image_sha256"]["4"] = data["image_sha256"].pop("5")
        if change == "family": data["family_key"] = "invented"
        if change == "identity": data["unit"]["mac"] = "02:00:00:00:00:80"
        manifest.write_text(json.dumps(data))
    with pytest.raises((tx.RevertTransactionError, KeyError)):
        cli.run(parsed(saved_source, tmp_path, "execute", "--yes"),
                adapter_factory=lambda *_a: pytest.fail("altered source reached target"))


@pytest.mark.parametrize("boot_changed,firmware", [(False, "ID=offline-stock"), (True, "ID=offline-third-party")])
def test_caller_fingerprint_cannot_mint_boot_commit(saved_source, tmp_path, boot_changed, firmware):
    peer, _source, _ = saved_source
    args = parsed(saved_source, tmp_path, "execute", "--yes")
    cli.run(args, adapter_factory=adapter_factory(peer))
    config = cli.StockRevertSshConfig(args.host, args.known_hosts, args.host_key_sha256)
    with adapter_factory(peer)(config) as adapter:
        adapter.observe_running_firmware = lambda: firmware
        if boot_changed:
            adapter.observed_boot_id = lambda: "11234567-89ab-4cde-89ab-0123456789ab"
        result = tx.confirm_stock_boot(adapter, args.workspace, observed_fingerprint="ID=offline-stock")
    assert result["state"] == "stock_boot_not_confirmed"


def test_stock_boot_can_be_confirmed_after_failed_observation(saved_source, tmp_path):
    peer, _source, _ = saved_source
    args = parsed(saved_source, tmp_path, "execute", "--yes")
    cli.run(args, adapter_factory=adapter_factory(peer))
    config = cli.StockRevertSshConfig(args.host, args.known_hosts, args.host_key_sha256)
    with adapter_factory(peer)(config) as adapter:
        tx.confirm_stock_boot(adapter, args.workspace, observed_fingerprint="wrong")
        adapter.observe_running_firmware = lambda: "ID=offline-stock"
        adapter.observed_boot_id = lambda: "11234567-89ab-4cde-89ab-0123456789ab"
        result = tx.confirm_stock_boot(adapter, args.workspace, observed_fingerprint="ID=offline-stock")
    assert result["proof_ladder_state"] == tx.PROOF_ROLLBACK_COMMITTED


def test_s9_entry_cannot_dispatch_a_sibling_source(saved_source, tmp_path):
    args = parsed(saved_source, tmp_path, "execute", "--yes", "--require-board-target", "am1-s9")
    with pytest.raises(tx.RevertTransactionError, match="entry point"):
        cli.run(args, adapter_factory=lambda *_a: pytest.fail("sibling contacted"))


def test_capture_save_load_keeps_source_identity_and_never_mutates(saved_source, tmp_path):
    peer, _source, _directory = saved_source
    args = parsed(saved_source, tmp_path, "prepare")
    config = cli.StockRevertSshConfig(args.host, args.known_hosts, args.host_key_sha256)
    with adapter_factory(peer)(config) as adapter:
        captured = adapter.capture_stock_source()
    restored = tx.load_stock_restore_source(tx.save_stock_restore_source(captured, tmp_path / "captured"))
    assert restored.unit == peer.unit and dict(restored.stock_env) == peer.env
    assert restored.images[5].read() == bytes(peer.nand[5])
    assert restored.expected_stock_fingerprint == 'ID=offline-third-party'
    assert peer.mutations == []


def test_source_import_requires_recorded_full_window_hashes(saved_source, tmp_path):
    peer, source, _directory = saved_source
    raw = tmp_path / "mtd5.bin"
    raw.write_bytes(source.images[5].read())
    identity = tmp_path / "unit.json"
    identity.write_bytes(tx._json(peer.unit))
    environment = tmp_path / "stock.env"
    environment.write_bytes(b"bootcmd=run stock\nnew_stock_key=1\n")
    fingerprint = tmp_path / "stock-release"
    fingerprint.write_bytes(b"ID=offline-stock\n")
    parser = argparse.ArgumentParser()
    cli.add_arguments(parser)
    args = parser.parse_args(["source-import", "--family", source.family_key,
        "--source", str(tmp_path / "imported"), "--identity-file", str(identity),
        "--stock-env", str(environment), "--stock-fingerprint", str(fingerprint),
        "--raw-window", "5:" + hashlib.sha256(raw.read_bytes()).hexdigest() + ":" + str(raw)])
    assert cli.run(args)["state"] == "stock_source_retained"
    assert tx.load_stock_restore_source(args.source).manifest_sha256 == source.manifest_sha256
    args.source = tmp_path / "wrong"
    raw.write_bytes(b"X" * len(raw.read_bytes()))
    with pytest.raises(tx.RevertTransactionError, match="SHA-256"):
        cli.run(args)
    assert not args.source.exists()


@pytest.mark.parametrize("changed", ["environment", "unit", "boot"])
def test_backup_cannot_mix_different_controller_states(saved_source, tmp_path, changed):
    peer, source, _directory = saved_source
    args = parsed(saved_source, tmp_path, "prepare")
    config = cli.StockRevertSshConfig(args.host, args.known_hosts, args.host_key_sha256)
    with adapter_factory(peer)(config) as adapter:
        capture = adapter.capture
        def changed_capture(part):
            image = capture(part)
            if part == 0:
                if changed == "environment": peer.env["foreign"] = "change"
                if changed == "unit": peer.unit["mac"] = "02:00:00:00:00:80"
                if changed == "boot": adapter.observed_boot_id = lambda: "21234567-89ab-4cde-89ab-0123456789ab"
            return image
        adapter.capture = changed_capture
        with pytest.raises(tx.RevertTransactionError):
            tx.prepare_revert(adapter, source, args.workspace)
    assert peer.mutations == []
    assert not (args.workspace / "prepared.json").exists()
