"""Real SSH adapter and transaction exercised against an inert wire peer."""
from dataclasses import replace
import hashlib
from pathlib import Path
import re
import shlex

import pytest

from dcent_toolbox.core import stock_revert_transaction as tx
from dcent_toolbox.core.stock_revert_ssh import (
    ParamikoStockRevertAdapter, StockRevertSshConfig, parse_environment, parse_proc_mtd,
)

ERASE = 0x20000
KEY = b"offline-paramiko-peer-key"


def test_canonical_s19j_runtime_target_admits_only_its_exact_bound_identity():
    from types import SimpleNamespace
    observed = {"board_target": "am2-s19j", "model": "Antminer S19j Pro",
                "compatible": ["xlnx,zynq-7000"], "mac": "02:00:00:00:00:79"}
    adapter = SimpleNamespace(identity=lambda: dict(observed))
    assert tx._identity_gate(dict(observed), adapter, None, tx.AM2_DUAL_UBI) == observed
    for target in ("am2-s19jpro", "am2-s19jpro-zynq", "am2-s19pro", "am3-s19jpro-aml"):
        with pytest.raises(tx.RevertTransactionError):
            tx._identity_gate(dict(observed, board_target=target), adapter, None, tx.AM2_DUAL_UBI)
    observed["board_target"] = "am3-s19jpro-aml"
    with pytest.raises(tx.RevertTransactionError, match="not family"):
        tx._identity_gate(None, adapter, None, tx.AM2_DUAL_UBI)

class Key:
    def asbytes(self): return KEY
    def get_name(self): return "ssh-ed25519"
    def get_base64(self): return "OFFLINE_FIXTURE_KEY"


class Channel:
    """A remote shell peer, not a replacement for the production adapter."""
    def __init__(self, peer):
        self.peer = peer
        self.output = bytearray()
        self.closed = False
        self.marker = b""

    def exec_command(self, command):
        assert command.index("flock -n 9") < command.index("S82dcentrald stop")
        assert command.index("S82dcentrald stop") < command.index("S82dcentrald safety")
        assert "pidof dcentrald bosminer cgminer bmminer" in command
        self.marker = re.search(r"DCENT_REVERT_[0-9a-f]{32}", command)[0].encode()
        self.complete(71 if self.peer.consume("cutoff-failed") else 0)

    def complete(self, status):
        self.output.extend(b"\n" + self.marker + b" " + str(status).encode() + b"\n")

    def sendall(self, data):
        command = data.decode().rstrip("\n")
        self.peer.commands.append(command)
        if "/bad_blocks" in command:
            self.complete(81 if self.peer.consume("bad-block") or self.peer.consume("mounted-window") else 0)
            return
        if "flash_erase " in command:
            match = re.search(r"flash_erase /dev/mtd([0-9]+) ([0-9]+) 1", command)
            part, offset = map(int, match.groups())
            assert part in {item[0] for item in self.peer.family.windows}
            assert part != self.peer.family.env_row_index
            self.peer.mutations.append(("erase", part, offset))
            self.peer.nand[part][offset:offset + ERASE] = b"\xff" * ERASE
            if self.peer.consume("drop-after-erase"):
                raise ConnectionError("injected SSH drop after physical erase")
            tokens = shlex.split(command.replace(";", " ; "))
            start = tokens.index("nandwrite")
            assert tokens[start + 1] == "--noskipbad"
            raw = self.peer.staged[tokens[start + 5]]
            self.peer.nand[part][offset:offset + ERASE] = raw
            self.peer.mutations.append(("write", part, offset))
            if self.peer.consume("drop-after-write"):
                raise ConnectionError("injected SSH drop after physical write")
            if self.peer.consume("corrupt-after-write"):
                self.peer.nand[part][offset] ^= 1
        elif command.startswith("fw_setenv "):
            path = shlex.split(command)[-1]
            for index, line in enumerate(self.peer.staged[path].decode().splitlines()):
                key, _, value = line.partition(" ")
                if " " not in line:
                    value = None
                    self.peer.env.pop(key, None)
                else:
                    self.peer.env[key] = value
                self.peer.mutations.append(("fw_setenv", key, value))
                if index == 0 and self.peer.consume("drop-mid-environment"):
                    raise ConnectionError("injected SSH drop during selector update")
            if self.peer.consume("wrong-environment-readback"):
                self.peer.env["upgrade_stage"] = "wrong"
        self.complete(0)

    def recv_ready(self): return bool(self.output)
    def recv(self, size):
        result = bytes(self.output[:size])
        del self.output[:size]
        return result
    def recv_stderr_ready(self): return False
    def recv_stderr(self, _size): return b""
    def exit_status_ready(self): return self.closed
    def shutdown_write(self): pass
    def close(self): self.closed = True


class Peer:
    def __init__(self, family):
        self.family = family
        self.target = sorted(family.board_targets)[0]
        self.unit = {"board_target": self.target, "model": "Exact offline controller",
                     "compatible": ["vendor,exact-offline-board"], "mac": "02:00:00:00:00:79"}
        self.nand = {index: bytearray(bytes([index + 1]) * row.size)
                     for index, row in enumerate(family.rows)}
        self.env = {"bootcmd": "run current", "upgrade_stage": "2"}
        if family.key == "am2-dual-ubi-10mtd":
            self.env["firmware"] = "1"
        self.commands = []
        self.mutations = []
        self.staged = {}
        self.fault = None
        self._client = self

    def consume(self, fault):
        if self.fault == fault:
            self.fault = None
            return True
        return False

    def open(self): pass
    def close(self): pass
    def get_transport(self): return self
    def get_remote_server_key(self): return Key()
    def is_active(self): return True
    def open_session(self, **_kwargs): return Channel(self)

    def read_file(self, path, limit=65536):
        data = {
            "/etc/dcentos/board_target": self.unit["board_target"].encode(),
            "/proc/device-tree/model": self.unit["model"].encode() + b"\x00",
            "/proc/device-tree/compatible": b"\x00".join(value.encode() for value in self.unit["compatible"]),
            "/sys/class/net/eth0/address": self.unit["mac"].encode(),
            "/etc/os-release": b'ID=offline-third-party\n',
            "/proc/sys/kernel/random/boot_id": b"01234567-89ab-4cde-89ab-0123456789ab",
            "/proc/cmdline": b"root=/dev/ram0",
        }
        if path == "/proc/mtd":
            lines = ['dev:    size   erasesize  name']
            lines += [f'mtd{i}: {r.size:08x} 00020000 "{r.name}"' for i, r in enumerate(self.family.rows)]
            return ("\n".join(lines) + "\n").encode()
        if path == "/etc/fw_env.config":
            if self.family.key == "am2-dual-ubi-10mtd" and not self.consume("wrong-env-device"):
                from dcent_toolbox.core.am2_first_install_executor import FW_ENV_CONFIG
                return FW_ENV_CONFIG
            device = "/dev/nand_env" if self.family.env_row_index is None else f"/dev/mtd{self.family.env_row_index}"
            size = "0x10000" if self.family.env_row_index is None else "0x20000"
            if self.consume("wrong-env-device"):
                device = "/dev/mtd4"
            return f"{device} 0x0 {size} 0x20000\n".encode()
        result = data[path]
        assert len(result) <= limit
        return result

    def run(self, command, _timeout):
        if command.startswith("if test -f /etc/dcentos/board_target;"):
            return 0, self.unit["board_target"]
        self.commands.append(command)
        if command == "id -u": return 0, "0\n"
        if command.startswith("sha256sum /dev/mtd"):
            part = int(command.rsplit("mtd", 1)[1])
            digest = hashlib.sha256(self.nand[part]).hexdigest()
            if self.consume("capture-digest-mismatch"): digest = "0" * 64
            return 0, f"{digest}  /dev/mtd{part}\n"
        if command.startswith("fw_printenv"):
            return 0, "".join(f"{key}={value}\n" for key, value in self.env.items())
        return 0, ""

    def download_file(self, path, destination, size):
        part = int(path.rsplit("mtd", 1)[1])
        raw = bytes(self.nand[part])
        assert len(raw) == size
        if self.consume("short-capture"): raw = raw[:-1]
        destination.write_bytes(raw)

    def stage(self, directory, files):
        if self.consume("upload-readback-mismatch"):
            raise tx.RevertTransactionError("injected independent upload readback mismatch")
        for name, data in files.items():
            self.staged[directory + "/" + name] = data


@pytest.fixture(params=("classic-aml-7mtd", "s19k-aml-6mtd", "am3-bb-12mtd", "am2-dual-ubi-10mtd"))
def unit(request, monkeypatch):
    # Keep each exact family row/name/window contract while using two erase
    # blocks per fixture partition, so48 cases need no large NAND allocation.
    original = next(f for f in tx.FAMILY_LAYOUTS if f.key == request.param)
    family = replace(original, rows=tuple(
        replace(row, name=row.name or f"observed-unpinned-{index}", size=2 * ERASE)
        for index, row in enumerate(original.rows)))
    monkeypatch.setattr(tx, "FAMILY_LAYOUTS", (family,))
    peer = Peer(family)
    config = StockRevertSshConfig("192.0.2.1", Path("unused-offline-known-hosts"), hashlib.sha256(KEY).hexdigest())
    adapter = ParamikoStockRevertAdapter(config, transport=peer)
    source = tx.build_stock_restore_source(
        family_key=family.key, unit=peer.unit,
        images={part: tx.SparseImage.from_bytes(bytes([part + 50]) * 2 * ERASE)
                for part, _ in family.windows},
        stock_env=(("bootcmd", "run stock"), ("upgrade_stage", "0")),
        expected_stock_fingerprint='ID=stock-bitmain',
    )
    return adapter, peer, source


FAULTS = (
    "none", "wrong-source-unit", "wrong-source-model", "wrong-source-digest",
    "wrong-env-device", "short-capture", "capture-digest-mismatch", "cutoff-failed",
    "bad-block", "mounted-window", "upload-readback-mismatch", "drop-after-erase",
    "drop-after-write", "corrupt-after-write", "drop-mid-environment", "wrong-environment-readback",
)


@pytest.mark.parametrize("fault", FAULTS)
def test_production_adapter_48_case_fault_matrix(unit, tmp_path, fault):
    adapter, peer, source = unit
    before = {part: bytes(raw) for part, raw in peer.nand.items()}
    workspace = tmp_path / "transaction"
    if fault.startswith("wrong-source-"):
        if fault == "wrong-source-digest":
            source = replace(source, manifest_sha256="0" * 64)
        else:
            wrong_unit = {**source.unit, "mac" if fault == "wrong-source-unit" else "model": "another-unit"}
            source = tx.build_stock_restore_source(
                family_key=source.family_key, unit=wrong_unit, images=source.images,
                stock_env=source.stock_env, expected_stock_fingerprint=source.expected_stock_fingerprint)
    else:
        peer.fault = fault
    with adapter:
        if fault in {"wrong-source-unit", "wrong-source-model", "wrong-source-digest",
                     "wrong-env-device", "short-capture", "capture-digest-mismatch", "cutoff-failed"}:
            with pytest.raises((tx.RevertTransactionError, ConnectionError)):
                if fault == "cutoff-failed": adapter.quiesce()
                tx.prepare_revert(adapter, source, workspace)
            assert peer.mutations == []
            assert {part: bytes(raw) for part, raw in peer.nand.items()} == before
            return
        tx.prepare_revert(adapter, source, workspace)
        if fault in {"bad-block", "mounted-window"}:
            with pytest.raises(tx.RevertTransactionError):
                tx.execute_revert(adapter, workspace, confirmed=True)
            assert peer.mutations == []
            return
        if fault.startswith("drop-"):
            with pytest.raises(ConnectionError):
                tx.execute_revert(adapter, workspace, confirmed=True)
            outcome = tx.resume_revert(adapter, workspace, confirmed=True)
        else:
            outcome = tx.execute_revert(adapter, workspace, confirmed=True)
        if fault in {"bad-block", "mounted-window", "upload-readback-mismatch",
                     "corrupt-after-write", "wrong-environment-readback"}:
            assert outcome["state"] == "restored_factory_state_after_fault"
            assert outcome.get("error")
            for part, raw in before.items():
                assert bytes(peer.nand[part]) == raw
        else:
            assert outcome["state"] == "stock_restored_boot_pending"
            for part, image in source.images.items():
                assert bytes(peer.nand[part]) == image.read()
            assert peer.env["bootcmd"] == "run stock"
            assert peer.env["upgrade_stage"] == "0"
        for part, raw in before.items():
            if part not in source.images:
                assert bytes(peer.nand[part]) == raw
        assert not any("reboot" in command or "sysrq" in command for command in peer.commands)
        first_env = next((i for i, operation in enumerate(peer.mutations) if operation[0] == "fw_setenv"), None)
        assert first_env is None or any(item[0] == "write" for item in peer.mutations[:first_env])


@pytest.mark.parametrize("raw", ("", "Warning: Bad CRC, using default environment\na=b", "a=b\na=c", "a=b\nwarning", "a b=c"))
def test_environment_parser_never_treats_default_or_ambiguous_output_as_valid(raw):
    with pytest.raises(tx.RevertTransactionError): parse_environment(raw)


@pytest.mark.parametrize("raw", (
    '', 'dev: size erasesize name\nmtd1: 00040000 00020000 "root"\n',
    'dev: size erasesize name\nmtd0: 00040000 00010000 "root"\n',
    'dev: size erasesize name\nmtd0: 00040000 00020000 "root"\nmtd0: 00040000 00020000 "root"\n',
))
def test_mtd_parser_rejects_aliases_and_unexpected_erase_geometry(raw):
    with pytest.raises(tx.RevertTransactionError): parse_proc_mtd(raw)


def test_direct_mutations_require_complete_bound_backup(unit, tmp_path):
    adapter, peer, source = unit
    part = next(iter(source.images))
    with adapter:
        with pytest.raises(tx.RevertTransactionError, match="full backup"):
            adapter.replace_window(part, source.images[part])
        with pytest.raises(tx.RevertTransactionError, match="full backup"):
            adapter.fw_setenv_script(source.stock_env)
        workspace = tmp_path / "transaction"
        tx.prepare_revert(adapter, source, workspace)
        # A preserved partition is just as mandatory as a write window.
        kept = next(i for i in range(len(peer.family.rows)) if i not in source.images)
        (workspace / "before" / f"mtd{kept}" / "b00000000.bin").write_bytes(b"X" * ERASE)
        with pytest.raises(tx.RevertTransactionError):
            adapter.bind_transaction(workspace)
    assert peer.mutations == []


def test_prepared_identity_and_env_cannot_change_without_journal_binding(unit, tmp_path):
    import json
    adapter, peer, source = unit
    workspace = tmp_path / "transaction"
    with adapter:
        tx.prepare_revert(adapter, source, workspace)
        path = workspace / "prepared.json"
        prepared = json.loads(path.read_bytes())
        prepared["env_before"]["bootcmd"] = "run foreign"
        path.write_bytes(tx._json(prepared))
        with pytest.raises(tx.RevertTransactionError, match="journal binding"):
            tx.execute_revert(adapter, workspace, confirmed=True)
    assert peer.mutations == []
