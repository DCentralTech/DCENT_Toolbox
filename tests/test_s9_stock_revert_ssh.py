# SPDX-License-Identifier: GPL-3.0-only
from dataclasses import replace
import hashlib
from pathlib import Path
import shlex

import pytest

from dcent_toolbox.core import s9_stock_restore as s9
from dcent_toolbox.core import stock_revert_transaction as tx
from dcent_toolbox.core.stock_revert_ssh import ParamikoStockRevertAdapter, StockRevertSshConfig
from tests.test_s9_stock_restore import env_record, STOCK_ENV
from tests.test_stock_revert_ssh import Peer, Channel, Key


NATIVE_ENV = {"firmware": "1", "bootcmd": "run braiins_nandboot", "upgrade_stage": "0"}


class EnvChannel(Channel):
    def sendall(self, data):
        command = data.decode().strip()
        if not command.startswith("fw_setenv "):
            return super().sendall(data)
        self.peer.commands.append(command)
        words = shlex.split(command)
        configuration, script = words[2], words[-1]
        header = self.peer.header(configuration)
        _status, environment = self.peer.read_environment(header)
        for line in self.peer.staged[script].decode().splitlines():
            key, separator, value = line.partition(" ")
            if separator:
                environment[key] = value
            else:
                environment.pop(key, None)
        self.peer.env = environment
        self.peer.nand[4][:0x20000] = env_record(environment.items(), header=header)
        self.peer.mutations.append(("fw_setenv", header, dict(environment)))
        if self.peer.consume("drop-after-first-env-record"):
            raise ConnectionError("offline loss after first CRC-valid environment record")
        if header == 5:
            self.peer.nand[4][0x20000:0x40000] = env_record(environment.items(), header=5)
        self.complete(0)


class EnvPeer(Peer):
    def __init__(self):
        self.family = tx.AM1_S9_10MTD
        self.target = "am1-s9"
        self.unit = {"board_target": "am1-s9", "model": s9.BOOT_IDENTITIES[0][0],
                     "compatible": list(s9.BOOT_IDENTITIES[0][1]), "mac": "02:00:00:00:00:09"}
        self.env = dict(NATIVE_ENV)
        raw = env_record(self.env.items(), header=5)
        self.nand = {4: bytearray(raw + raw + b"\xff" * 0x40000)}
        self.commands, self.mutations = [], []
        self.staged, self._client, self.fault = {}, self, None
        self.cmdline = "root=/dev/ram0"

    def header(self, path):
        lines = self.staged[path].decode().splitlines()
        assert all(line.startswith("/dev/mtd4 ") for line in lines)
        assert lines[0] == "/dev/mtd4 0x0 0x20000 0x20000 1"
        if len(lines) == 2:
            assert lines[1] == "/dev/mtd4 0x20000 0x20000 0x20000 1"
        return 5 if len(lines) == 2 else 4

    def read_environment(self, header):
        offsets = (0, 0x20000) if header == 5 else (0,)
        for offset in offsets:
            try:
                return 0, s9.decode_environment_record(bytes(self.nand[4][offset:offset + 0x20000]), header)
            except tx.RevertTransactionError:
                pass
        return 1, {"bootcmd": "untrusted compiled default", "compiled_extra": "must delete"}

    def run(self, command, timeout):
        if command.startswith("fw_printenv "):
            self.commands.append(command)
            header = self.header(shlex.split(command)[2])
            code, values = self.read_environment(header)
            return code, "\n".join(f"{key}={value}" for key, value in values.items())
        return super().run(command, timeout)

    def read_file(self, path, limit=65536):
        if path == "/proc/cmdline":
            return self.cmdline.encode()
        return super().read_file(path, limit)

    def open_session(self, **kwargs):
        return EnvChannel(self)


def config(peer, *, pending=False):
    return StockRevertSshConfig("192.0.2.9", Path("offline-known_hosts"),
        hashlib.sha256(Key().asbytes()).hexdigest(), expected_identity=peer.unit,
        s9_stock_environment=dict(STOCK_ENV), allow_s9_stock_environment=pending)


def stock_entries():
    return list(STOCK_ENV) + [(key, None) for key in NATIVE_ENV if key not in dict(STOCK_ENV)]


def bind_codec_fixture(adapter):
    # These tests isolate the actual environment codec from full-window NAND
    # I/O. Complete durable-backup admission is exercised by the 48-case SSH
    # transaction matrix and the full S9 transaction tests.
    adapter._prepared = {"stock_env": STOCK_ENV, "env_before": NATIVE_ENV}


def test_real_fw_setenv_conversion_uses_explicit_profiles_and_deletes_defaults():
    peer = EnvPeer()
    with ParamikoStockRevertAdapter(config(peer), transport=peer) as adapter:
        assert adapter.fw_printenv() == NATIVE_ENV
        bind_codec_fixture(adapter)
        adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
        assert adapter.fw_printenv() == dict(STOCK_ENV)
        assert s9.decode_environment_record(bytes(peer.nand[4][:0x20000]), 4) == dict(STOCK_ENV)
        assert s9.decode_environment_record(bytes(peer.nand[4][0x20000:0x40000]), 5) == NATIVE_ENV
        rollback = list(NATIVE_ENV.items()) + [(key, None) for key, _ in STOCK_ENV if key not in NATIVE_ENV]
        adapter.fw_setenv_script(rollback, environment_format="s9-redundant")
        assert adapter.fw_printenv() == NATIVE_ENV
        assert all(s9.decode_environment_record(bytes(peer.nand[4][offset:offset + 0x20000]), 5) == NATIVE_ENV
                   for offset in (0, 0x20000))
    assert all(item[0] == "fw_setenv" for item in peer.mutations)
    assert not any("nandwrite" in command or "flash_erase" in command for command in peer.commands)


def test_interrupted_format_conversion_requires_retained_pending_context():
    peer = EnvPeer()
    peer.fault = "drop-after-first-env-record"
    with ParamikoStockRevertAdapter(config(peer), transport=peer) as adapter:
        bind_codec_fixture(adapter)
        with pytest.raises(ConnectionError):
            adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
    with ParamikoStockRevertAdapter(config(peer), transport=peer) as adapter:
        with pytest.raises(tx.RevertTransactionError, match="outside its stock transaction"):
            adapter.fw_printenv()
    with ParamikoStockRevertAdapter(config(peer, pending=True), transport=peer) as adapter:
        assert adapter.fw_printenv() == dict(STOCK_ENV)
        bind_codec_fixture(adapter)
        adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
        assert adapter.fw_printenv() == dict(STOCK_ENV)


def test_crc_torn_record_requires_bound_phase_and_replays_without_default_selectors():
    peer = EnvPeer()
    peer.nand[4][:] = b"\xff" * len(peer.nand[4])
    with ParamikoStockRevertAdapter(config(peer, pending=True), transport=peer) as adapter:
        bind_codec_fixture(adapter)
        with pytest.raises(tx.RevertTransactionError, match="CRC-valid"):
            adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
        assert peer.mutations == []
        # The full transaction sets this only from its checked env-flip journal
        # phase after binding all before-images, selectors and original proof.
        adapter._repair_environment_format = "s9-stock-single"
        adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
        assert adapter.fw_printenv() == dict(STOCK_ENV)
        assert "compiled_extra" not in adapter.fw_printenv()
        adapter.fw_setenv_script(stock_entries(), environment_format="s9-stock-single")
        assert adapter.fw_printenv() == dict(STOCK_ENV)


@pytest.mark.parametrize("fault", ["selector", "missing-selector", "mounted", "incomplete-plan", "wrong-stock-values"])
def test_s9_plan_and_env_refusals_precede_mutations(fault):
    peer = EnvPeer()
    if fault == "selector": peer.cmdline = "ubi.mtd=8"
    if fault == "missing-selector":
        peer.nand[4][:0x20000] = env_record((("bootslot", "a"),), header=5)
        peer.nand[4][0x20000:0x40000] = peer.nand[4][:0x20000]
    if fault == "mounted": peer.fault = "mounted-window"
    with ParamikoStockRevertAdapter(config(peer), transport=peer) as adapter:
        with pytest.raises(tx.RevertTransactionError):
            if fault == "wrong-stock-values":
                bind_codec_fixture(adapter)
                adapter.fw_setenv_script((("bootcmd", "run arbitrary"),), environment_format="s9-stock-single")
            else:
                parts = (7,) if fault == "incomplete-plan" else tuple(part for part, _ in tx.AM1_S9_10MTD.windows)
                adapter.validate_write_plan(parts)
    assert peer.mutations == []


def test_stock_source_dt_transition_remains_exact_unit_bound():
    peer = EnvPeer()
    expected = {**peer.unit, "model": "Xilinx Zynq"}
    with ParamikoStockRevertAdapter(replace(config(peer), expected_identity=expected), transport=peer) as adapter:
        assert adapter.identity()["model"] == s9.BOOT_IDENTITIES[0][0]
        peer.unit["mac"] = "02:00:00:00:00:80"
        with pytest.raises(tx.RevertTransactionError, match="physical identity"):
            adapter.identity()
