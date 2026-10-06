# SPDX-License-Identifier: GPL-3.0-only
"""Signed host transaction tests; target MTD execution is tested separately."""
from dataclasses import replace
import gzip
import hashlib
import io
import json
from pathlib import Path
import shlex
import struct
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import am2_stock8_executor as ex
from dcent_toolbox.core import am2_xil_first_install as contract
from dcent_toolbox.core.am2_install_network import static_network, stock_network
from tests.test_am2_first_install_executor import _boot_templates, _fabric, _kernel, _rootfs, _writer_elf
from tests.am2_runtime_fixture import am2_signed_rootfs  # noqa: F401
from tests.test_am2_stock_recovery import backup  # noqa: F401 -- shared real full-NAND fixture


class RecordingTransport:
    target_host = "192.0.2.10"

    def __init__(self):
        self.opens = 0
        self.closed = False
        self.fail = ""
        self.calls = []
        self.files = {"/sys/class/net/eth0/address": b"02:00:00:00:00:01\n",
                      "/proc/mtd": ex.PROC_MTD,
                      "/config/sn": b"SN0123456789\n",
                      "/config/network.conf": b"dhcp=false\nipaddress=192.0.2.10\nnetmask=255.255.255.0\ngateway=192.0.2.1\ndnsservers=192.0.2.1\n",
                      "/etc/dropbear/dropbear_ed25519_host_key": b"fixture server identity"}

    def open(self): self.opens += 1
    def close(self): self.closed = True
    def read_file(self, path, limit=1048576):
        if path not in self.files: raise FileNotFoundError(path)
        return self.files[path]

    def stage(self, directory, files):
        self.directory = directory
        self.staged = files
        self.files.update({directory + "/" + name: value for name, value in files.items()})

    def run(self, command, timeout=600):
        self.calls.append(command)
        parts = shlex.split(command)
        mode = parts[2]
        phase = "stage2" if parts[1] == "/usr/sbin/dcent-stock-stage2" else "stage1"
        anchor = (hashlib.sha256(self.files["/tmp/dcent-stock-recovery/inputs/request"]).hexdigest()
                  if phase == "stage2" else parts[4])
        state = ("preflight_ready" if mode == "preflight" else
                 "stock_kernel_restored" if mode == "restore-kernel" else
                 "stock_boot_window_restored" if mode == "restore-stock-kernel" else
                 "kernel_committed" if phase == "stage1" else "committed")
        rc = 0
        if self.fail == mode:
            state, rc = "kernel_commit_pending", 1
        return rc, (f"schema=dcentos.am2-stock8-{phase}-receipt.v1\nrequest_sha256={anchor}\n"
                    f"state={state}\nreboot_performed=false\n")


@pytest.fixture
def setup(tmp_path, backup, monkeypatch, am2_signed_rootfs):
    authority, rootfs = am2_signed_rootfs
    closure = {name: ("closure-" + name).encode() for name in ex.HELD_CLOSURE}
    monkeypatch.setattr(ex, "HELD_CLOSURE", {name: ex._sha(raw) for name, raw in closure.items()})
    monkeypatch.setattr(ex, "FPGA_SHA256", ex._sha(b"F" * 2083859))
    transition = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 1048580) + bytes(1048572)
    files = {"kernel": _kernel(), "rootfs": rootfs, "am2-fabric.itb": _fabric(monkeypatch),
             "am2-nand-window": _writer_elf(), "transition.itb": transition,
             "system.bit.gz": gzip.compress(b"F" * 2083859),
             "bootenv1.json": _boot_templates()["payload/bootenv1.json"],
             "stock8-stage2.sh": b"#!/bin/sh\n# pinned fixture stage2\n",
             "stock8-bootstrap.sh": b"#!/bin/sh\n# pinned fixture bootstrap\n", **closure}
    defaults = Path(__file__).resolve().parents[2] / "dcentos/scripts/first_install/stock8-boot-defaults.env"
    files["env.defaults"] = defaults.read_bytes()
    files["stock8-template.json"] = json.dumps({
        "schema": "dcentos.am2-stock8-recovery-template.v1",
        "source_sha256": "dc795c621c0a70fd92c560f54434ab1e4617fe3da97c7e2795780b2bcb7af492",
        "writer_sha256": ex._sha(files["am2-nand-window"]),
        "transition_sha256": ex._sha(transition), "transition_bytes": len(transition),
        "bootstrap_sha256": ex._sha(files["stock8-bootstrap.sh"]),
        "stage2_sha256": ex._sha(files["stock8-stage2.sh"])}).encode()
    members = {member: files[name] for name, member in ex.MEMBERS.items()}
    members[contract.STAGE1_MEMBER] = ex.STAGE1_PATH.read_bytes()
    public = authority.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    manifest = {"schema": contract.CAPSULE_SCHEMA, "package_type": contract.CAPSULE_PACKAGE_TYPE,
                "version": "1.2.3", "board_target": "am2-s19jpro-zynq",
                "accepted_source_layouts": [ex.SOURCE], "transition_mechanism": "boot_chain_repartition",
                "post_install_artifact": "fixture.tar", "migration_scope": "unit custody",
                "checksums": {name: ex._sha(raw) for name, raw in members.items()}}
    encoded = json.dumps(manifest, sort_keys=True).encode()
    members.update({contract.MANIFEST_MEMBER: encoded, contract.SIGNATURE_MEMBER: authority.sign(encoded)})
    capsule = tmp_path / "capsule.tar.gz"
    with tarfile.open(capsule, "w:gz") as archive:
        for name, raw in members.items():
            row = tarfile.TarInfo(name); row.size = len(raw)
            archive.addfile(row, io.BytesIO(raw))
    config = tmp_path / "mining.toml"; config.write_text('[mining]\nenabled=false\nmodel="s19jpro"\n')
    recovery = tmp_path / "sd.img"; recovery.write_bytes(b"physical-recovery-fixture")
    inputs = ex.Am2Stock8Inputs(capsule, "am2-s19jpro-zynq", ex.SOURCE,
                                "02:00:00:00:00:01", "UGwTbXBXBBfOZ0vH", backup,
                                recovery, ex._sha(recovery.read_bytes()), config)
    return inputs, RecordingTransport(), tmp_path / "session.json", files


def test_signed_stock8_host_prepares_unit_recovery_and_commits_kernel_last(setup):
    inputs, transport, session, _ = setup
    result = ex.execute_am2_stock8_first_install(inputs, transport, session, confirm=True)
    assert result["state"] == "kernel_committed" and transport.closed
    assert [shlex.split(call)[2] for call in transport.calls] == ["preflight", "install"]
    assert all("reboot" not in call for call in transport.calls)
    assert "rootfs" not in transport.staged
    request = ex._parse_kv(transport.staged["request"].decode())
    defaults = ex._parse_kv(transport.staged["env.defaults"].decode())
    assert defaults["dcent_stock_request_sha256"] == result["migration_request_sha256"]
    assert defaults["recovery_net_ip"] == "192.0.2.10"
    assert defaults["factory_reset"] == "no" and "uenv_reset" not in defaults
    assert request["migration_sha256"] == ex._sha(transport.staged["migration.container"])
    with tarfile.open(fileobj=io.BytesIO(transport.staged["migration.container"][1048576:])) as tar:
        assert tar.extractfile("network-static").read().startswith(b"IP=192.0.2.10\n")
        assert ex._sha(tar.extractfile("ssh-authorized_keys").read()) == result["recovery_client_public_sha256"]
        assert tar.extractfile("ssh-host-ed25519").read() == b"fixture server identity"
    assert Path(result["recovery_client_key_path"]).is_file()


def test_stock8_resume_binds_recovery_executor_request_and_credentials(setup):
    inputs, transport, session, files = setup
    result = ex.execute_am2_stock8_first_install(inputs, transport, session, confirm=True)
    with tarfile.open(fileobj=io.BytesIO(transport.staged["migration.container"][1048576:])) as tar:
        transport.files["/tmp/dcent-stock-recovery/inputs/request"] = tar.extractfile("request").read()
    transport.files["/usr/sbin/dcent-stock-stage2"] = files["stock8-stage2.sh"]
    resumed = ex.resume_am2_stock8_first_install(session, transport, recovery_boot=True,
                                                action="install", confirm=True)
    assert resumed["state"] == "committed" and resumed["phase"] == "stage2"
    assert resumed["recovery_client_key_path"] == result["recovery_client_key_path"]
    transport.files["/usr/sbin/dcent-stock-stage2"] += b"changed"
    with pytest.raises(ValueError, match="executor/request changed"):
        ex.resume_am2_stock8_first_install(session, transport, recovery_boot=True)


def test_stock8_indeterminate_kernel_retains_receipt_and_explicit_restore_route(setup):
    inputs, transport, session, _ = setup
    transport.fail = "install"
    with pytest.raises(ValueError, match="incomplete"):
        ex.execute_am2_stock8_first_install(inputs, transport, session, confirm=True)
    assert json.loads(session.read_text())["state"] == "kernel_commit_pending"
    transport.fail = ""
    ex.resume_am2_stock8_first_install(session, transport, action="restore-kernel", confirm=True)
    assert shlex.split(transport.calls[-1])[2] == "restore-kernel"


def test_stock8_requires_confirmation_before_contact(setup):
    inputs, transport, session, _ = setup
    with pytest.raises(ValueError, match="confirmation"):
        ex.execute_am2_stock8_first_install(inputs, transport, session)
    assert transport.opens == 0 and not session.exists()


def test_stock8_rejects_wrong_source_and_changed_live_identity(setup):
    inputs, transport, session, _ = setup
    with pytest.raises(ValueError, match="source"):
        ex.execute_am2_stock8_first_install(replace(inputs, source_layout="stock-3part-single-slot"), transport, session, confirm=True)
    transport.files["/proc/mtd"] = b"another layout"
    with pytest.raises(ValueError, match="unit/map"):
        ex.execute_am2_stock8_first_install(inputs, transport, session, confirm=True)
    assert transport.calls == []


def test_stock8_public_recovery_metadata_cannot_stale_after_script_edit(setup):
    inputs, _, _, _ = setup
    files, _ = ex.executable_stock8_members(inputs.capsule, inputs.board_target)
    files["stock8-stage2.sh"] += b"different transaction"
    with pytest.raises(ValueError, match="composition"):
        ex.validate_stock8_files(files)


@pytest.mark.parametrize("raw", [b"IP=$(touch /tmp/pwn)\nMASK=24\nGW=\nDNS=\n",
                                 b"IP=192.0.2.3\nMASK=255.0.255.0\nGW=\nDNS=\n",
                                 b"IP=192.0.2.3\nMASK=24\nGW=203.0.113.1\nDNS=\n"])
def test_static_network_is_data_only_and_gateway_is_local(raw):
    with pytest.raises(ValueError): static_network(raw)


def test_dhcp_preserves_dhcp_and_static_uses_dotted_mask():
    assert stock_network(b"dhcp=true\nipaddress=192.0.2.3\n") == (b"", {})
    raw, env = static_network(b"IP=192.0.2.3\nMASK=24\nGW=192.0.2.1\nDNS=\n")
    assert b"MASK=255.255.255.0\n" in raw and env["recovery_net_mask"] == "255.255.255.0"


def test_stock_quoted_scalars_and_multiple_dns_survive_without_evaluation():
    raw, env = stock_network(b'# stock network\ndhcp="false"\nipaddress=\'192.0.2.3\'\nnetmask="255.255.255.0"\ndnsservers="192.0.2.53 198.51.100.53"\n')
    assert raw == b"IP=192.0.2.3\nMASK=255.255.255.0\nGW=\nDNS=192.0.2.53 198.51.100.53\n"
    assert env["recovery_net_dns_servers"] == "192.0.2.53 198.51.100.53"
    assert stock_network(b'dhcp="true"\n') == (b"", {})
    assert static_network(b"IP=192.0.2.3\nMASK=24\n")[0].endswith(b"GW=\nDNS=\n")


@pytest.mark.parametrize("raw", [b'dhcp="false"\nipaddress="$(touch /tmp/pwn)"\n',
                                 b'dhcp="true\n', b'dhcp="true"; reboot\n',
                                 b'dhcp=false\nipaddress=192.0.2.3\nnetmask=24\ndnsservers="1.1.1.1 8.8.8.8 9.9.9.9 4.4.4.4"\n'])
def test_stock_network_rejects_expressions_and_unrepresentable_dns(raw):
    with pytest.raises(ValueError):
        stock_network(raw)


def test_cli_resume_selects_stock_recovery_phase_from_retained_session(tmp_path, monkeypatch):
    import argparse
    from dcent_toolbox.cli.commands import am2_first_install as cli
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers())
    session = tmp_path / "stock-session.json"
    session.write_text(json.dumps({"schema": ex.SESSION_SCHEMA}))
    calls = []
    monkeypatch.setattr(ex, "resume_am2_stock8_first_install", lambda *args, **kwargs: calls.append((args, kwargs)) or {"state": "committed"})
    args = parser.parse_args(["am2-first-install", "resume", "--host", "192.0.2.10",
                              "--known-hosts", str(tmp_path / "known_hosts"), "--session", str(session),
                              "--recovery-boot", "--action", "restore-stock-kernel", "--yes"])
    assert cli.run(args) == 0
    assert calls[0][1] == {"action": "restore-stock-kernel", "confirm": True, "recovery_boot": True}


def test_cli_refuses_dual_postboot_switch_for_stock_session(tmp_path):
    import argparse
    from dcent_toolbox.cli.commands import am2_first_install as cli
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers())
    session = tmp_path / "stock-session.json"
    session.write_text(json.dumps({"schema": ex.SESSION_SCHEMA}))
    args = parser.parse_args(["am2-first-install", "resume", "--host", "192.0.2.10",
                              "--known-hosts", str(tmp_path / "known_hosts"), "--session", str(session), "--postboot"])
    assert cli.run(args) == 2
