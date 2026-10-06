import base64
import contextlib
import hashlib
import io
import json
import struct
import uuid

import pytest

from dcent_toolbox.core import am3_bb_recovery_service as service
from dcent_toolbox.core.am3_bb_recovery_client import BbRecoveryClient, BbRecoveryTransportError
from dcent_toolbox.core.am3_bb_nand_transaction import BbTransactionError


IDENTITY = {"board_target": "am3-bb-s19jpro", "mac": "00:11:22:33:44:55",
            "boot_id": "00000000-0000-0000-0000-000000000001", "model": "recovery",
            "compatible": ["ti,am335x-bone"], "helper_sha256": "a"*64}


class Adapter:
    def identity(self):
        return dict(IDENTITY)

    def lock(self):
        return contextlib.nullcontext()

    def require_external_storage(self, path):
        pass


@pytest.mark.parametrize("message", [
    {"action": "shell", "command": "nand erase"},
    {"action": "identity", "capsule": "/tmp/untrusted"},
    {"action": "prepare", "transaction": "../../mtd5"},
    {"action": "execute", "transaction": str(uuid.uuid4()), "operation": "factory", "nonce": str(uuid.uuid4()), "token": "yes"},
])
def test_fixed_capability_refuses_shell_paths_extra_fields_and_factory_label(message, tmp_path):
    with pytest.raises((BbTransactionError, ValueError)):
        service.dispatch(message, Adapter(), backups=tmp_path)


def test_identity_does_not_prepare_or_write(monkeypatch):
    monkeypatch.setattr(service, "prepare_transaction", lambda *a: pytest.fail("unexpected preparation"))
    monkeypatch.setattr(service, "execute_transaction", lambda *a: pytest.fail("unexpected write"))
    result = service.dispatch({"action": "identity"}, Adapter())
    assert result["identity"] == IDENTITY
    assert result["persistent_install_ready"] is False


def test_duplicate_and_unbounded_json_refuse():
    for raw in (b'{"action":"identity","action":"execute"}', b" "*(service.MAX_MESSAGE+1), b"[]"):
        with pytest.raises(ValueError):
            service.decode_request(raw)


def test_ssh_key_forces_only_fixed_entry_and_rejects_embedded_options():
    blob = struct.pack(">I", 11)+b"ssh-ed25519"+struct.pack(">I", 32)+bytes(range(32))
    key = b"ssh-ed25519 "+base64.b64encode(blob)+b" operator\n"
    result = service.authorized_key(key)
    assert b'command="/usr/bin/dcent-bb-recovery-service"' in result
    assert b"no-port-forwarding" in result and b"no-pty" in result
    for bad in (b'command="sh" '+key, key+key, key.replace(b"ssh-ed25519", b"ssh-rsa", 1)):
        with pytest.raises(ValueError):
            service.authorized_key(bad)


def test_challenge_preserves_observed_boot_and_has_no_writer_authority(monkeypatch, tmp_path):
    transaction, nonce = str(uuid.uuid4()), str(uuid.uuid4())
    monkeypatch.setattr(service, "_load_prepared", lambda directory: ({"capsule_sha256": "b"*64}, "c"*64))
    monkeypatch.setattr(service, "execute_transaction", lambda *a: pytest.fail("challenge wrote NAND"))
    result = service.dispatch({"action": "challenge", "transaction": transaction, "operation": "restore", "nonce": nonce},
                              Adapter(), backups=tmp_path)
    assert result["confirmation_token"].endswith(IDENTITY["boot_id"]+":"+nonce)
    assert result["operation"] == "restore"
    assert list(tmp_path.iterdir()) == []


class FakeSSH:
    def __init__(self):
        self.key = b"media host key"
        self.calls = []
        self.identity = dict(IDENTITY)
        self.fail = False

    def get_transport(self):
        return self

    def is_active(self):
        return True

    def get_remote_server_key(self):
        return self

    def asbytes(self):
        return self.key

    def shutdown_write(self):
        pass

    def recv_exit_status(self):
        return 0

    def exec_command(self, command, **kwargs):
        self.calls.append((command, kwargs))
        if self.fail:
            raise ConnectionResetError("injected disconnect")
        stdin = io.BytesIO(); stdin.channel = self
        stdout = io.BytesIO(json.dumps({"result": {"identity": self.identity, "runtime_profile": service.PROFILE}}).encode())
        stdout.channel = self
        return stdin, stdout, io.BytesIO()


def client(ssh):
    return BbRecoveryClient(ssh, host_key_sha256=hashlib.sha256(ssh.key).hexdigest(),
                            mac=IDENTITY["mac"], helper_sha256=IDENTITY["helper_sha256"])


def test_transport_uses_fixed_entry_and_pins_host_unit_helper():
    ssh = FakeSSH(); connection = client(ssh)
    assert connection.identity() == IDENTITY
    assert ssh.calls == [(service.ENTRY, {"get_pty": False, "timeout": 900})]
    ssh.key = b"substituted host key"
    with pytest.raises(BbRecoveryTransportError, match="host key"):
        connection.identity()
    assert len(ssh.calls) == 1


def test_transport_reboot_between_phases_refuses_before_mutation_request():
    ssh = FakeSSH(); connection = client(ssh); connection.identity()
    ssh.identity["boot_id"] = str(uuid.uuid4())
    with pytest.raises(BbTransactionError, match="identity differs"):
        connection.execute(str(uuid.uuid4()), "install", str(uuid.uuid4()), "stale token")
    assert len(ssh.calls) == 2  # Only initial and repeated identity queries.


def test_disconnect_is_not_automatically_retried():
    ssh = FakeSSH(); connection = client(ssh); ssh.fail = True
    with pytest.raises(BbRecoveryTransportError, match="no automatic retry"):
        connection.identity()
    assert len(ssh.calls) == 1
