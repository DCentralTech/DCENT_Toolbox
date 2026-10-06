# SPDX-License-Identifier: GPL-3.0-only
"""Toolbox fixed-entry recovery RPC over an already connected, pinned SSH peer."""
from __future__ import annotations

import hashlib
import json
import re
import uuid

from dcent_toolbox.core.am3_bb_recovery_service import ENTRY, MAX_MESSAGE, PROFILE, decode_request
from dcent_toolbox.core.am3_bb_nand_transaction import BbTransactionError, _identity, _same_unit


class BbRecoveryTransportError(BbTransactionError):
    """A failed request is never retried; reconnect and inspect recovery state."""


class BbRecoveryClient:
    def __init__(self, ssh_client, *, host_key_sha256: str, mac: str, helper_sha256: str):
        if not re.fullmatch(r"[0-9a-f]{64}", host_key_sha256) or not re.fullmatch(r"[0-9a-f]{64}", helper_sha256):
            raise BbRecoveryTransportError("exact media SSH host and packaged helper SHA256 pins required")
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise BbRecoveryTransportError("exact intended unit MAC required")
        self.ssh = ssh_client
        self.host_pin, self.mac, self.helper_pin = host_key_sha256, mac, helper_sha256
        self.observed = None
        self._peer()

    def _peer(self):
        transport = self.ssh.get_transport()
        if transport is None or not transport.is_active():
            raise BbRecoveryTransportError("SSH recovery connection is inactive")
        if hashlib.sha256(transport.get_remote_server_key().asbytes()).hexdigest() != self.host_pin:
            raise BbRecoveryTransportError("SSH recovery host key differs from media pin")

    def _rpc(self, request: dict) -> dict:
        self._peer()
        raw = (json.dumps(request, sort_keys=True)+"\n").encode()
        if len(raw) > MAX_MESSAGE:
            raise BbRecoveryTransportError("recovery request exceeds protocol bound")
        try:
            stdin, stdout, stderr = self.ssh.exec_command(ENTRY, get_pty=False, timeout=900)
            stdin.write(raw)
            stdin.flush()
            stdin.channel.shutdown_write()
            data = stdout.read(MAX_MESSAGE+1)
            error = stderr.read(4097)
            code = stdout.channel.recv_exit_status()
            if len(data) > MAX_MESSAGE or len(error) > 4096:
                raise BbRecoveryTransportError("recovery response exceeds protocol bound")
            response = decode_request(data)
            if code or "error" in response:
                raise BbRecoveryTransportError("recovery request refused: "+str(response.get("error", "remote process failed")))
            if set(response) != {"result"} or not isinstance(response["result"], dict):
                raise BbRecoveryTransportError("recovery response envelope differs")
            self._peer()
            return response["result"]
        except BbTransactionError:
            raise
        except Exception as exc:
            raise BbRecoveryTransportError(
                "recovery transport interrupted; no automatic retry; reconnect and inspect the retained transaction") from exc

    def identity(self) -> dict:
        result = self._rpc({"action": "identity"})
        identity = result.get("identity")
        if not isinstance(identity, dict) or result.get("runtime_profile") != PROFILE:
            raise BbRecoveryTransportError("recovery runtime identity missing")
        _identity(identity)
        if identity["mac"] != self.mac or identity["helper_sha256"] != self.helper_pin:
            raise BbRecoveryTransportError("intended recovery unit/helper differs")
        self.observed = identity
        return identity

    def _current_boot(self):
        if self.observed is None:
            raise BbRecoveryTransportError("read and review recovery identity first")
        previous = self.observed
        result = self._rpc({"action": "identity"})
        observed = result.get("identity")
        if not isinstance(observed, dict) or result.get("runtime_profile") != PROFILE:
            raise BbRecoveryTransportError("recovery runtime identity missing")
        _same_unit(previous, observed, same_boot=True)

    def prepare(self, transaction: str) -> dict:
        self._current_boot()
        if str(uuid.UUID(transaction)) != transaction:
            raise BbRecoveryTransportError("canonical transaction UUID required")
        return self._rpc({"action": "prepare", "transaction": transaction})

    def challenge(self, transaction: str, operation: str, nonce: str) -> dict:
        self._current_boot()
        result = self._rpc({"action": "challenge", "transaction": transaction,
                            "operation": operation, "nonce": nonce})
        _same_unit(self.observed, result.get("identity", {}), same_boot=True)
        if result.get("operation") != operation or result.get("nonce") != nonce:
            raise BbRecoveryTransportError("recovery challenge scope differs")
        return result

    def execute(self, transaction: str, operation: str, nonce: str, confirmed_token: str) -> dict:
        self._current_boot()
        return self._rpc({"action": "execute", "transaction": transaction, "operation": operation,
                          "nonce": nonce, "token": confirmed_token})
