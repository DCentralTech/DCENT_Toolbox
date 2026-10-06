# SPDX-License-Identifier: GPL-3.0-only
"""Fixed JSON entry for the isolated BB recovery runtime; never auto-installs."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys
import uuid

from dcent_toolbox.core.am3_bb_nand_transaction import (
    BbTransactionError, LocalNandWindowAdapter, _load_prepared,
    confirmation_token, execute_transaction, prepare_transaction,
)

PROFILE = "dcentos.bbctrl-recovery-runtime/v1"
ENTRY = "/usr/bin/dcent-bb-recovery-service"
DATA = Path("/mnt/recovery-data")
BACKUPS = DATA/"dcent-backups"
CAPSULE = DATA/"dcent-recovery-tools/capsule.tar.gz"
RUNTIME = Path("/etc/dcentos/recovery-runtime.json")
HELPER = Path("/usr/sbin/am3-bb-nand-window")
MAX_MESSAGE = 65536


def decode_request(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise BbTransactionError("duplicate recovery request field")
            result[key] = value
        return result
    if not 0 < len(raw) <= MAX_MESSAGE:
        raise BbTransactionError("bounded JSON request required")
    result = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise BbTransactionError("JSON object request required")
    return result


def transaction_directory(name: str, backups: Path) -> Path:
    if not isinstance(name, str) or str(uuid.UUID(name)) != name:
        raise BbTransactionError("canonical transaction UUID required")
    result = backups/name
    if result.is_symlink() or result.absolute() != result.resolve():
        raise BbTransactionError("direct transaction directory required")
    return result


def dispatch(request: dict, adapter, *, backups: Path = BACKUPS, capsule: Path = CAPSULE) -> dict:
    action = request.get("action")
    fields = {"identity": {"action"}, "prepare": {"action", "transaction"},
              "challenge": {"action", "transaction", "operation", "nonce"},
              "execute": {"action", "transaction", "operation", "nonce", "token"}}
    if not isinstance(action, str) or action not in fields or set(request) != fields[action]:
        raise BbTransactionError("exact recovery capability request required")
    if action == "identity":
        return {"identity": adapter.identity(), "runtime_profile": PROFILE,
                "persistent_install_ready": False}
    directory = transaction_directory(request["transaction"], backups)
    if action == "prepare":
        return prepare_transaction(capsule, directory, adapter)
    if request["operation"] not in ("install", "restore"):
        raise BbTransactionError("install or original-source restore required")
    if not isinstance(request["nonce"], str) or str(uuid.UUID(request["nonce"])) != request["nonce"]:
        raise BbTransactionError("fresh canonical request nonce required")
    if action == "challenge":
        # Producing the reviewable token creates no writer authority. Execute
        # consumes its exact current-boot token under the coordinator lock.
        adapter.require_external_storage(directory)
        with adapter.lock():
            prepared, digest = _load_prepared(directory)
            identity = adapter.identity()
            token = confirmation_token(digest, identity, request["operation"], request["nonce"])
            return {"identity": identity, "prepared_sha256": digest, "capsule_sha256": prepared["capsule_sha256"],
                    "operation": request["operation"], "nonce": request["nonce"], "confirmation_token": token}
    if not isinstance(request["token"], str) or len(request["token"]) > 512:
        raise BbTransactionError("bounded exact confirmation token required")
    return execute_transaction(directory, adapter, token=request["token"], nonce=request["nonce"],
                               restore=request["operation"] == "restore")


def validate_runtime() -> tuple[dict, LocalNandWindowAdapter]:
    if os.name != "posix" or os.geteuid() != 0:
        raise BbTransactionError("root in the packaged Linux recovery runtime required")
    if RUNTIME.is_symlink() or RUNTIME.stat().st_size > MAX_MESSAGE:
        raise BbTransactionError("bounded packaged runtime receipt required")
    receipt = decode_request(RUNTIME.read_bytes())
    if receipt.get("schema") != PROFILE or not isinstance(receipt.get("files"), dict):
        raise BbTransactionError("packaged recovery profile differs")
    for name, digest in receipt["files"].items():
        path = Path(name)
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise BbTransactionError("packaged recovery file is absent")
        status = path.stat()
        if status.st_uid != 0 or status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise BbTransactionError("packaged recovery file custody differs")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise BbTransactionError("packaged recovery source/helper pin differs")
    expected = receipt["files"].get(str(HELPER))
    if not isinstance(expected, str):
        raise BbTransactionError("packaged helper pin absent")
    return receipt, LocalNandWindowAdapter(HELPER, expected)


def authorized_key(raw: bytes) -> bytes:
    if not 0 < len(raw) <= 1024:
        raise BbTransactionError("one bounded operator Ed25519 public key required")
    fields = raw.decode("ascii").strip().split()
    if len(fields) not in (2, 3) or fields[0] != "ssh-ed25519":
        raise BbTransactionError("one plain operator Ed25519 public key required")
    blob = base64.b64decode(fields[1], validate=True)
    if blob != struct.pack(">I", 11)+b"ssh-ed25519"+struct.pack(">I", 32)+blob[-32:] or len(blob) != 51:
        raise BbTransactionError("operator public-key structure differs")
    return (f'command="{ENTRY}",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty '
            f'ssh-ed25519 {fields[1]}\n').encode("ascii")


def start_transport(adapter) -> None:
    adapter.require_external_storage(BACKUPS)
    key = DATA/"dcent-recovery-tools/operator.pub"
    host = DATA/"dcent-recovery-tools/ssh_host_ed25519_key"
    for path in (key, host):
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4096:
            raise BbTransactionError("media operator/host key absent; recovery SSH remains disabled")
    if host.stat().st_mode & 0o077 or host.stat().st_uid:
        raise BbTransactionError("media SSH host private key custody differs")
    ssh = Path("/root/.ssh")
    ssh.mkdir(mode=0o700, exist_ok=True)
    destination = ssh/"authorized_keys"
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(authorized_key(key.read_bytes()))
    # DHCP can alter network configuration only; use a packaged fixed script.
    subprocess.run(["/sbin/ifconfig", "lo", "up"], check=True)
    subprocess.run(["/sbin/ifconfig", "eth0", "up"], check=True)
    subprocess.run(["/sbin/udhcpc", "-b", "-i", "eth0", "-s", "/usr/lib/dcent-bb-recovery/dhcp"], check=True)
    subprocess.run(["/usr/sbin/dropbear", "-s", "-g", "-j", "-k", "-r", str(host),
                    "-P", "/run/dcentos/dropbear.pid"], check=True)


def main() -> int:
    # Target trust comes from the packaged release pin, never SSH environment.
    os.environ.pop("DCENT_RELEASE_PUBKEY_HEX", None)
    os.environ.pop("DCENT_RELEASE_PUBKEY_FILE", None)
    original = os.environ.get("SSH_ORIGINAL_COMMAND")
    if original is not None and original != ENTRY:
        print('{"error":"fixed recovery entry required"}')
        return 2
    # A network disconnect must not deliver SIGHUP/SIGPIPE into a NAND phase.
    # Device reboot/process loss still requires the durable restore path.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        _receipt, adapter = validate_runtime()
        if sys.argv[1:] == ["--start-transport"] and original is None:
            start_transport(adapter)
            return 0
        if sys.argv[1:]:
            raise BbTransactionError("recovery entry takes one JSON request on stdin")
        request = decode_request(sys.stdin.buffer.read(MAX_MESSAGE+1))
        result = dispatch(request, adapter)
        encoded = json.dumps({"result": result}, sort_keys=True)+"\n"
        if len(encoded.encode()) > MAX_MESSAGE:
            raise BbTransactionError("recovery result exceeds protocol bound")
        try:
            sys.stdout.write(encoded)
            sys.stdout.flush()
        except BrokenPipeError:
            # The durable coordinator result is already recorded on SD.
            return 0
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
