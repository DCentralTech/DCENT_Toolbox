# SPDX-License-Identifier: GPL-3.0-only
"""Explicit Toolbox entry for a prepared BBCtrl RAM recovery card."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import uuid

from dcent_toolbox.core.am3_bb_recovery_client import BbRecoveryClient, BbRecoveryTransportError
from dcent_toolbox.core.am3_bb_recovery_service import decode_request


def media_identity(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 65536:
        raise ValueError("bounded recovery media receipt required")
    receipt = decode_request(path.read_bytes())
    if (receipt.get("schema") != "dcentos.am3-bb-nand-recovery-media/v2" or
            receipt.get("board_target") != "am3-bb-s19jpro" or not isinstance(receipt.get("transport"), dict)):
        raise ValueError("exact BBCtrl recovery media receipt required")
    for pin in (receipt["transport"].get("host_key_sha256"), receipt.get("helper_sha256")):
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise ValueError("media host/helper SHA256 pins required")
    return receipt


def connect(host: str, private_key: Path, pin: str):
    import paramiko

    class PinnedMediaHost(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            if hashlib.sha256(key.asbytes()).hexdigest() != pin:
                raise BbRecoveryTransportError("SSH peer differs from this recovery card's host key")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(PinnedMediaHost())
    # No ambient agent, password fallback, known-host key replacement, retries,
    # interactive terminal or caller-selected remote command.
    try:
        client.connect(hostname=host, username="root", key_filename=str(private_key),
                       allow_agent=False, look_for_keys=False, timeout=10,
                       banner_timeout=10, auth_timeout=10)
    except Exception as exc:
        client.close()
        raise BbRecoveryTransportError("recovery SSH connection failed; no automatic retry") from exc
    return client


def run(args) -> dict:
    ipaddress.IPv4Address(args.host)
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", args.mac):
        raise ValueError("exact intended unit MAC required")
    receipt = media_identity(args.media_receipt)
    if (args.operator_private_key.is_symlink() or not args.operator_private_key.is_file() or
            not 0 < args.operator_private_key.stat().st_size <= 16384):
        raise ValueError("bounded operator private key file required")
    if args.action != "identity":
        if args.transaction is None or str(uuid.UUID(args.transaction)) != args.transaction:
            raise ValueError("canonical transaction UUID required")
    if args.action in ("challenge", "execute"):
        if args.nonce is None or str(uuid.UUID(args.nonce)) != args.nonce:
            raise ValueError("fresh canonical challenge nonce required")
        if args.operation not in ("install", "restore"):
            raise ValueError("explicit install or original-source restore operation required")
    if args.action == "execute" and not args.token:
        raise ValueError("the exact reviewed current-boot confirmation token is required")
    if (args.action == "prepare" or (args.action in ("challenge", "execute") and args.operation == "install")) and receipt.get("native_install_capsule_retained") is not True:
        raise ValueError("this recovery-only card has no native installation capsule")
    connection = connect(args.host, args.operator_private_key, receipt["transport"]["host_key_sha256"])
    try:
        client = BbRecoveryClient(connection, host_key_sha256=receipt["transport"]["host_key_sha256"],
                                  mac=args.mac, helper_sha256=receipt["helper_sha256"])
        identity = client.identity()
        if args.action == "identity":
            return {"identity": identity, "native_install_capsule_retained": receipt["native_install_capsule_retained"]}
        if args.action == "prepare":
            return client.prepare(args.transaction)
        if args.action == "challenge":
            return client.challenge(args.transaction, args.operation, args.nonce)
        return client.execute(args.transaction, args.operation, args.nonce, args.token)
    finally:
        connection.close()


def add_arguments(parser) -> None:
    parser.add_argument("action", choices=("identity", "prepare", "challenge", "execute"))
    parser.add_argument("--host", required=True, help="exact recovery unit IPv4 address")
    parser.add_argument("--mac", required=True, help="exact intended unit MAC address")
    parser.add_argument("--media-receipt", type=Path, required=True)
    parser.add_argument("--operator-private-key", type=Path, required=True)
    parser.add_argument("--transaction")
    parser.add_argument("--operation", choices=("install", "restore"))
    parser.add_argument("--nonce")
    parser.add_argument("--token", help="exact reviewed current-boot token; never inferred or generated during execute")


def invoke(args) -> int:
    try:
        result = run(args)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, epilog="Support DCENT development: https://d-central.tech/fund/")
    add_arguments(parser)
    return invoke(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
