# SPDX-License-Identifier: GPL-3.0-only
"""Per-card recovery transport keys; these confer no NAND transaction authority."""
from __future__ import annotations

import base64
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PREFIX = struct.pack(">I", 11)+b"ssh-ed25519"
# Retained Dropbear2025.88 src/ed25519.c SHA256
# f6f9a62701cd532ea83517ae81b62b15b0e1c7ea08af3c969e89e27790e8ca06:
# buf_put_ed25519_priv_key writes string(type),u32(64),seed32,public32.


def dropbear_key(key: Ed25519PrivateKey) -> bytes:
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return PREFIX+struct.pack(">I", 64)+private+public


def host_key_identity(data: bytes) -> dict:
    if len(data) != 83 or data[:19] != PREFIX+struct.pack(">I", 64):
        raise ValueError("exact Dropbear Ed25519 host key required")
    private = Ed25519PrivateKey.from_private_bytes(data[19:51])
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if public != data[51:]:
        raise ValueError("Dropbear host private/public key pair differs")
    wire = PREFIX+struct.pack(">I", 32)+public
    return {"host_key_sha256": hashlib.sha256(wire).hexdigest(),
            "host_public_key": "ssh-ed25519 "+base64.b64encode(wire).decode("ascii")}


def create_transport_keys(directory: Path) -> dict:
    directory = directory.absolute()
    if directory.is_symlink() or directory.exists() or directory.parent.resolve() != directory.parent:
        raise ValueError("new direct private recovery-key directory required")
    directory.mkdir(mode=0o700)
    if os.name == "posix" and directory.stat().st_mode & 0o077:
        raise ValueError("recovery key directory requires private filesystem permissions")
    operator, host = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    public = operator.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)+b"\n"
    host_data = dropbear_key(host)
    files = {"operator_ed25519": operator.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                        serialization.NoEncryption()),
             "operator.pub": public, "ssh_host_ed25519_key": host_data}
    for name, data in files.items():
        descriptor = os.open(directory/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(data)
            destination.flush()
            os.fsync(destination.fileno())
    receipt = {"schema": "dcentos.bb-recovery-transport-keys/v1", **host_key_identity(host_data),
               "operator_public_key_sha256": hashlib.sha256(public).hexdigest(),
               "key_directory": str(directory), "nand_write_authority": False}
    descriptor = os.open(directory/"public-identity.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as destination:
        destination.write(json.dumps(receipt, indent=2)+"\n")
        destination.flush()
        os.fsync(destination.fileno())
    if os.name == "posix":
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, epilog="Support DCENT development: https://d-central.tech/fund/")
    parser.add_argument("--output", type=Path, required=True, help="new private directory for this recovery card")
    args = parser.parse_args()
    print(json.dumps(create_transport_keys(args.output), indent=2))
