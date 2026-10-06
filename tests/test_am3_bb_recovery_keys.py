import base64
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from dcent_toolbox.core import am3_bb_recovery_keys as keys
from dcent_toolbox.core.am3_bb_recovery_service import authorized_key


def test_dropbear_format_matches_fixed_ed25519_seed_and_ssh_wire_identity():
    # RFC8032 section7.1 first vector; independent known public key.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    encoded = keys.dropbear_key(Ed25519PrivateKey.from_private_bytes(seed))
    assert encoded == struct.pack(">I", 11)+b"ssh-ed25519"+struct.pack(">I", 64)+seed+public
    identity = keys.host_key_identity(encoded)
    wire = struct.pack(">I", 11)+b"ssh-ed25519"+struct.pack(">I", 32)+public
    assert identity["host_key_sha256"] == hashlib.sha256(wire).hexdigest()
    assert base64.b64decode(identity["host_public_key"].split()[1]) == wire
    assert seed.hex() not in json.dumps(identity)


@pytest.mark.parametrize("change", ["short", "tail", "public", "type"])
def test_host_private_key_mismatch_or_alternative_encoding_refuses(change):
    encoded = bytearray(keys.dropbear_key(Ed25519PrivateKey.generate()))
    if change == "short":
        encoded.pop()
    elif change == "tail":
        encoded.append(0)
    elif change == "public":
        encoded[-1] ^= 1
    else:
        encoded[4] ^= 1
    with pytest.raises(ValueError):
        keys.host_key_identity(bytes(encoded))


def test_fresh_per_card_keys_roundtrip_and_refuse_replacement(tmp_path):
    directory = tmp_path/"keys"
    receipt = keys.create_transport_keys(directory)
    private = serialization.load_ssh_private_key((directory/"operator_ed25519").read_bytes(), password=None)
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    assert (directory/"operator.pub").read_bytes().strip() == public
    assert b'command="/usr/bin/dcent-bb-recovery-service"' in authorized_key(public)
    assert receipt["nand_write_authority"] is False
    assert receipt["host_key_sha256"] == keys.host_key_identity((directory/"ssh_host_ed25519_key").read_bytes())["host_key_sha256"]
    if os.name == "posix":
        assert directory.stat().st_mode & 0o077 == 0
        assert all(path.stat().st_mode & 0o077 == 0 for path in directory.iterdir())
    original = {path.name: path.read_bytes() for path in directory.iterdir()}
    with pytest.raises(ValueError, match="new direct"):
        keys.create_transport_keys(directory)
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == original
    other = keys.create_transport_keys(tmp_path/"other")
    assert other["host_key_sha256"] != receipt["host_key_sha256"]
    assert other["operator_public_key_sha256"] != receipt["operator_public_key_sha256"]
