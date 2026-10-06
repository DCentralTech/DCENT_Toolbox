# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import io
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.am2_stock_payload import (
    PAYLOAD_NAMES, HEADER_SIZE, build_stock_migration,
)


def inputs():
    payloads = {name: name.encode() for name in PAYLOAD_NAMES}
    payloads["ssh-host-rsa"] = b""
    payloads["network-static"] = b""
    payloads["ssh-authorized_keys"] = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b"\n"
    return payloads, dict(board_target="am2-s19pro", mac="02:00:00:00:00:01", hwid="fixture123",
                          kernel_backup_sha256="a" * 64, kernel_backup_size=1050000,
                          original_kernel_sha256="b" * 64)


def test_stock_migration_has_exact_regular_files_and_env_bound_request():
    payloads, identity = inputs()
    container, request_sha = build_stock_migration(payloads, **identity)
    header = dict(line.split("=", 1) for line in container[:512].rstrip(b"\0").decode().splitlines())
    body = container[HEADER_SIZE:]
    assert int(header["payload_size"]) == len(body)
    assert header["payload_sha256"] == hashlib.sha256(body).hexdigest()
    assert header["request_sha256"] == request_sha
    with tarfile.open(fileobj=io.BytesIO(body)) as tar:
        assert sorted(tar.getnames()) == sorted([*PAYLOAD_NAMES, "request"])
        assert all(row.isfile() and row.mode == 0o600 for row in tar.getmembers())
        request = tar.extractfile("request").read()
        assert hashlib.sha256(request).hexdigest() == request_sha
        assert b"kernel_backup_sha256=" + b"a" * 64 in request
        for name, expected in payloads.items():
            assert tar.extractfile(name).read() == expected
    assert build_stock_migration(payloads, **identity)[0] == container


def test_stock_migration_refuses_missing_identity_and_oversized_payload():
    payloads, identity = inputs()
    payloads["ssh-host-ed25519"] = b""
    with pytest.raises(ValueError, match="server SSH identity"):
        build_stock_migration(payloads, **identity)
    payloads["ssh-host-ed25519"] = b"key"
    payloads["kernel"] = bytes(2920449)
    with pytest.raises(ValueError, match="payload size"):
        build_stock_migration(payloads, **identity)


def test_stock_migration_refuses_non_key_operator_access():
    payloads, identity = inputs()
    payloads["ssh-authorized_keys"] = b"invalid"
    with pytest.raises(ValueError, match="public key is invalid"):
        build_stock_migration(payloads, **identity)
