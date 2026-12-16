"""Owned signed fixtures and ordinary-file controls for verify-fwtool."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands import fwtool


def _chunk(prefix, body, kind):
    data = prefix + body
    return data + struct.pack(">4sIB3sI", b"FWx0", (~binascii.crc32(data)) & 0xffffffff,
                              kind, bytes(3), len(body) + 16)


def _fixture(tmp_path):
    # Reproducible synthetic test key, never a vendor or installation root.
    private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    tag = b"fixture!"
    key = b"untrusted comment: synthetic CLI key\n" + base64.b64encode(b"Ed" + tag + public) + b"\n"
    prefix = _chunk(b"OWNED OPAQUE PAYLOAD\x00\xff", bytes(8) + b'{"supported_devices":["fixture"]}', 1)
    signature = private.sign(hashlib.sha256(prefix).hexdigest().encode("ascii"))
    signature_text = b"untrusted comment: fixture\n" + base64.b64encode(b"Ed" + tag + signature) + b"\n"
    image = tmp_path / "image.bin"
    key_file = tmp_path / "key.pub"
    image.write_bytes(_chunk(prefix, signature_text, 0))
    key_file.write_bytes(key)
    return image, key_file


def _args(image, key, **kwargs):
    return argparse.Namespace(image=str(image), usign_key=str(key),
                              expected_sha256=kwargs.get("digest"), output_format=kwargs.get("format", "json"))


def _run(args, capsys):
    rc = fwtool.run(args)
    return rc, json.loads(capsys.readouterr().out)


def test_registry_requires_explicit_key_and_describes_candidate_scope(capsys):
    from dcent_toolbox.cli.commands import COMMANDS
    assert fwtool in COMMANDS
    parser = argparse.ArgumentParser()
    fwtool.register(parser.add_subparsers())
    with pytest.raises(SystemExit) as error:
        parser.parse_args(["verify-fwtool", "absent.bin"])
    assert error.value.code == 2
    assert "--usign-key" in capsys.readouterr().err
    with pytest.raises(SystemExit) as error:
        parser.parse_args(["verify-fwtool", "--help"])
    assert error.value.code == 0
    assert "publisher identity" in capsys.readouterr().out


def test_normal_cli_dispatch_json_and_both_global_flag_positions(tmp_path, capsys):
    from dcent_toolbox.cli.app import main
    image, key = _fixture(tmp_path)
    for prefix, suffix in [(["--json"], []), ([], ["--json"])]:
        main(prefix + ["verify-fwtool", str(image), "--usign-key", str(key)] + suffix)
        result = json.loads(capsys.readouterr().out)
        assert result["status"] == "verified"
        assert result["expected_sha256_matches"] is None
        assert result["metadata"] == {"supported_devices": ["fixture"]}
        assert result["publisher_identity"] == "not_established_by_this_check"
        assert result["device_contact"] == result["network_contact"] == "none"
        assert result["authorizes_installation"] is False


def test_full_release_digest_and_explicit_key_hashes_are_reported(tmp_path, capsys):
    image, key = _fixture(tmp_path)
    before = {p: p.read_bytes() for p in [image, key]}
    digest = hashlib.sha256(before[image]).hexdigest()
    rc, result = _run(_args(image, key, digest=digest.upper()), capsys)
    assert rc == 0
    assert result["expected_sha256_matches"] is True
    assert result["expected_sha256"] == result["image_sha256"] == digest
    assert result["candidate_key_file_sha256"] == hashlib.sha256(before[key]).hexdigest()
    assert result["signature_valid_against_candidate_key"] is True
    assert {p: p.read_bytes() for p in before} == before


def test_digest_mismatch_stops_before_key_read_or_signature_verification(tmp_path, capsys, monkeypatch):
    image, key = _fixture(tmp_path)
    key.unlink()
    monkeypatch.setattr(fwtool, "verify_fwtool_image", lambda *a, **kw: pytest.fail("signature called"))
    rc, result = _run(_args(image, key, digest="0" * 64), capsys)
    assert rc == 1 and result["error_kind"] == "input"
    assert "SHA256 differs" in result["message"]


def test_invalid_digest_is_rejected_before_any_snapshot(capsys, monkeypatch):
    monkeypatch.setattr(fwtool, "_snapshot", lambda *a, **kw: pytest.fail("file read"))
    for digest in ["", "0" * 63, "g" * 64, " " + "0" * 64, "0" * 64 + "\n"]:
        rc, result = _run(_args("absent", "absent", digest=digest), capsys)
        assert rc == 1 and "64 hexadecimal" in result["message"]


def test_wrong_key_with_same_tag_and_repaired_crc_tamper_fail_signature(tmp_path, capsys):
    image, key = _fixture(tmp_path)
    wrong = Ed25519PrivateKey.from_private_bytes(b"\xff" * 32).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    original_key = key.read_bytes()
    key.write_bytes(b"untrusted comment: wrong\n" + base64.b64encode(b"Edfixture!" + wrong) + b"\n")
    rc, result = _run(_args(image, key), capsys)
    assert rc == 1 and result["error_kind"] == "signature"
    key.write_bytes(original_key)
    changed = bytearray(image.read_bytes())
    changed[0] ^= 1
    info_end = len(changed) - int.from_bytes(changed[-4:], "big")
    for end in [info_end, len(changed)]:
        changed[end - 12:end - 8] = ((~binascii.crc32(changed[:end - 16])) & 0xffffffff).to_bytes(4, "big")
    image.write_bytes(changed)
    rc, result = _run(_args(image, key), capsys)
    assert rc == 1 and result["error_kind"] == "signature"


def test_crc_and_missing_file_errors_remain_machine_readable(tmp_path, capsys):
    image, key = _fixture(tmp_path)
    changed = bytearray(image.read_bytes())
    changed[0] ^= 1
    image.write_bytes(changed)
    rc, result = _run(_args(image, key), capsys)
    assert rc == 1 and result["error_kind"] == "format"
    rc, result = _run(_args(tmp_path / "missing", key), capsys)
    assert rc == 1 and result["error_kind"] == "input"


def test_ordinary_snapshot_rejects_directory_empty_symlink_device_and_fifo(tmp_path):
    empty = tmp_path / "empty"
    empty.touch()
    populated = tmp_path / "populated"
    populated.write_bytes(b"data")
    link = tmp_path / "link"
    link.symlink_to(populated)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in [tmp_path, empty, link, Path("/dev/null"), fifo]:
        with pytest.raises(ValueError, match="ordinary file"):
            fwtool._snapshot(path, maximum=8)
    assert fwtool._snapshot(populated, maximum=4) == b"data"
    with pytest.raises(ValueError, match="at most 3"):
        fwtool._snapshot(populated, maximum=3)


def test_key_file_size_is_bounded_before_crypto(tmp_path, capsys):
    image, key = _fixture(tmp_path)
    key.write_bytes(b"x" * 1025)
    rc, result = _run(_args(image, key), capsys)
    assert rc == 1 and "1024" in result["message"]


def test_input_mutation_during_read_is_detected_and_descriptor_closed(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.write_bytes(b"data")
    original_read = os.read
    seen = []

    def changing_read(descriptor, count):
        if not seen:
            seen.append(descriptor)
            source.write_bytes(b"changed-length")
        return original_read(descriptor, count)

    monkeypatch.setattr(fwtool.os, "read", changing_read)
    with pytest.raises(ValueError, match="changed while reading"):
        fwtool._snapshot(source, maximum=8)
    with pytest.raises(OSError):
        os.fstat(seen[0])


def test_table_output_states_candidate_scope(tmp_path, capsys):
    image, key = _fixture(tmp_path)
    assert fwtool.run(_args(image, key, format="table")) == 0
    output = capsys.readouterr().out
    assert "supplied candidate key" in output
    assert "Publisher identity is not established" in output


def test_normal_cli_error_returns_nonzero_with_json(tmp_path, capsys):
    from dcent_toolbox.cli.app import main
    image, key = _fixture(tmp_path)
    with pytest.raises(SystemExit) as error:
        main(["verify-fwtool", str(image), "--usign-key", str(key),
              "--expected-sha256", "0" * 64, "--json"])
    assert error.value.code == 1
    assert json.loads(capsys.readouterr().out)["status"] == "error"
