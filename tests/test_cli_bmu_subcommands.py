"""Tests for ``dcent extract-bmu`` / ``dcent verify-bmu`` CLI subcommands.

These are smoke tests — they confirm that the subcommands register, parse
their arguments, and produce JSON output that matches the underlying
parser/verifier API. The destructive flash-flow tests (which there
intentionally are none of for BMU, since BMU upload is out-of-scope) are
covered elsewhere in the test_proof_vocabulary.py contract.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


_REPO_ROOT = Path(__file__).resolve().parents[3]
_SAMPLE_BMU = (
    _REPO_ROOT
    / "DCENT_OS_DEVELOPMENT_KIT_FROMRE1"
    / "DCENT_OS_DEVELOPMENT_KIT"
    / "FIRMWARE_BMU"
    / "s19j_firmware.bmu"
)


def test_subcommands_register():
    """``extract-bmu``, ``verify-bmu``, ``decrypt-bmu-s21``, and
    ``oracle-bmu`` register."""
    from dcent_toolbox.cli.commands.bmu import register
    import argparse

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    register(sub)

    # The subparsers are stored in `sub.choices` after register().
    assert "extract-bmu" in sub.choices
    assert "verify-bmu" in sub.choices
    assert "decrypt-bmu-s21" in sub.choices  # W15.E4
    assert "oracle-bmu" in sub.choices  # 2026-10-12 toolbox-oracle lane


def test_verify_bmu_help_discloses_vnish_format_only():
    import argparse
    from dcent_toolbox.cli.commands.bmu import register

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    register(sub)
    assert "ECDSA verification unavailable" in " ".join(parser.format_help().split())
    detail = " ".join(sub.choices["verify-bmu"].format_help().split())
    assert "recognizes the VNish .SIG format" in detail
    assert "BLOCKED_R3_PUBKEYS" in detail


def _make_synthetic_amlsecu(tmp_path):
    """Build a tiny synthetic AMLSECU! container on disk for CLI tests."""
    import struct

    from dcent_toolbox.bmu.decrypt_s21 import AMLSECU_HEADER_SIZE, AMLSECU_MAGIC

    rsa_wrap_size = 256
    payload_size = 4096
    rsa_wrap_offset = AMLSECU_HEADER_SIZE
    payload_offset = rsa_wrap_offset + rsa_wrap_size

    header = bytearray(AMLSECU_HEADER_SIZE)
    header[0:8] = AMLSECU_MAGIC
    struct.pack_into("<I", header, 0x08, 1)
    struct.pack_into("<I", header, 0x0C, AMLSECU_HEADER_SIZE)
    struct.pack_into("<I", header, 0x10, rsa_wrap_offset)
    struct.pack_into("<I", header, 0x14, rsa_wrap_size)
    struct.pack_into("<I", header, 0x18, payload_offset)
    struct.pack_into("<I", header, 0x1C, payload_size)
    header[0x20:0x30] = b"\x10" * 16

    blob = (
        bytes(header)
        + b"\xAB" * rsa_wrap_size
        + b"\xCD" * payload_size
    )
    fixture = tmp_path / "synthetic.bmu"
    fixture.write_bytes(blob)
    return fixture


def test_decrypt_bmu_s21_requires_acknowledgement(tmp_path, capsys):
    """Without --i-acknowledge-aml-extract-only, command exits 2."""
    from dcent_toolbox.cli.commands.bmu import run_decrypt_s21
    import argparse

    fixture = _make_synthetic_amlsecu(tmp_path)
    args = argparse.Namespace(
        bmu_path=str(fixture),
        acknowledged_extract_only=False,
        output_format="table",
    )
    with pytest.raises(SystemExit) as exc:
        run_decrypt_s21(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "i-acknowledge-aml-extract-only" in captured.out
    assert "AMLCTRL_BOUNDARY" in captured.out


def test_decrypt_bmu_s21_json_gate_response(tmp_path, capsys):
    """JSON output also rejects without ack flag."""
    from dcent_toolbox.cli.commands.bmu import run_decrypt_s21
    import argparse

    fixture = _make_synthetic_amlsecu(tmp_path)
    args = argparse.Namespace(
        bmu_path=str(fixture),
        acknowledged_extract_only=False,
        output_format="json",
    )
    with pytest.raises(SystemExit) as exc:
        run_decrypt_s21(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["overall"] == "GATE_NOT_ACKNOWLEDGED"
    assert payload["device_contact"] == "none"


def test_decrypt_bmu_s21_parses_with_ack(tmp_path, capsys):
    """With ack flag, command parses container + reports metadata."""
    from dcent_toolbox.cli.commands.bmu import run_decrypt_s21
    import argparse

    fixture = _make_synthetic_amlsecu(tmp_path)
    args = argparse.Namespace(
        bmu_path=str(fixture),
        acknowledged_extract_only=True,
        output_format="json",
    )
    run_decrypt_s21(args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["overall"] == "PARSED_EXTRACT_ONLY"
    assert payload["device_contact"] == "none"
    assert payload["container"]["magic"] == "AMLSECU!"
    assert payload["container"]["rsa_wrap_size"] == 256
    assert payload["container"]["rsa_key_bits"] == 2048
    assert payload["container"]["payload_size"] == 4096
    assert payload["decrypt_status"] == "NOT_ATTEMPTED_NO_OPERATOR_KEY"
    assert "control-board-swap" in payload["amlctrl_install_status"]


def test_decrypt_bmu_s21_missing_file_exits_2(tmp_path, capsys):
    """Missing BMU file with ack flag → exit 2 with FAIL_NOT_FOUND."""
    from dcent_toolbox.cli.commands.bmu import run_decrypt_s21
    import argparse

    args = argparse.Namespace(
        bmu_path=str(tmp_path / "nope.bmu"),
        acknowledged_extract_only=True,
        output_format="json",
    )
    with pytest.raises(SystemExit) as exc:
        run_decrypt_s21(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["overall"] == "FAIL_NOT_FOUND"


def test_decrypt_bmu_s21_bad_magic_exits_3(tmp_path, capsys):
    """Wrong magic with ack flag → exit 3 with FAIL_PARSE."""
    from dcent_toolbox.cli.commands.bmu import run_decrypt_s21
    import argparse

    fixture = tmp_path / "bad.bmu"
    fixture.write_bytes(b"NOTAMSEC" + b"\x00" * 256)
    args = argparse.Namespace(
        bmu_path=str(fixture),
        acknowledged_extract_only=True,
        output_format="json",
    )
    with pytest.raises(SystemExit) as exc:
        run_decrypt_s21(args)
    assert exc.value.code == 3
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["overall"] == "FAIL_PARSE"


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_extract_bmu_json_output(tmp_path, capsys):
    """``dcent extract-bmu --json`` produces a parsable JSON payload."""
    from dcent_toolbox.cli.commands.bmu import run_extract
    import argparse

    args = argparse.Namespace(
        bmu_path=str(_SAMPLE_BMU),
        output_dir=str(tmp_path / "extracted"),
        output_format="json",
    )
    run_extract(args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["device_contact"] == "none"
    assert payload["header"]["magic"] == "0xABABABAB"
    assert payload["header"]["part_count"] == 10
    assert len(payload["partitions"]) == 10
    # At least one signed partition.
    assert any(p["is_signed"] for p in payload["partitions"])
    # extracted_files is a non-empty list of paths under output_dir.
    assert len(payload["extracted_files"]) >= 4
    for f in payload["extracted_files"]:
        assert (tmp_path / "extracted").as_posix() in Path(f).as_posix()


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_verify_bmu_json_output(capsys):
    """``dcent verify-bmu --json`` produces a parsable JSON payload."""
    from dcent_toolbox.cli.commands.bmu import run_verify
    import argparse

    args = argparse.Namespace(
        bmu_path=str(_SAMPLE_BMU),
        miner_pem=None,
        miner_pem_sig=None,
        output_format="json",
    )
    run_verify(args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["device_contact"] == "none"
    assert payload["overall"] == "PASS_EMBEDDED_ONLY"
    assert payload["layer1"]["root_pubkey_loaded"] is True
    assert payload["layer1"]["miner_pem_supplied"] is False
    assert payload["layer1"]["verified"] is None
    # Every signed partition has a verdict; embedded PEMs are well-formed.
    assert len(payload["payloads"]) >= 3
    for pv in payload["payloads"]:
        assert pv["embedded_pubkey_well_formed"] is True
        assert pv["embedded_pubkey_bits"] == 2048
        assert pv["embedded_pubkey_exponent"] == 65537
        assert pv["payload_signature_verified"] is None


def test_extract_bmu_missing_file_exits_2(tmp_path, capsys):
    """Missing BMU file → exit code 2 from extract."""
    from dcent_toolbox.cli.commands.bmu import run_extract
    import argparse

    args = argparse.Namespace(
        bmu_path=str(tmp_path / "missing.bmu"),
        output_dir=str(tmp_path / "out"),
        output_format="table",
    )
    with pytest.raises(SystemExit) as exc:
        run_extract(args)
    assert exc.value.code == 2


def test_verify_bmu_missing_file_exits_2(tmp_path):
    """Missing BMU file → exit code 2 from verify."""
    from dcent_toolbox.cli.commands.bmu import run_verify
    import argparse

    args = argparse.Namespace(
        bmu_path=str(tmp_path / "missing.bmu"),
        miner_pem=None,
        miner_pem_sig=None,
        output_format="table",
    )
    with pytest.raises(SystemExit) as exc:
        run_verify(args)
    assert exc.value.code == 2


# ======================= oracle-bmu (2026-10-12 lane) ==================

def _oracle_args(tmp_path, **over):
    import argparse

    base = dict(
        bmu_path=str(tmp_path / "x.bmu"),
        identities=None,
        fileparser=None,
        sysroot=None,
        pubkey=None,
        workdir=None,
        qemu=None,
        timeout=10.0,
        output_format="json",
    )
    base.update(over)
    return argparse.Namespace(**base)


def test_oracle_bmu_unavailable_exit_3(tmp_path, capsys, monkeypatch):
    """No qemu-arm on PATH → clear ORACLE_UNAVAILABLE, exit 3 (fail closed,
    never a silent skip)."""
    from dcent_toolbox.cli.commands.bmu import run_oracle

    monkeypatch.setattr("shutil.which", lambda name: None)
    with pytest.raises(SystemExit) as exc:
        run_oracle(_oracle_args(tmp_path))
    assert exc.value.code == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall"] == "ORACLE_UNAVAILABLE"
    assert payload["device_contact"] == "none"
    assert "qemu-user" in payload["detail"]


def test_oracle_bmu_missing_file_exit_2(tmp_path, capsys):
    from dcent_toolbox.cli.commands.bmu import run_oracle

    with pytest.raises(SystemExit) as exc:
        run_oracle(_oracle_args(tmp_path))
    assert exc.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall"] == "FAIL_NOT_FOUND"


def test_oracle_bmu_fileparser_requires_sysroot_and_pubkey(tmp_path, capsys):
    """--fileparser without --sysroot/--pubkey → exit 2 (fail closed)."""
    from dcent_toolbox.cli.commands.bmu import run_oracle

    fp = tmp_path / "FileParser"
    fp.write_bytes(b"\x7fELF")
    bmu = tmp_path / "m.bmu"
    bmu.write_bytes(b"\x26" + b"\x00" * 4095)
    with pytest.raises(SystemExit) as exc:
        run_oracle(_oracle_args(tmp_path, bmu_path=str(bmu), fileparser=str(fp)))
    assert exc.value.code == 2


def test_oracle_bmu_underivable_and_no_identity_exit_2(tmp_path, capsys):
    """A file with no FileParser environment and no --identity → clear
    NO_CANDIDATES / FAIL_DERIVE refusal, never a wrong answer."""
    from dcent_toolbox.cli.commands.bmu import run_oracle

    synth = tmp_path / "synth.bmu"
    header = bytearray(2048)
    header[0] = 0x26
    synth.write_bytes(bytes(header))
    with pytest.raises(SystemExit) as exc:
        run_oracle(_oracle_args(tmp_path, bmu_path=str(synth)))
    assert exc.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall"] in ("FAIL_DERIVE", "NO_CANDIDATES")
    assert payload["device_contact"] == "none"
