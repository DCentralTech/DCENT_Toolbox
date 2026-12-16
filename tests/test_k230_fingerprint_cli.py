# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CLI tests for K230 fingerprinting and offline package inspection."""

from __future__ import annotations

import argparse
import hashlib
import json

import pytest

from dcent_toolbox.cli.commands import k230 as k230_cmd
from dcent_toolbox.core import k230_fingerprint as fp
from dcent_toolbox.core.k230_aup import K230AupItemSpec, build_k230_aup
from dcent_toolbox.transport.k230_kburn import K230Kburn, KBurnMockDevice


def _args(**overrides) -> argparse.Namespace:
    values = {
        "k230_mode": "fingerprint",
        "model": "nano3",
        "plan": False,
        "loader": None,
        "output_format": "json",
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def _profile(expected: bytes) -> fp.K230FingerprintProfile:
    return fp.K230FingerprintProfile(
        model="test-model",
        display_name="Test K230",
        profile_revision="test-r1",
        capacity=0x10000,
        block_sizes=(0x800,),
        erase_sizes=(0x2000,),
        windows=(fp.K230FingerprintWindow("boot", 0, len(expected)),),
        accepted_revisions=(
            fp.K230FingerprintRevision(
                key="stock",
                donor_sha256="a" * 64,
                donor_description="synthetic",
                window_sha256=(("boot", hashlib.sha256(expected).hexdigest()),),
            ),
        ),
    )


def _transport(data: bytes) -> tuple[K230Kburn, KBurnMockDevice]:
    dev = KBurnMockDevice(
        mode="loader",
        capacity=0x10000,
        block_size=0x800,
        erase_size=0x2000,
        nand_ranges={0: data},
    )
    transport = K230Kburn(dev=dev)
    transport.open()
    return transport, dev


def test_plan_is_json_and_never_opens_usb(monkeypatch, capsys):
    def forbidden():
        raise AssertionError("plan must not open USB")

    monkeypatch.setattr(k230_cmd, "_open_transport", forbidden)
    rc = k230_cmd.run(_args(plan=True))
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["model"] == "nano3"
    assert payload["device_contact"] == "none"
    assert payload["read_only"] is True
    assert payload["bytes_to_read"] <= fp.MAX_FINGERPRINT_TOTAL_BYTES


def test_exact_fingerprint_is_accepted_without_mutation(monkeypatch, capsys):
    expected = b"K" * 0x800
    monkeypatch.setitem(fp.K230_FINGERPRINT_PROFILES, "test-model", _profile(expected))
    transport, dev = _transport(expected)
    monkeypatch.setattr(k230_cmd, "_open_transport", lambda: transport)
    monkeypatch.setattr(
        k230_cmd,
        "_enter_loader",
        lambda current, _loader: (current, False),
    )
    rc = k230_cmd.run(_args(model="test-model"))
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["accepted"] is True
    assert payload["verdict"] == "accepted_stock_revision"
    assert payload["device_contact"] == "usb_read_only"
    assert payload["persistent_media_mutated"] is False
    assert dev.nand_reads == [(0, 0x800)]
    assert dev.erases == []
    assert dev.nand_writes == []


def test_unknown_fingerprint_is_machine_readable_failure(monkeypatch, capsys):
    expected = b"K" * 0x800
    monkeypatch.setitem(fp.K230_FINGERPRINT_PROFILES, "test-model", _profile(expected))
    transport, dev = _transport(b"X" * 0x800)
    monkeypatch.setattr(k230_cmd, "_open_transport", lambda: transport)
    monkeypatch.setattr(
        k230_cmd,
        "_enter_loader",
        lambda current, _loader: (current, False),
    )
    rc = k230_cmd.run(_args(model="test-model"))
    payload = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert payload["success"] is False
    assert payload["verdict"] == "unknown_nand_fingerprint"
    assert dev.erases == []
    assert dev.nand_writes == []


def test_parser_exposes_fingerprint_plan_and_fund_link():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    k230_cmd.register(subparsers)
    help_text = subparsers.choices["k230"].format_help()
    assert "fingerprint" in help_text
    assert "https://d-central.tech/fund/" in help_text


@pytest.mark.parametrize("hardware_tag", ["KM1v2_X3_AC_LT", "KM1v1_X4_HY"])
def test_inspect_aup_reports_exact_package_identity(tmp_path, monkeypatch, capsys, hardware_tag):
    path = tmp_path / "stock.aup"
    raw = build_k230_aup(
        [K230AupItemSpec("linux", b"linux", (0xE00000, 0x800000), (0x1600000, 0x800000))],
        hardware_tag=hardware_tag,
        software_tag="MM319",
    )
    path.write_bytes(raw)
    parser = argparse.ArgumentParser()
    k230_cmd.register(parser.add_subparsers())
    args = parser.parse_args([
        "k230", "inspect-aup", str(path), "--hardware-tag", hardware_tag, "--software-tag", "MM319",
    ])
    args.output_format = "json"

    def forbidden():
        raise AssertionError("package inspection must not open USB")

    monkeypatch.setattr(k230_cmd, "_open_transport", forbidden)
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["hardware_tag"] == hardware_tag
    assert report["sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["verification_scope"] == "payload_integrity"
    assert report["payloads"][0]["nand_offset_b"] == "0x01600000"
    assert report["payloads"][0]["sha256"] == hashlib.sha256(b"linux").hexdigest()

    args.hardware_tag = "Q_MM1v1_X1"
    assert args.func(args) == 2
    assert "hardware_tag mismatch" in json.loads(capsys.readouterr().out)["error"]

    args.hardware_tag = hardware_tag
    path.write_bytes(raw[:-1] + b"y")
    assert args.func(args) == 2
    assert "payload SHA-256 mismatch" in json.loads(capsys.readouterr().out)["error"]


def test_bundled_readback_loader_matches_pinned_hash():
    loader_path = k230_cmd.find_loader_file()
    assert loader_path is not None
    assert hashlib.sha256(loader_path.read_bytes()).hexdigest() == (
        k230_cmd.TRUSTED_READ_LBA_LOADER_SHA256
    )


def test_brom_refuses_untrusted_loader_before_upload(tmp_path, monkeypatch):
    loader_path = tmp_path / "loader_spi_nand.bin"
    loader_path.write_bytes(b"not the reviewed loader")
    transport, dev = _transport(b"K" * 0x800)
    dev.mode = "brom"

    def forbidden(*_args, **_kwargs):
        raise AssertionError("untrusted loader must not be uploaded")

    monkeypatch.setattr(k230_cmd, "ensure_loader_mode", forbidden)
    with pytest.raises(fp.K230FingerprintError, match="untrusted SPI-NAND loader"):
        k230_cmd._enter_loader(transport, str(loader_path))
    assert dev.set_data_address_value is None
    assert dev.prog_start_value is None
    assert dev.erases == []
    assert dev.nand_writes == []


def test_cli_refuses_unattested_running_loader():
    transport, dev = _transport(b"K" * 0x800)
    with pytest.raises(fp.K230FingerprintError, match="already-running K230 loader"):
        k230_cmd._enter_loader(transport, None)
    assert dev.erases == []
    assert dev.nand_writes == []
