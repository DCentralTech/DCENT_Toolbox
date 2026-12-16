# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exercise industrial OTA layout receipts and refusal with held stock bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pytest

from dcent_toolbox.cli.commands import k230
from dcent_toolbox.core.k230_aup import (
    K230_AUP_ITEMS_OFFSET,
    K230_AUP_ITEM_SIZE,
    K230AupItemSpec,
    build_k230_aup,
    parse_k230_aup,
)
from dcent_toolbox.core.k230_secure_image import K230_DATA_OFFSET, UIMAGE_DATA_OFFSET

_STOCK = Path(__file__).resolve().parents[3] / "research/firmware-archive/avalon-k230/stock"
_AIR = "Avalon_15x_release_OTA_2025081201_131780c.aup"
_HYDRO = "Avalon_15xHY_release_OTA_2025111202_773bb92.aup"


def _held_package(name: str) -> Path:
    path = _STOCK / name
    if not path.is_file():
        pytest.skip(f"held stock AUP is unavailable: {name}")
    return path


def _inspect(package: Path, capsys, *, verify_layout: bool = True) -> tuple[int, dict]:
    parser = argparse.ArgumentParser()
    k230.register(parser.add_subparsers())
    arguments = ["k230", "inspect-aup", str(package)]
    if verify_layout:
        arguments.append("--verify-linux-layout")
    args = parser.parse_args(arguments)
    args.output_format = "json"
    result = args.func(args)
    return result, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    "name, hardware_tag, dtb_sha256",
    [
        (_AIR, "KM1v2_X3_AC_LT", "a170d8a6f685d304721c59ddbea692dd306a84d60e7a26beac0d5bd21aabe929"),
        (_HYDRO, "KM1v1_X4_HY", "d1791932aa88d6b1d8d581a0453a0992bac42fc382a07ca290b6a9e46a09d271"),
    ],
)
def test_held_ota_layout(name, hardware_tag, dtb_sha256, monkeypatch, capsys):
    def forbidden():
        raise AssertionError("package inspection must not open USB")

    monkeypatch.setattr(k230, "_open_transport", forbidden)
    result, report = _inspect(_held_package(name), capsys)
    assert result == 0
    assert report["success"] is True
    assert report["hardware_tag"] == hardware_tag
    assert report["verification_scope"] == "payload_integrity_and_linux_layout"
    layout = report["linux_layout"]
    assert layout["dtb_sha256"] == dtb_sha256
    assert layout["matched_aup_windows"] == 12
    assert layout["nand_bytes"] == 0x10000000
    assert len(layout["partitions"]) == 16
    assert layout["partitions"][-2] == {
        "label": "data", "nand_offset": "0x0C800000", "nand_size": 0x03800000,
    }


def test_unverified_package_cannot_claim_industrial_layout(tmp_path, capsys):
    path = tmp_path / "other.aup"
    path.write_bytes(build_k230_aup(
        [K230AupItemSpec("linux", b"example", (0, 16), (0, 16))],
        product="Mini3", hardware_tag="M_MM1v1_X1", software_tag="MM319",
    ))
    result, report = _inspect(path, capsys)
    assert result == 2
    assert "supports the held 15x and 15xHY" in report["error"]


@pytest.mark.parametrize(
    "mutation, expected_error",
    [
        ("write_range", "AUP write range for linux_b disagrees"),
        ("uimage_crc", "uImage data CRC32 mismatch"),
        ("package_digest", "SHA-256 differs from the pinned archive"),
    ],
)
def test_layout_mutation_refusal(mutation, expected_error, tmp_path, capsys):
    raw = bytearray(_held_package(_AIR).read_bytes())
    package = parse_k230_aup(raw)
    index, linux = next((index, item) for index, item in enumerate(package.items) if item.name == "linux")
    record = K230_AUP_ITEMS_OFFSET + index * K230_AUP_ITEM_SIZE
    if mutation == "write_range":
        struct.pack_into(">I", raw, record + 0x20, linux.nand_b[0] + 0x100000)
    elif mutation == "uimage_crc":
        payload = linux.data_offset + K230_DATA_OFFSET
        raw[payload + UIMAGE_DATA_OFFSET] ^= 1
        payload_size = struct.unpack_from("<I", raw, linux.data_offset + 4)[0]
        raw[linux.data_offset + 12 : linux.data_offset + 44] = hashlib.sha256(
            raw[payload : payload + payload_size]
        ).digest()
        raw[record + 0x28 : record + 0x48] = hashlib.sha256(
            raw[linux.data_offset : linux.data_offset + linux.data_size]
        ).digest()
    else:
        raw[0x48] ^= 1  # Change the name without altering payload digests or layout.
    path = tmp_path / "mutated.aup"
    path.write_bytes(raw)

    result, report = _inspect(path, capsys, verify_layout=False)
    assert result == 0
    assert report["verification_scope"] == "payload_integrity"
    assert "linux_layout" not in report

    result, report = _inspect(path, capsys)
    assert result == 2
    assert report["success"] is False
    assert expected_error in report["error"]
