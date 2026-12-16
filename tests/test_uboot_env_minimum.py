# SPDX-License-Identifier: GPL-3.0-only
"""A valid CRC cannot turn a short NAND read into a complete environment."""

import struct
import zlib

import pytest

from dcent_toolbox.core import uboot_env


def record(size, header):
    body = b"TEST_VALUE=kept\0\0"
    data = body[:size - header].ljust(size - header, b"\xff")
    return struct.pack("<I", zlib.crc32(data)) + (b"\x07" if header == 5 else b"") + data


@pytest.mark.parametrize("header", [4, 5])
@pytest.mark.parametrize("size", [8, 64, 65536, uboot_env.ENV_SIZE - 1])
def test_crc_valid_short_record_is_not_a_complete_environment(header, size):
    raw = record(size, header)
    assert len(raw) == size
    with pytest.raises(ValueError, match="too small"):
        uboot_env.parse_uboot_env(raw)
    with pytest.raises(ValueError, match="too small"):
        uboot_env.build_install_env(1, existing_env=raw)


def test_short_read_refused_before_crc_work(monkeypatch):
    def forbidden(_data):
        pytest.fail("short read reached CRC detection")

    monkeypatch.setattr(uboot_env, "_crc32", forbidden)
    with pytest.raises(ValueError, match="too small"):
        uboot_env.parse_uboot_env(bytes(uboot_env.ENV_SIZE - 1))


@pytest.mark.parametrize("header", [4, 5])
@pytest.mark.parametrize("extra", [0, 3 * uboot_env.ENV_SIZE])
def test_complete_copy_and_larger_partition_read_preserve_first_copy(header, extra):
    raw = record(uboot_env.ENV_SIZE, header) + b"\x99" * extra
    assert uboot_env.parse_uboot_env(raw) == ({"TEST_VALUE": "kept"}, header)
    changed = uboot_env.build_install_env(2, existing_env=raw)
    assert len(changed) == uboot_env.ENV_SIZE
    values, detected = uboot_env.parse_uboot_env(changed)
    assert detected == header and values["TEST_VALUE"] == "kept" and values["firmware"] == "2"
    if header == 5:
        assert changed[4] == 8
