# SPDX-License-Identifier: GPL-3.0-only
"""Read-only acquisition against retained ordinary-file NAND fixtures."""
import json
import shutil

import pytest

from dcent_toolbox.core import am2_stock_recovery as stock
from dcent_toolbox.core.am2_stock_backup_capture import capture_am2_stock8_backup
from tests.test_am2_stock_recovery import backup  # noqa: F401


class CaptureTransport:
    target_host = "192.0.2.10"

    def __init__(self, source):
        self.source = source
        self.mac = "02:00:00:00:00:01"
        self.serial = b" SN0123456789\r\n"
        self.commands = []
        self.closed = False
        self.corrupt_readback = False

    def open(self): pass
    def close(self): self.closed = True
    def read_file(self, path, limit=1048576):
        return {"/proc/mtd": stock.PROC_MTD,
                "/sys/class/net/eth0/address": (self.mac + "\n").encode(),
                "/config/sn": self.serial}[path]

    def download_file(self, device, destination, size):
        with (self.source / "full_nand" / (device.rsplit("/", 1)[1] + ".bin")).open("rb") as source:
            with destination.open("xb") as output:
                shutil.copyfileobj(source, output)

    def run(self, command, timeout=600):
        self.commands.append(command)
        name = command.split()[-1].rsplit("/", 1)[1]
        digest = stock._file_sha(self.source / "full_nand" / (name + ".bin"))
        return 0, ("0" * 64 if self.corrupt_readback else digest) + "  /dev/" + name + "\n"


def test_held_serial_algorithm_normalizes_only_documented_whitespace():
    expected = stock.derive_stock8_hwid(b"SN0123456789", "02:00:00:00:00:01")
    assert expected == "UGwTbXBXBBfOZ0vH"
    assert stock.derive_stock8_hwid(b" SN0123456789\r\n", "02:00:00:00:00:01") == expected
    for raw in (b"", b"$(command)", b"SN\t123"):
        with pytest.raises(ValueError): stock.derive_stock8_hwid(raw, "02:00:00:00:00:01")


def test_capture_publishes_all_partitions_and_bound_stock_serial(backup, tmp_path):
    transport = CaptureTransport(backup)
    destination = tmp_path / "capture"
    result = capture_am2_stock8_backup(transport, destination, "am2-s19jpro-zynq", transport.mac)
    assert len(result["partitions"]) == 8 and transport.closed
    assert transport.commands == [f"sha256sum /dev/mtd{i}" for i in range(8)] * 2
    assert stock.validated_stock8_hwid(destination, "am2-s19jpro-zynq", transport.mac) == result["stock_identity"]["hwid"]
    (destination / "stock/config-sn").write_bytes(b"another serial")
    with pytest.raises(ValueError, match="changed"):
        stock.validated_stock8_hwid(destination, "am2-s19jpro-zynq", transport.mac)


def test_changed_nand_keeps_partial_files_without_publishing_backup(backup, tmp_path):
    transport = CaptureTransport(backup)
    transport.corrupt_readback = True
    destination = tmp_path / "capture"
    with pytest.raises(ValueError, match="changed during capture"):
        capture_am2_stock8_backup(transport, destination, "am2-s19jpro-zynq", transport.mac)
    assert (destination / "full_nand/mtd0.bin").is_file()
    assert not (destination / stock.BACKUP_MANIFEST).exists()
    assert transport.closed


def test_legacy_manifest_cannot_invent_missing_serial(backup):
    assert "stock_identity" not in json.loads((backup / stock.BACKUP_MANIFEST).read_bytes())
    with pytest.raises(ValueError, match="captured serial"):
        stock.validated_stock8_hwid(backup, "am2-s19jpro-zynq", "02:00:00:00:00:01")
