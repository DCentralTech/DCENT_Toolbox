# SPDX-License-Identifier: GPL-3.0-only
"""Real retained-byte stock kernel extraction and restore-container faults."""
import hashlib
import gzip
import json
import struct

import pytest

from dcent_toolbox.core import am2_stock_recovery as stock

TARGET = "am2-s19jpro-zynq"
MAC = "02:00:00:00:00:01"


@pytest.fixture(scope="module")
def backup(tmp_path_factory):
    root = tmp_path_factory.mktemp("stock8-backup")
    full = root / "full_nand"
    full.mkdir()
    for index, (_, size) in enumerate(stock.PARTITIONS):
        with (full / f"mtd{index}.bin").open("wb") as file:
            file.truncate(size)
    with (full / "mtd0.bin").open("r+b") as file:
        file.write(b"ORIGINAL BOOT PREFIX")
        file.seek(32*stock.MIB)
        file.write(b"ORIGINAL KERNEL WINDOW"*4096)
        tail = b"ORIGINAL WINDOW TAIL!"
        file.seek(40*stock.MIB-len(tail))
        file.write(tail)
    manifest = {
        "schema": stock.BACKUP_SCHEMA, "source_layout": stock.SOURCE_STOCK_8PART,
        "board_target": TARGET, "mac": MAC, "proc_mtd_sha256": stock.PROC_MTD_SHA256,
        "partitions": [
            {"dev": f"/dev/mtd{i}", "name": name, "size_bytes": size,
             "erasesize": 131072, "path": f"full_nand/mtd{i}.bin",
             "sha256": stock._file_sha(full / f"mtd{i}.bin")}
            for i, (name, size) in enumerate(stock.PARTITIONS)
        ],
    }
    (root / stock.BACKUP_MANIFEST).write_text(json.dumps(manifest))
    return root


@pytest.fixture(scope="module")
def asset(backup):
    output = backup / "kernel-recovery.bin"
    report = stock.build_stock_kernel_recovery(backup, TARGET, MAC, output)
    assert report["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    return output.read_bytes()


def test_full_stock_backup_extracts_the_exact_original_kernel_window(backup, asset):
    assert stock.validate_stock8_backup(backup, TARGET, MAC)
    with (backup / "full_nand/mtd0.bin").open("rb") as file:
        file.seek(32*stock.MIB)
        original = file.read(8*stock.MIB)
    restored = stock.decode_stock_kernel_recovery(asset, TARGET, MAC)
    assert restored == original
    assert restored.startswith(b"ORIGINAL KERNEL WINDOW")
    assert restored.endswith(b"ORIGINAL WINDOW TAIL!")
    assert not restored.startswith(b"ORIGINAL BOOT PREFIX")
    # The real finite writer leaves erased padding through the window end.
    assert stock.decode_stock_kernel_recovery(asset.ljust(13*stock.MIB, b"\xff"), TARGET, MAC) == original


def test_stock_recovery_refuses_another_unit_and_corrupted_payload(asset):
    with pytest.raises(ValueError, match="unit"):
        stock.decode_stock_kernel_recovery(asset, TARGET, "02:00:00:00:00:02")
    changed = asset[:-1] + bytes([asset[-1] ^ 1])
    with pytest.raises(ValueError, match="SHA256"):
        stock.decode_stock_kernel_recovery(changed, TARGET, MAC)
    with pytest.raises(ValueError, match="trailing"):
        stock.decode_stock_kernel_recovery(asset + b"foreign-data", TARGET, MAC)


def test_stock_backup_refuses_corrupted_partition_before_building(backup, tmp_path):
    path = backup / "full_nand/mtd7.bin"
    try:
        with path.open("r+b") as file:
            original = file.read(1)
            file.seek(0)
            file.write(b"X")
        with pytest.raises(ValueError, match="SHA256"):
            stock.build_stock_kernel_recovery(backup, TARGET, MAC, tmp_path / "must-not-exist")
        assert not (tmp_path / "must-not-exist").exists()
    finally:
        with path.open("r+b") as file:
            file.write(original)


def test_stock_and_dual_backup_schemas_cannot_be_mixed(backup, tmp_path):
    data = json.loads((backup / stock.BACKUP_MANIFEST).read_bytes())
    data["partitions"].append(dict(data["partitions"][0]))
    (tmp_path / stock.BACKUP_MANIFEST).write_text(json.dumps(data))
    with pytest.raises(ValueError, match="eight"):
        stock.validate_stock8_backup(tmp_path, TARGET, MAC)


def test_recovery_expansion_cannot_exceed_original_kernel_window(asset):
    length = struct.unpack_from(">I", asset, 8)[0]
    metadata = json.loads(asset[12:12+length])
    oversized = b"\0" * (8*stock.MIB+1)
    compressed = gzip.compress(oversized, mtime=0)
    metadata.update(compressed_bytes=len(compressed),
                    compressed_sha256=hashlib.sha256(compressed).hexdigest(),
                    kernel_sha256=hashlib.sha256(oversized).hexdigest())
    header = json.dumps(metadata).encode()
    changed = (stock.MAGIC + struct.pack(">I", len(header)) + header).ljust(stock.MIB, b"\xff") + compressed
    with pytest.raises(ValueError, match="expansion"):
        stock.decode_stock_kernel_recovery(changed, TARGET, MAC)
