# SPDX-License-Identifier: GPL-3.0-only
from dataclasses import replace
import os
from pathlib import Path
import struct
import tarfile
import zlib

import pytest

from dcent_toolbox.core import s9_stock_restore as s9
from dcent_toolbox.core import stock_revert_transaction as tx


def env_record(entries, *, header=4):
    body = b"\0".join(f"{key}={value}".encode() for key, value in entries) + b"\0\0"
    body = body.ljust(0x20000 - header, b"\xff")
    return struct.pack("<I", zlib.crc32(body)) + (b"\x01" if header == 5 else b"") + body


STOCK_ENV = (("bootcmd", "run $modeboot"), ("nandboot", s9.NANDBOOT),
             ("kernel_size", "0x800000"), ("devicetree_size", "0x20000"),
             ("ethaddr", "02:00:00:00:00:09"))


def put(image, offset, data):
    while data:
        number, within = divmod(offset, 0x20000)
        count = min(len(data), 0x20000 - within)
        block = bytearray(image.blocks.get(number, b"\xff" * 0x20000))
        block[within:within + count] = data[:count]
        image.blocks[number] = bytes(block)
        offset += count
        data = data[count:]


@pytest.fixture(scope="module")
def original_stock():
    root = Path(os.environ.get("DCENT_WORKSPACE_ROOT") or Path(__file__).resolve().parents[3])
    path = root / "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/Antminer-S9/Antminer-S9-all-201812051512-autofreq-user-Update2UBI-NF.tar.gz"
    if not path.is_file():
        pytest.skip("exact proprietary stock S9 donor is not held in this checkout")
    images = {index: tx.SparseImage(size, 0x20000, {}) for index, (_name, size) in enumerate(s9.ORIGINAL_ROWS)}
    with tarfile.open(path) as archive:
        for name, offset in (("xilinx/BOOT.bin", 0), ("xilinx/devicetree.dtb", 0x1020000),
                             ("xilinx/uImage", 0x1100000)):
            put(images[0], offset, archive.extractfile(name).read())
    put(images[0], 0x700000, env_record(STOCK_ENV))
    put(images[0], 0x780000, b"original-miner-config-must-not-be-raw-written")
    put(images[1], 0, b"original-stock-rootfs")
    put(images[2], 0, b"original-stock-upgrade-rootfs")
    put(images[2], images[2].size - 0x20000, b"original-stock-last-eraseblock")
    return images


@pytest.fixture(scope="module")
def source(original_stock):
    return s9.build_s9_stock_source(original=original_stock,
        unit={"board_target": "am1-s9", "model": "Xilinx Zynq", "compatible": ["xlnx,zynq-7000"],
              "mac": "02:00:00:00:00:09"}, expected_stock_fingerprint="held-offline-stock-fixture")


def test_original_physical_mapping_is_not_an_inactive_slot_restore(source):
    assert set(source.images) == {0, 1, 2, 3, 6, 7, 8, 9}
    assert 4 not in source.images and 5 not in source.images
    assert source.images[7].blocks[16].startswith(b"original-stock-rootfs")
    assert source.images[8].blocks[408].startswith(b"original-stock-upgrade-rootfs")
    assert source.images[9].blocks[source.images[9].size // 0x20000 - 1].startswith(b"original-stock-last-eraseblock")
    assert s9.decode_environment_record(source.original_environment, 4) == dict(STOCK_ENV)
    s9.validate_s9_stock_source(source)


@pytest.mark.parametrize("field,value", [("board_target", "am1-s9k"), ("model", "other Zynq"),
                                        ("compatible", ["xlnx,another-board"])])
def test_exact_stock_target_identity_cannot_be_relabelled(source, field, value):
    changed = replace(source, unit={**source.unit, field: value})
    changed = replace(changed, manifest_sha256=tx._sha(tx._json(changed.manifest())))
    with pytest.raises(tx.RevertTransactionError):
        s9.validate_s9_stock_source(changed)


def test_current_braiins_slots_are_not_original_stock_backup():
    images = {7: tx.SparseImage(0x5F00000, 0x20000, {}), 8: tx.SparseImage(0x5F00000, 0x20000, {})}
    with pytest.raises(tx.RevertTransactionError, match="full original"):
        s9.build_s9_stock_source(original=images, unit={}, expected_stock_fingerprint="stock")


@pytest.mark.parametrize("fault", ["none", "drop-boot", "drop-firmware", "corrupt-kernel", "env-loss"])
def test_complete_s9_transaction_restores_original_map_and_resumes(source, tmp_path, fault):
    from tests.revert_flash_model import ModelMtdNand, ModelStockRevertAdapter
    from tests.revert_bootenv_model import InMemoryBootenv, PowerLoss, PowerLossAt
    family = tx.AM1_S9_10MTD
    nand = ModelMtdNand([(row.name, row.size) for row in family.rows], env_raw_write_refusals={4})
    for part in range(10):
        nand.blocks[(part, 0)] = bytes([part + 10]) * 0x20000
    before = {part: nand.capture(part) for part in range(10)}
    original_env = {"firmware": "1", "bootcmd": "run native"}
    adapter = ModelStockRevertAdapter(family=family, unit=dict(source.unit), nand=nand,
        env=InMemoryBootenv(tuple(original_env.items())), post_reboot_firmware=source.expected_stock_fingerprint)
    workspace = tmp_path / "transaction"
    tx.prepare_revert(adapter, source, workspace)
    if fault == "drop-boot": adapter.drop_in_window = (0, 1)
    if fault == "drop-firmware": adapter.drop_in_window = (7, 1)
    if fault == "corrupt-kernel": adapter.corrupt_after_write = (6, 0, 1)
    if fault == "env-loss": adapter.env_power_loss = PowerLossAt.BETWEEN_COPIES
    try:
        outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    except (ConnectionError, PowerLoss):
        outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    expected = before if fault == "corrupt-kernel" else source.images
    for part in source.images:
        assert nand.capture(part).equals(expected[part])
    for part in (4, 5):
        assert nand.capture(part).equals(before[part])
    assert not any(item[:2] == ("replace_window", 4) for item in adapter.mutations)
    if fault == "corrupt-kernel":
        assert outcome["state"] == "restored_factory_state_after_fault"
        assert adapter.fw_printenv() == original_env
    else:
        assert outcome["state"] == "stock_restored_boot_pending"
        assert adapter.fw_printenv() == dict(source.stock_env)
        adapter.reboot()
        outcome = tx.confirm_stock_boot(adapter, workspace, observed_fingerprint=source.expected_stock_fingerprint)
        assert outcome["proof_ladder_state"] == tx.PROOF_ROLLBACK_COMMITTED


def test_s9_cli_import_binds_original_rows_and_crc_environment(original_stock, source, tmp_path, monkeypatch):
    import argparse
    from dcent_toolbox.cli import stock_revert as cli
    identity, environment, fingerprint = (tmp_path / name for name in ("unit.json", "env.txt", "release"))
    identity.write_bytes(tx._json(dict(source.unit)))
    environment.write_bytes(''.join(f'{key}={value}\n' for key, value in source.stock_env).encode())
    fingerprint.write_bytes(source.expected_stock_fingerprint.encode())
    original_reader = tx._read_file
    raw_paths = {tmp_path / f"original{part}.bin": image for part, image in original_stock.items()}
    # Stream-reader behavior is covered independently; avoid allocating three
    # unnecessary 256MiB aggregate files for this original-map CLI join.
    def read(path, maximum):
        if path in raw_paths:
            assert raw_paths[path].size == maximum
            return raw_paths[path].read()
        return original_reader(path, maximum)
    monkeypatch.setattr(tx, "_read_file", read)
    parser = argparse.ArgumentParser()
    cli.add_arguments(parser)
    argv = ["source-import-s9", "--family", tx.AM1_S9_10MTD.key, "--source", str(tmp_path / "source"),
            "--identity-file", str(identity), "--stock-env", str(environment),
            "--stock-fingerprint", str(fingerprint), "--require-board-target", "am1-s9"]
    for part, image in original_stock.items():
        argv += ["--raw-window", f"{part}:{image.logical_sha256()}:{tmp_path / f'original{part}.bin'}"]
    args = parser.parse_args(argv)
    assert cli.run(args)["state"] == "stock_source_retained"
    assert tx.load_stock_restore_source(args.source).manifest_sha256 == source.manifest_sha256
    args.action = "source-import"
    args.source = tmp_path / "wrong-source"
    with pytest.raises(tx.RevertTransactionError, match="source-import-s9"):
        cli.run(args)
    assert not args.source.exists()


@pytest.mark.parametrize("header", [4, 5])
def test_environment_formats_are_detected_from_crc_bytes(header):
    record = env_record(STOCK_ENV if header == 4 else (("firmware", "1"),), header=header)
    raw = record + b"\xff" * (0x80000 - len(record))
    assert s9.environment_format(raw) == ("s9-stock-single" if header == 4 else "s9-redundant")


@pytest.mark.parametrize("fault", ["crc", "duplicate", "newline", "unterminated", "short"])
def test_stock_record_refuses_crc_or_semantic_corruption(fault):
    raw = bytearray(env_record(STOCK_ENV))
    if fault == "crc": raw[-1] ^= 1
    if fault == "duplicate": raw = env_record((('a', '1'), ('a', '2')))
    if fault == "newline": raw = env_record((('a', '1\n2'),))
    if fault == "unterminated":
        body = b"x" * (0x20000 - 4)
        raw = struct.pack("<I", zlib.crc32(body)) + body
    if fault == "short": raw = raw[:-1]
    with pytest.raises(tx.RevertTransactionError):
        s9.decode_environment_record(bytes(raw), 4)


@pytest.mark.parametrize("firmware,cmdline,allowed", [
    ("1", "ubi.mtd=7", True), ("2", "ubi.mtd=8", True), ("1", "root=/dev/ram0", True),
    ("1", "ubi.mtd=8", False), ("2", "ubi.mtd=7", False), ("a", "ubi.mtd=7", False),
    (None, "ubi.mtd=7", False), ("1", "ubi.mtd=7 ubi.mtd=7", False),
])
def test_selector_is_observed_firmware_and_cmdline(firmware, cmdline, allowed):
    entries = {"firmware": firmware, "bootslot": "b"}
    if allowed:
        s9.validate_running_selector(entries, cmdline)
    else:
        with pytest.raises(tx.RevertTransactionError):
            s9.validate_running_selector(entries, cmdline)
