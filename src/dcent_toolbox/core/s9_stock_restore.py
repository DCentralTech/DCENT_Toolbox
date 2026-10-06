# SPDX-License-Identifier: GPL-3.0-only
"""Original S9 stock NAND mapping, separate from Braiins A/B slot upgrades.

Held stock 20181205 DTB/BOOT/uImage identities pin the original physical map.
The source is a unit's full three-partition stock backup, not an update tar
relabeled as a slot image. Environment bytes are evidence only: the executor
restores their values with fw_setenv and never writes mtd4 raw.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib

from dcent_toolbox.core import stock_revert_transaction as tx


ORIGINAL_ROWS = (("BOOT.bin-env-dts-kernel", 0x2000000),
                 ("angstram-rootfs", 0x9000000), ("upgrade-rootfs", 0x5000000))
STOCK_BOOT_PINS = (
    (0, 2559872, "112dce2e35662fb7423f711b216f3ed23d603a5de6bb633d755517c5e072bf38"),
    (0x1020000, 7631, "3db62e20dc6d3a5685f9a5027c60a503dd87dc2d263282608cd4155ebca8b956"),
    (0x1100000, 3799480, "5c40205477e1c7e8925d2deb65bd1a8888d5cd3d21448d2433bf5fdbbf1295a1"),
)
NANDBOOT = ("echo Copying Linux from NAND flash to RAM... && nand read 0x2000000 "
            "0x1100000 ${kernel_size} && nand read 0x3000000 0x1020000 "
            "${devicetree_size} && bootm 0x2000000 - 0x3000000")
BOOT_IDENTITIES = (
    ("AntMiner S9 Miner Control Board", ("xlnx,zynq-7000",)),
    ("Xilinx Zynq", ("xlnx,zynq-7000",)),
)


def s9_boot_identity_matches(identity: dict) -> bool:
    return (identity.get("board_target") == "am1-s9"
            and (identity.get("model"), tuple(identity.get("compatible", ()))) in BOOT_IDENTITIES)


def _slice(images: dict, rows: tuple, offset: int, length: int) -> bytes:
    if offset < 0 or length <= 0 or offset + length > sum(size for _, size in rows):
        raise tx.RevertTransactionError("S9 physical source interval is out of bounds")
    output = bytearray()
    base = 0
    for part, (_name, size) in enumerate(rows):
        start, end = max(offset, base), min(offset + length, base + size)
        if end > start:
            if part not in images or images[part].size != size:
                raise tx.RevertTransactionError("S9 physical source interval is missing")
            image = images[part]
            local = start - base
            while local < end - base:
                block_number, within = divmod(local, 0x20000)
                take = min(0x20000 - within, end - base - local)
                block = image.blocks.get(block_number, b"\xff" * 0x20000)
                output.extend(block[within:within + take])
                local += take
        base += size
    return bytes(output)


def decode_environment_record(raw: bytes, header: int) -> dict:
    if (len(raw) != 0x20000 or header not in (4, 5)
            or struct.unpack_from("<I", raw)[0] != zlib.crc32(raw[header:])):
        raise tx.RevertTransactionError("S9 environment CRC/header differs")
    body = raw[header:]
    end = body.find(b"\0\0")
    if end < 0:
        raise tx.RevertTransactionError("unterminated S9 environment")
    entries = {}
    for record in body[:end].split(b"\0"):
        try:
            key, value = record.decode("ascii").split("=", 1)
        except (UnicodeDecodeError, ValueError) as error:
            raise tx.RevertTransactionError("malformed S9 environment entry") from error
        if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", key) or key in entries
                or any(character in value for character in "\r\n\x00")):
            raise tx.RevertTransactionError("ambiguous S9 environment entry")
        entries[key] = value
    return entries


def environment_format(raw: bytes) -> str:
    """Recognize valid physical records, without inventing default env values."""
    if len(raw) != 0x80000:
        raise tx.RevertTransactionError("S9 environment partition size differs")
    valid = set()
    for header, offset, name in ((4, 0, "s9-stock-single"), (5, 0, "s9-redundant"),
                                  (5, 0x20000, "s9-redundant")):
        try:
            decode_environment_record(raw[offset:offset + 0x20000], header)
            valid.add(name)
        except tx.RevertTransactionError:
            pass
    if len(valid) != 1:
        raise tx.RevertTransactionError("S9 environment has no unique CRC-valid format")
    return valid.pop()


def validate_stock_environment(entries: dict):
    if (entries.get("bootcmd") != "run $modeboot" or entries.get("nandboot") != NANDBOOT
            or entries.get("kernel_size") != "0x800000"
            or entries.get("devicetree_size") != "0x20000"
            or entries.get("modeboot", "nandboot") != "nandboot"):
        raise tx.RevertTransactionError("S9 stock boot route differs from the held BOOT.bin contract")


def validate_s9_stock_source(source: tx.StockRestoreSource):
    source.verified()
    family = tx.AM1_S9_10MTD
    if (source.family_key != family.key or source.unit.get("board_target") != "am1-s9"
            or not s9_boot_identity_matches(dict(source.unit))
            or set(source.images) != {part for part, _ in family.windows}
            or source.original_environment is None):
        raise tx.RevertTransactionError("complete original S9 stock source is required")
    rows = tuple((row.name, row.size) for row in family.rows)
    for offset, size, expected in STOCK_BOOT_PINS:
        if hashlib.sha256(_slice(source.images, rows, offset, size)).hexdigest() != expected:
            raise tx.RevertTransactionError("S9 stock BOOT/DTB/kernel identity differs")
    environment = decode_environment_record(source.original_environment, 4)
    if environment != dict(source.stock_env) or len(source.stock_env) != len(environment):
        raise tx.RevertTransactionError("stock values differ from retained CRC-valid original record")
    if environment.get("ethaddr") != source.unit.get("mac"):
        raise tx.RevertTransactionError("original S9 environment MAC differs from the retained unit")
    validate_stock_environment(environment)


def build_s9_stock_source(*, original: dict[int, tx.SparseImage], unit: dict,
                          expected_stock_fingerprint: str) -> tx.StockRestoreSource:
    if (set(original) != {0, 1, 2}
            or any(original[i].size != size or original[i].erase_block != 0x20000
                   for i, (_name, size) in enumerate(ORIGINAL_ROWS))):
        raise tx.RevertTransactionError("S9 requires full original 32/144/80 MiB stock partitions")
    environment_record = _slice(original, ORIGINAL_ROWS, 0x700000, 0x20000)
    environment = decode_environment_record(environment_record, 4)
    images = {}
    offset = 0
    for part, row in enumerate(tx.AM1_S9_10MTD.rows):
        if part in {number for number, _ in tx.AM1_S9_10MTD.windows}:
            blocks = {}
            for block_number in range(row.size // 0x20000):
                block = _slice(original, ORIGINAL_ROWS, offset + block_number * 0x20000, 0x20000)
                if block != b"\xff" * 0x20000:
                    blocks[block_number] = block
            images[part] = tx.SparseImage(row.size, 0x20000, blocks)
        offset += row.size
    source = tx.build_stock_restore_source(family_key=tx.AM1_S9_10MTD.key, unit=unit,
        images=images, stock_env=tuple(environment.items()),
        expected_stock_fingerprint=expected_stock_fingerprint,
        original_environment=environment_record)
    validate_s9_stock_source(source)
    return source


def validate_running_selector(environment: dict, cmdline: str, *, stock_transition: bool = False):
    values = [item.split("=", 1)[1] for item in cmdline.split() if item.startswith("ubi.mtd=")]
    if stock_transition and environment.get("bootcmd") == "run $modeboot":
        validate_stock_environment(environment)
        return
    firmware = environment.get("firmware")
    if firmware not in ("1", "2"):
        raise tx.RevertTransactionError("S9 requires one observed CRC-valid firmware=1/2 selector")
    if len(values) > 1 or (values and values[0] != {"1": "7", "2": "8"}[firmware]):
        raise tx.RevertTransactionError("S9 firmware selector conflicts with observed ubi.mtd")
