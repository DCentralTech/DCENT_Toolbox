"""Capacity and geometry checks only. No writer or boot effects."""
import json

import pytest
from dcent_toolbox.core.amlogic_window_geometry import ERASE_BYTES, SIX_MTD_ROWS, has_registered_amlogic_rootfs_map
from dcent_toolbox.core.nand_layout import AMLOGIC_ROOTFS_ERASE_BLOCKS, AMLOGIC_ROOTFS_OFFSET

from .test_b4_update_evidence import RECORDS


def check_protected_intervals(layout):
    size, start, window = layout["bytes"], layout["start"], layout["window"]
    if not (layout["protected_prefix"] <= start < start + window <= size - layout["tail_after_window"]):
        raise ValueError("protected region overlap")
    assert start % ERASE_BYTES == window % ERASE_BYTES == 0


def test_s21_layout_and_single_overlap():
    layout = json.loads((RECORDS / "layouts.json").read_text())
    assert SIX_MTD_ROWS[5] == ("system", layout["bytes"])
    assert layout["start"] == AMLOGIC_ROOTFS_OFFSET
    assert layout["window"] == ERASE_BYTES * AMLOGIC_ROOTFS_ERASE_BLOCKS == 40 * 2**20
    assert layout["bytes"] - layout["start"] - layout["window"] == 32 * 2**20
    check_protected_intervals(layout)
    with pytest.raises(ValueError, match="protected region overlap"):
        check_protected_intervals(layout | {"start": layout["start"] - ERASE_BYTES})
    six = [f'mtd{i}: {size:08x} {ERASE_BYTES:08x} "{name}"' for i, (name, size) in enumerate(SIX_MTD_ROWS)]
    assert has_registered_amlogic_rootfs_map(six, 6)
    assert not has_registered_amlogic_rootfs_map([*six[:5], six[5].replace("system", "config")], 6)
