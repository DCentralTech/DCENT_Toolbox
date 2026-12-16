"""Synthetic, decoded bus observations with unrelated register bits set."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dcentos/emu-twin/track-b/b2"))
from xil_mmio import verify_mmio


@pytest.mark.parametrize("fault", [None, "missing-first", "missing-second", "direction",
                                   "neighbor", "board-mode", "crossed-boot", "duplicate"])
def test_xil_relay_mmio_custody(fault):
    identity = dict(boot_id="sim-cold", image_sha256="c" * 64)
    initial = {"data": 0x80, "tri": 0xffffffff, "mode": 0x34}
    rows = []
    for site, before, tri in (("pre-rail-probe", 0x80, 0xffffffff),
                              ("pre-enum", 0x83, 0xfffffffc)):
        for offset, direction, value in [(0, "read", before), (4, "read", tri), (0, "write", 0x83),
                                         (4, "write", 0xfffffffc), (0, "read", 0x83), (4, "read", 0xfffffffc)]:
            rows.append(dict(identity, site=site, peripheral=0x41220000,
                             offset=offset, direction=direction, value=value))
    for direction, value in (("read", 0x34), ("write", 0x134), ("read", 0x134)):
        rows.append(dict(identity, site="pre-enum", peripheral="board-control",
                         offset=4, direction=direction, value=value))
    if fault == "missing-first":
        del rows[:6]
    elif fault == "missing-second":
        del rows[6:12]
    elif fault == "direction":
        rows[2], rows[3] = rows[3], rows[2]
    elif fault == "neighbor":
        rows[10]["value"] = 3
    elif fault == "board-mode":
        rows[-1]["value"] = 0x100
    elif fault == "crossed-boot":
        rows[6]["boot_id"] = "other"
    elif fault == "duplicate":
        rows.append(rows[-1])
    if fault:
        with pytest.raises(ValueError):
            verify_mmio(rows, initial=initial, **identity)
    else:
        result = verify_mmio(rows, initial=initial, **identity)
        assert result["relay_sites"] == ["pre-rail-probe", "pre-enum"]
        assert result["board_control_mode"] == 0x134
