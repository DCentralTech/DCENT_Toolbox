"""Independent synthetic geometry control for the AML guest reader."""
import importlib.util
from pathlib import Path

import pytest
from dcent_toolbox.core.amlogic_window_geometry import ERASE_BYTES, SIX_MTD_ROWS


def test_s21_simulator_geometry_and_single_missing_identity():
    reader = Path(__file__).resolve().parents[2] / "dcentos/scripts/lib/aml_s21_nandsim_geometry.py"
    spec = importlib.util.spec_from_file_location("aml_geometry", reader)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    boot = "8ea47e15-a99b-4b21-8795-7dfa3a7823e4"
    extents = [*SIX_MTD_ROWS, ("simulator-only-guard", 6 * 1024**2)]
    table = ["dev:    size   erasesize  name"]
    sysfs = []
    for i, (_, size) in enumerate(extents):
        name = f"NAND simulator partition {i}"
        table.append(f'mtd{i}: {size:08x} {ERASE_BYTES:08x} "{name}"')
        sysfs.append({"name": name, "size": str(size), "erasesize": str(ERASE_BYTES),
                      "writesize": "2048", "type": "nand", "dev": f"90:{2*i}"})
    raw = "\n".join(table) + "\n"
    result = module.describe(boot, raw, sysfs)
    assert result["guest_boot_id"] == boot
    assert [r["role_in_model"] for r in result["mapping"]] == [name for name, _ in extents]
    assert not result["product_write_observed"] and not result["restart_observed"]
    with pytest.raises(ValueError, match="missing simulator identity"):
        module.describe(boot, raw.replace("NAND simulator partition 5", "system"), sysfs)
