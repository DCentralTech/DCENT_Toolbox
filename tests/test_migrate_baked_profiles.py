"""Tests for ``scripts/migrate-baked-profiles.py`` (Wave 5 W5-D).

The migration script is at the repo root, not inside ``dcent-toolbox``.
We import it dynamically by spec so the toolbox test suite stays
self-contained.

Coverage:
1. ``test_migrate_emits_9_baked_files`` — script run produces 9 baked JSON files.
2. ``test_migrate_round_trip_count_preserved`` — sum of presets across all
   9 baked JSONs == count of rows in source const arrays.
3. ``test_migrate_emits_15_vendor_files`` — 15 BHB42xxx vendor JSONs landed
   (matches the 15 entries in levels.json).
4. ``test_bhb42601_matches_master_catalog`` — BHB42601 vendor JSON has 17
   rows per ``MASTER_PROFILE_CATALOG.md §1.1``.
5. ``test_source_class_snake_case_wire_form`` — generated JSON uses
   ``"live_confirmed"`` (not ``"LiveConfirmed"``).
6. ``test_chip_voltage_in_range`` — every preset emitted has a voltage in
   the chip-specific range observed in the source const array.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

# Repo root inferred from this file's location:
#   <repo>/tests/test_migrate_baked_profiles.py
REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "migrate-baked-profiles.py"

# Voltage envelopes per chip — derived from the live source const arrays
# at dcentos/dcentrald/dcentrald-silicon-profiles/src/<chip>.rs.
# These are the data-as-emitted ranges (chain-rail volts for BM1387 +
# BM1397/BM1398/BM1362/BM1366/BM1368/BM1370/BM1485/BM1489 in the baked
# tables) and chip-rail volts for the vendor levels.json (millivolts /
# 1000). Tests assert each chip's emission stays within the per-chip
# table range so the migration didn't silently mangle a value.
BAKED_VOLTAGE_RANGE = {
    # min, max — inclusive, ±0.05 V tolerance
    "bm1387": (8.0, 9.5),
    "bm1397": (13.0, 14.5),
    "bm1398": (12.5, 14.5),
    "bm1362": (11.5, 14.5),  # range -16..+4 step
    "bm1366": (12.5, 14.5),
    "bm1368": (12.0, 14.5),
    "bm1370": (12.0, 14.5),
    "bm1485": (9.5, 10.5),
    "bm1489": (12.0, 13.5),
}

VENDOR_BAKED_CHIP_VOLTAGE_RANGE = {
    # Vendor JSON voltages are mV/1000 = chip-rail volts.
    "bm1362": (1.20, 1.65),  # exact BHB426/BHB427/BHB428 BM1362 rows
    "bm1366": (1.20, 1.65),  # exact BHB568/BHB569 BM1366 rows
}


@pytest.fixture(scope="session")
def migrate_module():
    """Import ``migrate-baked-profiles.py`` as a module via spec loader."""
    if not SCRIPT_PATH.exists():
        pytest.skip(f"migration script missing at {SCRIPT_PATH}")
    spec = importlib.util.spec_from_file_location(
        "migrate_baked_profiles", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["migrate_baked_profiles"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def run_migration(tmp_path, migrate_module):
    """Run the migration into ``tmp_path/baked`` + ``tmp_path/vendor``.

    Returns a dict with ``baked_dir``, ``vendor_dir``, and the script's
    own module reference for downstream introspection.
    """
    baked_dir = tmp_path / "baked"
    vendor_dir = tmp_path / "vendor"
    rc = migrate_module.main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "--baked-out",
            str(baked_dir),
            "--vendor-out",
            str(vendor_dir),
        ]
    )
    assert rc == 0, f"migration script exited with rc={rc}"
    return {"baked_dir": baked_dir, "vendor_dir": vendor_dir, "module": migrate_module}


# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------


def test_migrate_emits_9_baked_files(run_migration):
    """One JSON per chip family in dcentrald-silicon-profiles."""
    baked = sorted(p.name for p in run_migration["baked_dir"].glob("*.json"))
    expected = [
        "bm1362.json",
        "bm1366.json",
        "bm1368.json",
        "bm1370.json",
        "bm1387.json",
        "bm1397.json",
        "bm1398.json",
        "bm1485.json",
        "bm1489.json",
    ]
    assert baked == expected


def test_migrate_round_trip_count_preserved(run_migration, migrate_module):
    """Sum of presets across baked JSONs == sum of rows in source files."""
    chip_src_dir = (
        REPO_ROOT
        / "projects"
        / "dcentos"
        / "dcentrald"
        / "dcentrald-silicon-profiles"
        / "src"
    )
    src_total = 0
    for chip in migrate_module.CHIP_TO_BAKED_TARGET:
        src_total += len(migrate_module.parse_chip_file(chip_src_dir / f"{chip}.rs"))

    json_total = 0
    for path in run_migration["baked_dir"].glob("*.json"):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        json_total += len(bundle["presets"])

    assert json_total == src_total, (
        f"round-trip mismatch: source has {src_total} Profile rows but "
        f"baked JSON emitted {json_total} preset rows"
    )
    # Pin the absolute number so a future chip-file refactor surfaces it.
    assert src_total == 63, f"baked source row count drifted: {src_total} (was 63)"


def test_migrate_emits_15_vendor_files(run_migration):
    """levels.json has 15 hashboard variants — all 15 should land."""
    vendor = sorted(p.name for p in run_migration["vendor_dir"].glob("*.json"))
    assert len(vendor) == 15, f"expected 15 vendor JSONs, got {len(vendor)}"
    # All vendor files start with the firmware-stamped prefix.
    for name in vendor:
        assert name.startswith("bitmain-stock-s19jpro-"), name


def test_bhb42601_matches_master_catalog(run_migration):
    """BHB42601 vendor JSON: 17 rows per MASTER_PROFILE_CATALOG.md §1.1."""
    target = (
        run_migration["vendor_dir"] / "bitmain-stock-s19jpro-BHB42601.json"
    )
    assert target.exists()
    bundle = json.loads(target.read_text(encoding="utf-8"))
    assert bundle["hashboard"] == "BHB42601"
    assert bundle["chip"] == "bm1362"
    assert bundle["miner_model"] == "antminer_s19j_pro_a"
    assert bundle["source_class"] == "vendor_extracted"
    assert len(bundle["presets"]) == 17, (
        f"BHB42601 expected 17 rows per MASTER_PROFILE_CATALOG.md §1.1, "
        f"got {len(bundle['presets'])}"
    )

    # Step indices are 0..16 (dense, monotonic).
    steps = [p["step"] for p in bundle["presets"]]
    assert steps == list(range(17))

    # First row matches MASTER_PROFILE_CATALOG.md §1.1: 545 MHz @ 1340 mV.
    first = bundle["presets"][0]
    assert first["freq_mhz"] == 545
    assert abs(first["voltage_v"] - 1.340) < 1e-6
    # Vendor rows have null wall_watts + hashrate_ths.
    assert first["wall_watts"] is None
    assert first["hashrate_ths"] is None


def test_source_class_snake_case_wire_form(run_migration):
    """Every emitted JSON uses snake_case ``source`` / ``source_class``."""
    valid_classes = {
        "live_confirmed",
        "operator_confirmed",
        "vendor_extracted",
        "reconstructed",
        "datasheet",
    }
    for path in list(run_migration["baked_dir"].glob("*.json")) + list(
        run_migration["vendor_dir"].glob("*.json")
    ):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        assert bundle["source_class"] in valid_classes, (
            f"{path.name}: source_class={bundle['source_class']!r} not in "
            f"snake_case wire form"
        )
        for preset in bundle["presets"]:
            assert preset["source"] in valid_classes, (
                f"{path.name}: preset[{preset.get('step')}].source="
                f"{preset['source']!r}"
            )


def test_chip_voltage_in_range(run_migration):
    """Per-chip voltage envelope sanity (catches mV/V conversion bugs)."""
    # Baked.
    for path in run_migration["baked_dir"].glob("*.json"):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        chip = bundle["chip"]
        if chip not in BAKED_VOLTAGE_RANGE:
            continue
        vmin, vmax = BAKED_VOLTAGE_RANGE[chip]
        for preset in bundle["presets"]:
            v = preset["voltage_v"]
            assert vmin - 0.05 <= v <= vmax + 0.05, (
                f"{path.name} step {preset['step']}: voltage {v} V outside "
                f"[{vmin}, {vmax}] for chip {chip}"
            )

    # Vendor (chip-rail mV/1000).
    for path in run_migration["vendor_dir"].glob("*.json"):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        chip = bundle["chip"]
        if chip not in VENDOR_BAKED_CHIP_VOLTAGE_RANGE:
            continue
        vmin, vmax = VENDOR_BAKED_CHIP_VOLTAGE_RANGE[chip]
        for preset in bundle["presets"]:
            v = preset["voltage_v"]
            assert vmin - 0.005 <= v <= vmax + 0.005, (
                f"{path.name} step {preset['step']}: voltage {v} V outside "
                f"[{vmin}, {vmax}] for chip {chip} (vendor source)"
            )
