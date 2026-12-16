"""Seeded simulation controls. Each process starts with an independent board."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

RUNNER = Path(__file__).resolve().parents[3] / "tools/trackb/b10/tuning/run_grid.py"


@pytest.mark.parametrize("seed", [11, 29, 47])
@pytest.mark.parametrize("family", ["BM1366", "BM1368"], ids=str.lower)
def test_seeded_grid(family, seed):
    for temp in (35, 50):
        fixed = []
        for algorithm in ("sweep", "binary", "twophase"):
            row = json.loads(subprocess.check_output(
                [sys.executable, RUNNER, family, str(seed), str(temp), algorithm], text=True
            ))
            assert row["family"] == family and row["seed"] == seed
            assert row["modeled_seconds"] > 0 and row["steps"] > 0
            assert row["hashrate_ths"] > 0 and row["power_w"] > 0
            assert 0 <= row["mean_error_rate"] <= 1
            assert row["observer_semantics_match"]
            assert row["sampled_shortfall_th"] >= 0 and row["below_nominal_chip_seconds"] >= 0
            assert row["integrated_board_shortfall_th"] >= 0
            assert row["integrated_seconds"] == pytest.approx(row["modeled_seconds"])
            assert 0 <= row["board_seconds_below_fixed_rate"] <= row["integrated_seconds"]
            fixed.append((row["fixed_hashrate_ths"], row["fixed_power_w"]))
            print("B10-GRID", json.dumps(row, allow_nan=False))
        assert fixed[0] == fixed[1] == fixed[2]
