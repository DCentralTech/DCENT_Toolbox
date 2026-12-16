#!/usr/bin/env python3
"""Desk code-path microbenchmark: ``city_hash64_bitmain`` (BMU identity hash).

Lane ``prod-ready/bench-harness-20261013``. This is the established toolbox
benchmark pattern (see ``BENCHMARKS.md``): a standalone, directly-invoked
script — deliberately NOT a pytest test, so it never runs in the blocking
battery (benchmark runs are too slow/noisy for the commit gate).

What it measures
----------------
The Bitmain FileParser device hash (modified CityHash64 family, clean-room
RE 2026-10-12) at its branch boundaries:

* 16 / 17 bytes  — the 0-16 vs 17-32 mixer switch (identity with stock)
* 32 / 33 bytes  — THE identity boundary: <=32 B equals stock CityHash64,
                   >=33 B diverges (two chained 17-32 rounds)
* 64 / 65 bytes  — the 33-64 branch vs the >64 seeded main loop
* representative miner-type identity strings from the RE corpus

Honesty
-------
DESK CODE-PATH MICROBENCHMARK of our Python implementation on this host.
No hardware-efficiency claim; the J/TH axis stays operator-benched.

Reproducibility
---------------
Fixed inputs (constants below), fixed iteration counts, median of
``REPS`` timed repetitions via ``time.perf_counter``. Two consecutive runs
should agree within a few percent on an idle host.

Usage::

    python3 scripts/bench_city_hash64_bitmain.py            # table
    python3 scripts/bench_city_hash64_bitmain.py --json     # machine-readable
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dcent_toolbox.bmu.parser import city_hash64, city_hash64_bitmain  # noqa: E402

# Deterministic byte inputs: a fixed ASCII pattern truncated/extended to each
# boundary length. Same characters the RE corpus used (identity-shaped, not
# random binary).
_BASE = (
    b"AMLCtrl_BHB68603_IMMERSION_V1_xxxx"
    b"BitmainFileParserDeviceHash"
    b"MinerTypeIdentityBoundaryExtension"
)  # 97 B, long enough for every truncation below

CASES: list[tuple[str, bytes]] = [
    ("len16_min_mix", _BASE[:16]),
    ("len17_17to32_branch", _BASE[:17]),
    ("len32_last_identity", _BASE[:32]),
    ("len33_first_divergence", _BASE[:33]),
    ("len64_33to64_branch", _BASE[:64]),
    ("len65_over64_loop", _BASE[:65]),
    ("len128_over64_two_blocks", (_BASE * 2)[:128]),
    ("identity_s19_pro", b"Antminer S19 Pro"),
    ("identity_amlctrl_immersion", b"AMLCtrl_BHB68603_IMMERSION_V1_xxxx"),
]

# Iteration counts sized so one timed rep is ~50-200 ms on the 2026-10
# production host (2.0 GHz Xeon E5-2640 v2); slow branches get fewer iters.
ITERS = {
    "len16_min_mix": 200_000,
    "len17_17to32_branch": 200_000,
    "len32_last_identity": 200_000,
    "len33_first_divergence": 100_000,
    "len64_33to64_branch": 100_000,
    "len65_over64_loop": 50_000,
    "len128_over64_two_blocks": 20_000,
    "identity_s19_pro": 200_000,
    "identity_amlctrl_immersion": 100_000,
}

REPS = 7


def bench_case(name: str, data: bytes) -> dict[str, object]:
    iters = ITERS[name]
    # Warmup (bytecode/alloc paths).
    for _ in range(min(1000, iters)):
        city_hash64_bitmain(data)
    samples: list[float] = []
    for _ in range(REPS):
        t0 = time.perf_counter()
        sink = 0
        for _ in range(iters):
            sink ^= city_hash64_bitmain(data)
        samples.append((time.perf_counter() - t0) * 1e9 / iters)
        assert isinstance(sink, int) and 0 <= sink < 2**64
    median = statistics.median(samples)
    stdev = statistics.stdev(samples)
    # Identity contract: <=32 B must equal stock CityHash64; >32 B must
    # diverge (oracle-verified family property, tests/test_bmu_bitmain_hash.py).
    if len(data) <= 32:
        assert city_hash64_bitmain(data) == city_hash64(data), (
            f"{name}: identity path broken at {len(data)} B"
        )
    else:
        assert city_hash64_bitmain(data) != city_hash64(data), (
            f"{name}: divergence path collapsed at {len(data)} B"
        )
    return {
        "case": name,
        "len": len(data),
        "median_ns": round(median, 1),
        "stdev_ns": round(stdev, 1),
        "iters": iters,
        "reps": REPS,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON rows")
    args = parser.parse_args()

    rows = [bench_case(name, data) for name, data in CASES]
    if args.json:
        json.dump(rows, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print("city_hash64_bitmain — desk code-path microbenchmark (Python)")
        print(f"host timing: median of {REPS} reps, ns/call")
        print()
        print("| case | len B | median ns/call | stdev |")
        print("|---|---|---|---|")
        for row in rows:
            print(
                f"| {row['case']} | {row['len']} | {row['median_ns']} | {row['stdev_ns']} |"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
