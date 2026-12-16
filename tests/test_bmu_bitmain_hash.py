# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the Bitmain FileParser device hash (``city_hash64_bitmain``).

2026-10-12 ghidra-quad lane. The stock FileParser hash routine (sub_12180
family) is a modified CityHash64: identical to stock for inputs <= 32 bytes,
structurally different for >= 33 bytes (33-64: two chained rounds of the
17-32 mixer, R1 with ``a = Fetch64(s) * k2``; >64: seed-81 constant init,
one extra last-64-byte pass with ``mul2 = k1 + ((2z) & 0x1fe)``, k0 in the
final shiftmix multiply). Reversed from the ARM disassembly of the held
binaries; every vector below was harvested by EXECUTING the device oracle
under ``qemu-arm`` (clean-room: the oracle fixtures ran, only numbers were
recorded).

Oracle provenance:

- **P4** — S21 XP Hyd minerfs FileParser, ``fp_p4_minerfs.bin``
  (sha256 ``23dc7156908cf34d6c76a2f3b9c776b98d7fd2995ef886bc3092cbf8698df114``),
  run with the held device sysroot; prints ``miner_type_hash`` + rc=30
  gate discrimination.
- **P5** — U3S19XP+H boot-cpio FileParser, ``fp_p5_bootcpio.bin``
  (sha256 ``51d0bf0574c84c430bef59df64218cb50fa633d34ffccbd62d02a7e7c453cf7a``,
  CV 2022-12 build) — the same values, re-confirming the family is
  uniform across generations.

Vector-generation and the wider randomized verification (boundary probes
7/7; P4 61/62 — the single miss is the device's own 256 B argv limit
rc=3, not a hash disagreement; P5 29/29) are documented in the E15
security doc §5/§6.3 (2026-10-12 ghidra-quad addendum).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.bmu.identity import (
    RESOLVED_MINER_TYPE_IDENTITIES,
    verify_identity,
)
from dcent_toolbox.bmu.parser import city_hash64, city_hash64_bitmain

# (input, device hash) — P4 oracle-derived (see module docstring).
P4_VECTORS = [
    # <= 32 B boundary controls (device == stock CityHash64)
    ("AMLCtrl_BHB68603_IMMERSION_V1", 0x0CB039A5DC06BFEB),  # len=29
    ("AMLCtrl_BHB68603_IMMERSION_V10", 0xF25A9D0C5D6AD156),  # len=30
    ("zynq7007_NBS1902", 0xF7B866DD118C65BD),  # len=16 — a table row
    # 33-64 branch (two-round mixer)
    ("AMLCtrl_BHB68603_IMMERSION_V1_xxxx", 0x3FEAFE3271EC3F0F),  # len=34
    ("Antminer S21 Immersion Cooling 2024", 0x81A5F3D56F35B7D6),  # len=38
    ("AMLCtrl_A3HB7060X_PROTOTYPE_QUAL_SAMPLES", 0x6A9063FF239044FE),  # len=40
    ("zynq7007_HHB70XXX-long-form-identity-test", 0xF9D2EF90A5F4325F),  # len=41
    ("CVCtrl_HHB68XXX immersion cooling longform", 0xDB3F7C6375618F91),  # len=42
    ("AMLCtrl_BHB68603_IMMERSION_V1_202408061155", 0xE97E7E52A5DED0B5),  # len=42
    ("zynq7007_HHB70XXX-even-longer-identity-form-with-padding-1234", 0x155107B500328AB6),  # len=61
    # > 64 branch (seed-81 init + k0 final)
    ("AMLCtrl_BHB68603_IMMERSION_V1_" + "x" * 36, 0x1498AAA7E8BA71AD),  # len=66
    ("Antminer S21 Immersion Cooling Version 2024-08-06 release build 4321", 0x156BDE3B9B5449D9),  # len=68
    ("CVCtrl_HHB68XXX" + "-" * 50 + "tail", 0x35DA0BA0630F28FD),  # len=69
    ("AMLCtrl_" + "A3HB7070" * 8, 0x0FAF95EB941D702B),  # len=72
    ("AMLCtrl_BHB56XXX" + "x" * 64, 0x443C0640B6A59F78),  # len=81
    ("zynq7007_NBS1902" + "0123456789" * 7, 0x9571C129CB224BDA),  # len=87
    ("IMMCtrl_" + "BIB686" * 16 + "_END", 0x668B6BE837B3EA0E),  # len=108
    ("AMLCtrl_BHB68" + "9" * 100 + "_IMM", 0x4EE9113108076F75),  # len=117
    ("XILCtrl_" + "abcdefgh" * 24, 0x897F685117956885),  # len=200
]

# Same inputs through the P5 (CV 2022-12) oracle — identical values,
# family uniformity evidence.
P5_VECTORS = [
    ("AMLCtrl_BHB68603_IMMERSION_V1", 0x0CB039A5DC06BFEB),
    ("AMLCtrl_BHB68603_IMMERSION_V10", 0xF25A9D0C5D6AD156),
    ("zynq7007_HHB70XXX-long-form-identity-test", 0xF9D2EF90A5F4325F),
    ("CVCtrl_HHB68XXX immersion cooling longform", 0xDB3F7C6375618F91),
    ("Antminer S21 Immersion Cooling 2024", 0x81A5F3D56F35B7D6),
    ("AMLCtrl_A3HB7060X_PROTOTYPE_QUAL_SAMPLES", 0x6A9063FF239044FE),
    ("AMLCtrl_BHB68603_IMMERSION_V1_202408061155", 0xE97E7E52A5DED0B5),
    ("zynq7007_HHB70XXX-even-longer-identity-form-with-padding-1234", 0x155107B500328AB6),
]


@pytest.mark.parametrize(("text", "expected"), P4_VECTORS)
def test_p4_oracle_vectors(text: str, expected: int) -> None:
    assert city_hash64_bitmain(text.encode("utf-8")) == expected


@pytest.mark.parametrize(("text", "expected"), P5_VECTORS)
def test_p5_oracle_vectors(text: str, expected: int) -> None:
    assert city_hash64_bitmain(text.encode("utf-8")) == expected


@pytest.mark.parametrize(
    ("text", "expected"), [v for v in P4_VECTORS if len(v[0]) <= 32]
)
def test_stock_agreement_short_inputs(text: str, expected: int) -> None:
    """For <= 32 B the device hash equals stock CityHash64 exactly."""
    assert city_hash64(text.encode("utf-8")) == expected


@pytest.mark.parametrize(
    ("text", "expected"), [v for v in P4_VECTORS if len(v[0]) > 32]
)
def test_stock_divergence_long_inputs(text: str, expected: int) -> None:
    """For >= 33 B the stock library hash is wrong for the device gate.

    The device value (``expected``, oracle-derived) must NOT be
    reproducible with stock CityHash64 — this pins the reason
    ``city_hash64_bitmain`` exists.
    """
    assert city_hash64(text.encode("utf-8")) != expected


def test_identity_table_rows_agree_with_device_hash() -> None:
    """Every resolved table row re-verifies through the device hash.

    All resolved identities are <= 18 bytes, so this exercises the
    <= 32 B agreement path of the naming law on real table data.
    """
    for row in RESOLVED_MINER_TYPE_IDENTITIES:
        assert verify_identity(row.identity, row.miner_type_hash), (
            f"table row {row.identity!r} failed device-hash verification"
        )


def test_boundary_exact_32_vs_33() -> None:
    """The divergence boundary is exactly 32/33 bytes (oracle-measured).

    Self-consistency form: a 32-byte input hashes identically under
    both implementations; mutating it to 33 bytes keeps the stock hash
    computable but the device hash must move off the stock value.
    """
    base32 = b"AMLCtrl_BHB68603_IMMERSION_V1xxx"  # exactly 32
    assert len(base32) == 32
    assert city_hash64_bitmain(base32) == city_hash64(base32)
    ext33 = base32 + b"x"
    assert len(ext33) == 33
    # 33 B is in the two-round-mixer branch: both must differ from the
    # 32 B device hash, and the stock hash of the 33 B input is not the
    # device value (pinned by the P4 oracle boundary probes).
    assert city_hash64_bitmain(ext33) != city_hash64_bitmain(base32)
    assert city_hash64_bitmain(ext33) != city_hash64(ext33)
