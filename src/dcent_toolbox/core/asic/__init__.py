# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Core engines for `dcent asic` parent command.

Folds 4 standalone hardware-RE tools under `tools/` into reusable
Python engines invokable from both the CLI surface and downstream
callers (TUI wizards, fleet workflows, tests):

- `init_gen` — wraps `tools/init_sequence_generator.py` to emit cold-
  boot ASIC init sequences as hex / annotated / python output.
- `i2c_scan` — orchestrates `i2cdetect` over SSH against a live miner
  and decodes the resulting bus matrix using the canonical
  Antminer/Bitmain I²C device map.
- `fpga_regs` — wraps `tools/fpga_register_scanner.py` decode tables;
  the engine pulls FPGA register values from a live miner via
  `devmem` over SSH and decodes them locally.
- `pic_analyze` — wraps `tools/pic_protocol_analyzer.py` static
  reference plus live PIC i2c log capture via SSH.

All target-contacting paths are READ-only.
"""

from __future__ import annotations

__all__ = [
    "init_gen",
    "i2c_scan",
    "fpga_regs",
    "pic_analyze",
]
