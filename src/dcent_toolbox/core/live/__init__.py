# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Live-hardware-as-a-debugger engine.

Three SSH-driven engines that turn a running miner into a debug surface:

  - ``devmem``       — peek + poke memory-mapped regions via BusyBox `devmem`
  - ``probe_chain``  — send GetAddress to a hash chain UART, decode response
  - ``fpga_regdump`` — bitstream-aware FPGA register dump (stock/braiins/dcent)

All public engines are READ-only on the target by default. The
:func:`devmem.poke` write path is gated by an explicit
``--yes-i-know-what-im-doing`` CLI flag AND a hardcoded blocklist of
known-fatal physical addresses. See
for the load-bearing
contract.
"""

from __future__ import annotations

from dcent_toolbox.core.live import devmem, fpga_regdump, probe_chain

__all__ = ["devmem", "fpga_regdump", "probe_chain"]
