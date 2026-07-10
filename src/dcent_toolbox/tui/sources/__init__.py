# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Live TUI data sources.

The TUI ships with two implementations of the
:class:`dcent_toolbox.tui.data.MinerDataSource` Protocol:

* :class:`dcent_toolbox.tui.data.MockDataSource` — keygen demo data (no
  network contact). Used for ``dcent tui --mock`` and tests.
* :class:`dcent_toolbox.tui.sources.live.LiveMinerDataSource` — drives
  the panels from the real toolbox internals: ``core.scanner``,
  ``core.detector``, the ``backends.*`` registry and (optionally) public
  network-stats feeds (mempool.space block height + difficulty,
  CoinGecko BTC/USD price).

Public helpers (``netstats.NetworkStatsClient`` etc.) live alongside so
tests can swap them out without monkey-patching ``httpx``.
"""

from __future__ import annotations

from .live import LiveMinerDataSource
from .netstats import NetworkStatsClient, NetworkStats

__all__ = [
    "LiveMinerDataSource",
    "NetworkStatsClient",
    "NetworkStats",
]
