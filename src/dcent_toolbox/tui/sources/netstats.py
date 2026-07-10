# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Public Bitcoin network stats client (mempool.space + CoinGecko).

Pulls three values, all TTL-cached so HTTP errors don't blank the panel:

* ``block_height`` — current tip from ``mempool.space/api/blocks/tip/height``
* ``btc_price_usd`` — spot from CoinGecko ``simple/price?ids=bitcoin``
* ``difficulty`` — current network difficulty from
  ``mempool.space/api/difficulty-adjustment`` (``currentDifficulty``)

The values are used to render the STATS panel and to compute a rough
"Revenue $/day" figure from the live fleet hashrate.

Design notes:

* Reuses ``httpx.AsyncClient`` so no new top-level dep is added.
* Each value has its own ``last_updated`` timestamp so a stale field can
  show a small badge in the UI later if needed.
* :class:`NetworkStatsClient.refresh` fetches all three concurrently
  with per-request timeouts; failures fall back to the previously
  cached value (or ``None`` on first failure).
* :class:`NetworkStatsClient.revenue_per_day_usd` does the standard
  Bitcoin economic math:

      reward_per_day_btc = (fleet_hashrate / network_hashrate) * 144 * subsidy
      network_hashrate   = difficulty * 2^32 / 600 (hashes per second)

  with a default ``subsidy_btc`` of 3.125 (post-2024 halving).

Nothing in this module is opinionated about the asyncio loop; the live
data source schedules ``refresh()`` from its own background task.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

import httpx


MEMPOOL_BLOCK_HEIGHT_URL = "https://mempool.space/api/blocks/tip/height"
MEMPOOL_DIFFICULTY_URL = "https://mempool.space/api/difficulty-adjustment"
COINGECKO_PRICE_URL = (
    "https://api.coingecko.com/api/v3/simple/price"
    "?ids=bitcoin&vs_currencies=usd"
)

# Post-2024-halving block subsidy. Updated manually at the next halving;
# revenue math will drift downward by 50% if we forget — that's preferable
# to lying about live values pulled off the network.
DEFAULT_BLOCK_SUBSIDY_BTC = 3.125

# Blocks per day at the 10-min target.
BLOCKS_PER_DAY = 144

# Used to convert difficulty to network hashes/sec.
DIFFICULTY_NORMALIZER = (2**32) / 600.0


@dataclass
class NetworkStats:
    """In-memory snapshot of the public-network state."""

    block_height: Optional[int] = None
    btc_price_usd: Optional[float] = None
    difficulty: Optional[float] = None

    block_height_updated: float = 0.0
    btc_price_updated: float = 0.0
    difficulty_updated: float = 0.0

    last_error: str = ""


class NetworkStatsClient:
    """Async TTL-cached client for mempool.space + CoinGecko.

    Tests inject a mock ``httpx.AsyncClient`` via the ``client`` arg.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        request_timeout: float = 8.0,
        subsidy_btc: float = DEFAULT_BLOCK_SUBSIDY_BTC,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self.request_timeout = request_timeout
        self.subsidy_btc = subsidy_btc
        self._client: httpx.AsyncClient | None = client
        self._owns_client = client is None
        self.stats = NetworkStats()
        self._lock = asyncio.Lock()

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.request_timeout)
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            try:
                await self._client.aclose()
            except Exception:  # noqa: BLE001
                pass
            self._client = None

    # ------------------------------------------------------------------
    # Individual fetchers — each refreshes its own TTL field. Failures
    # leave the previous value in place and bump ``last_error``.
    # ------------------------------------------------------------------

    async def fetch_block_height(self) -> Optional[int]:
        client = await self._ensure_client()
        try:
            resp = await client.get(MEMPOOL_BLOCK_HEIGHT_URL)
            resp.raise_for_status()
            value = int(resp.text.strip())
            self.stats.block_height = value
            self.stats.block_height_updated = time.time()
            return value
        except Exception as exc:  # noqa: BLE001
            self.stats.last_error = f"block_height: {exc}"
            return self.stats.block_height

    async def fetch_btc_price(self) -> Optional[float]:
        client = await self._ensure_client()
        try:
            resp = await client.get(COINGECKO_PRICE_URL)
            resp.raise_for_status()
            payload = resp.json()
            value = float(payload["bitcoin"]["usd"])
            self.stats.btc_price_usd = value
            self.stats.btc_price_updated = time.time()
            return value
        except Exception as exc:  # noqa: BLE001
            self.stats.last_error = f"btc_price: {exc}"
            return self.stats.btc_price_usd

    async def fetch_difficulty(self) -> Optional[float]:
        client = await self._ensure_client()
        try:
            resp = await client.get(MEMPOOL_DIFFICULTY_URL)
            resp.raise_for_status()
            payload = resp.json()
            # mempool.space returns various keys depending on version;
            # ``currentDifficulty`` is the canonical one. Use explicit
            # None-check so difficulty=0 (test stub / reset edge case)
            # doesn't fall through to the secondary key.
            raw = payload.get("currentDifficulty")
            raw = raw if raw is not None else payload.get("difficulty")
            value = float(raw)
            self.stats.difficulty = value
            self.stats.difficulty_updated = time.time()
            return value
        except Exception as exc:  # noqa: BLE001
            self.stats.last_error = f"difficulty: {exc}"
            return self.stats.difficulty

    # ------------------------------------------------------------------
    # Combined refresh
    # ------------------------------------------------------------------

    async def refresh(self) -> NetworkStats:
        """Refresh any field whose TTL has expired.

        Concurrent calls are serialized by an asyncio lock so we don't
        triple-hit upstream APIs when the live data source kicks off
        multiple polling tasks at the same time.
        """
        async with self._lock:
            now = time.time()
            tasks = []
            if now - self.stats.block_height_updated > self.ttl_seconds:
                tasks.append(self.fetch_block_height())
            if now - self.stats.btc_price_updated > self.ttl_seconds:
                tasks.append(self.fetch_btc_price())
            if now - self.stats.difficulty_updated > self.ttl_seconds:
                tasks.append(self.fetch_difficulty())
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
        return self.stats

    # ------------------------------------------------------------------
    # Derived values
    # ------------------------------------------------------------------

    def revenue_per_day_usd(self, fleet_hashrate_ths: float) -> Optional[float]:
        """Rough USD/day reward for a given fleet TH/s.

        Returns ``None`` when any input is missing — the panel renders
        the dash placeholder in that case.
        """
        if fleet_hashrate_ths <= 0:
            return 0.0
        if self.stats.difficulty is None or self.stats.btc_price_usd is None:
            return None
        try:
            network_hps = self.stats.difficulty * DIFFICULTY_NORMALIZER
            fleet_hps = fleet_hashrate_ths * 1e12
            if network_hps <= 0:
                return None
            share = fleet_hps / network_hps
            btc_per_day = share * BLOCKS_PER_DAY * self.subsidy_btc
            return btc_per_day * self.stats.btc_price_usd
        except Exception:  # noqa: BLE001
            return None


__all__ = [
    "NetworkStats",
    "NetworkStatsClient",
    "MEMPOOL_BLOCK_HEIGHT_URL",
    "MEMPOOL_DIFFICULTY_URL",
    "COINGECKO_PRICE_URL",
    "DEFAULT_BLOCK_SUBSIDY_BTC",
]
