# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Hashprice client — public Hashrate Index endpoint + CoinGecko fallback.

"Hashprice" is the daily USD revenue a unit of hashrate earns. Quoted in
USD per TH/s per day. The autopilot multiplies a profile's
``hashrate_ths`` × ``hashprice`` to estimate daily revenue.

Primary source:
    Luxor's Hashrate Index publishes a read-only public hashprice ticker.
    Documented endpoint shape (subject to upstream change):
        GET https://data.hashrateindex.com/v1/hashprice
    We accept either ``{"hashprice_usd_per_th_per_day": <float>}`` or
    ``{"data": {"hashprice_btc_per_ph_per_day": ..., "hashprice_usd_per_th_per_day": ...}}``.

Fallback:
    If the primary endpoint returns non-200, malformed JSON, or
    network-times-out, we compute a hashprice estimate from public
    primitives:
        - mempool.space network difficulty (no key required)
        - mempool.space block-reward (subsidy + fees, last block)
        - CoinGecko BTC spot price (no key required)
    Formula::
        hashprice = (block_reward_btc * blocks_per_day) / network_hashrate_phs
                  * btc_usd_price / 1000.0  # PH → TH

The fallback path is conservative and labelled in the snapshot so the
autopilot can flag the run as ``hashprice_source=fallback`` in the
decision log.

Network calls go through ``httpx.AsyncClient`` (already in core deps).
All HTTP errors are caught and either retried or routed to the
fallback; the engine never crashes on a hashprice failure.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import math
import os
import time
from dataclasses import dataclass, field
from typing import Optional

try:  # httpx is a core dep already
    import httpx
except ImportError:  # pragma: no cover - httpx is in core deps
    httpx = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Endpoints (all public, no auth)
# ---------------------------------------------------------------------------

HASHRATE_INDEX_URL = os.getenv(
    "DCENT_HASHPRICE_URL", "https://data.hashrateindex.com/v1/hashprice"
)
COINGECKO_BTC_USD_URL = (
    "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=usd"
)
# The mining/hashrate endpoint exposes absolute currentHashrate +
# currentDifficulty (the difficulty-adjustment endpoint only exposes
# *relative* change — not usable for an absolute hashprice estimate).
MEMPOOL_HASHRATE_URL = "https://mempool.space/api/v1/mining/hashrate/3d"
MEMPOOL_DIFFICULTY_URL = "https://mempool.space/api/v1/difficulty-adjustment"
MEMPOOL_TIP_HEIGHT_URL = "https://mempool.space/api/blocks/tip/height"
MEMPOOL_BLOCK_BY_HEIGHT_URL = "https://mempool.space/api/v1/blocks/{height}"

DEFAULT_TIMEOUT_S: float = 8.0

BLOCKS_PER_DAY: int = 144  # 24 hours * 6 blocks/hour
SATS_PER_BTC: int = 100_000_000

SOURCE_HASHRATE_INDEX = "hashrate_index"
SOURCE_FALLBACK_COINGECKO = "fallback_coingecko_difficulty"
SOURCE_STALE_CACHE = "stale_cache"


@dataclass
class HashpriceSnapshot:
    """One hashprice observation.

    Fields:
        usd_per_th_per_day: daily USD revenue per TH/s of hashrate.
        source: where the number came from (one of the ``SOURCE_*``
            constants). The engine logs this so operators can tell
            primary-vs-fallback in the decision log.
        btc_usd: BTC spot price in USD when known (None on stale cache).
        network_hashrate_phs: estimated network hashrate in PH/s when
            known.
        retrieved_at: UNIX seconds when fetched.
        error: best-effort explanation when ``source == SOURCE_STALE_CACHE``.
    """

    usd_per_th_per_day: float
    source: str
    btc_usd: Optional[float] = None
    network_hashrate_phs: Optional[float] = None
    retrieved_at: float = field(default_factory=time.time)
    error: Optional[str] = None


class HashpriceClient:
    """Async hashprice fetcher with primary + fallback path.

    Thread-safety: instances are NOT safe to share between asyncio
    tasks; each call opens a fresh ``httpx.AsyncClient``. The engine
    constructs one client per loop tick.
    """

    def __init__(
        self,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        cached: Optional[HashpriceSnapshot] = None,
        http_client_factory=None,
    ) -> None:
        self.timeout_s = timeout_s
        self._cached = cached
        # Test seam: allow tests to swap in a mock httpx client.
        self._client_factory = http_client_factory

    # -----------------------------------------------------------------
    # Public entrypoint
    # -----------------------------------------------------------------

    async def fetch(self) -> HashpriceSnapshot:
        """Fetch one hashprice observation; never raises.

        Tries Hashrate Index → CoinGecko/mempool fallback → cached
        previous value (with ``source=stale_cache``). If everything
        fails AND there's no cache, returns a snapshot with
        ``usd_per_th_per_day=0.0`` and an error string so the engine
        can warn but still emit a decision row.
        """
        if httpx is None:
            return self._stale_or_zero("httpx not installed")

        try:
            snap = await self._fetch_primary()
            if snap is not None:
                self._cached = snap
                return snap
        except Exception:
            pass

        try:
            snap = await self._fetch_fallback()
            if snap is not None:
                self._cached = snap
                return snap
        except Exception:
            pass

        return self._stale_or_zero("primary + fallback both failed")

    # -----------------------------------------------------------------
    # internals
    # -----------------------------------------------------------------

    def _client(self):
        if self._client_factory is not None:
            return self._client_factory()
        return httpx.AsyncClient(timeout=self.timeout_s)

    async def _fetch_primary(self) -> Optional[HashpriceSnapshot]:
        async with self._client() as client:
            resp = await client.get(HASHRATE_INDEX_URL)
            if resp.status_code != 200:
                return None
            try:
                payload = resp.json()
            except Exception:
                return None
            usd = self._extract_usd(payload)
            if usd is None or usd <= 0:
                return None
            return HashpriceSnapshot(
                usd_per_th_per_day=float(usd),
                source=SOURCE_HASHRATE_INDEX,
            )

    @staticmethod
    def _extract_usd(payload: object) -> Optional[float]:
        if not isinstance(payload, dict):
            return None
        # Try a small list of common shapes (Luxor changes this over time).
        for key in ("hashprice_usd_per_th_per_day", "usd_per_th_per_day", "hashprice"):
            val = payload.get(key)
            if isinstance(val, (int, float)) and val > 0:
                return float(val)
        data = payload.get("data")
        if isinstance(data, dict):
            for key in (
                "hashprice_usd_per_th_per_day",
                "usd_per_th_per_day",
                "hashprice",
            ):
                val = data.get(key)
                if isinstance(val, (int, float)) and val > 0:
                    return float(val)
        return None

    async def _fetch_fallback(self) -> Optional[HashpriceSnapshot]:
        async with self._client() as client:
            # BTC price.
            r = await client.get(COINGECKO_BTC_USD_URL)
            if r.status_code != 200:
                return None
            try:
                btc_usd = float(r.json()["bitcoin"]["usd"])
            except Exception:
                return None
            if btc_usd <= 0:
                return None

            # Network hashrate. Primary: mining/hashrate endpoint exposes
            # currentHashrate (H/s) AND currentDifficulty directly.
            # Secondary: difficulty-adjustment if it ever carries an
            # absolute 'difficulty' (it usually doesn't — relative only).
            network_hashrate_hs = await self._fetch_network_hashrate_hs(client)
            if network_hashrate_hs is None or network_hashrate_hs <= 0:
                return None
            network_hashrate_phs = network_hashrate_hs / 1e15

            # Most-recent block reward in BTC (subsidy + fees).
            block_reward_btc = await self._fetch_last_block_reward_btc(client)
            if block_reward_btc is None or block_reward_btc <= 0:
                # Conservative fallback: assume subsidy only (3.125 BTC
                # post-2024 halving, 6.25 BTC pre-2024). We pick 3.125
                # — the engine logs the source so operators can spot it.
                block_reward_btc = 3.125

            # Hashprice (USD/TH/day):
            #   daily_btc_per_phs = block_reward_btc * BLOCKS_PER_DAY / network_hashrate_phs
            #   daily_btc_per_ths = daily_btc_per_phs / 1000
            #   hashprice_usd = daily_btc_per_ths * btc_usd
            if network_hashrate_phs <= 0:
                return None
            daily_btc_per_phs = block_reward_btc * BLOCKS_PER_DAY / network_hashrate_phs
            daily_btc_per_ths = daily_btc_per_phs / 1000.0
            usd_per_th_per_day = daily_btc_per_ths * btc_usd
            if usd_per_th_per_day <= 0 or math.isnan(usd_per_th_per_day):
                return None
            return HashpriceSnapshot(
                usd_per_th_per_day=usd_per_th_per_day,
                source=SOURCE_FALLBACK_COINGECKO,
                btc_usd=btc_usd,
                network_hashrate_phs=network_hashrate_phs,
            )

    async def _fetch_network_hashrate_hs(self, client) -> Optional[float]:
        """Network hashrate in H/s, via mempool mining/hashrate endpoint.

        Returns None on any failure. Accepts either an explicit
        ``currentHashrate`` (H/s) or computes it from
        ``currentDifficulty`` (``difficulty * 2^32 / 600``).
        """
        try:
            r = await client.get(MEMPOOL_HASHRATE_URL)
            if r.status_code != 200:
                return None
            payload = r.json()
            if not isinstance(payload, dict):
                return None
            hashrate = payload.get("currentHashrate")
            if isinstance(hashrate, (int, float)) and hashrate > 0:
                return float(hashrate)
            difficulty = payload.get("currentDifficulty")
            if isinstance(difficulty, (int, float)) and difficulty > 0:
                return float(difficulty) * (2 ** 32) / 600.0
        except Exception:
            return None
        # Last-resort: difficulty-adjustment (relative-only, usually no
        # absolute 'difficulty', but defend in case the API adds it).
        try:
            r = await client.get(MEMPOOL_DIFFICULTY_URL)
            if r.status_code != 200:
                return None
            payload = r.json()
            difficulty = payload.get("difficulty") if isinstance(payload, dict) else None
            if isinstance(difficulty, (int, float)) and difficulty > 0:
                return float(difficulty) * (2 ** 32) / 600.0
        except Exception:
            return None
        return None

    async def _fetch_last_block_reward_btc(self, client) -> Optional[float]:
        try:
            r = await client.get(MEMPOOL_TIP_HEIGHT_URL)
            if r.status_code != 200:
                return None
            height = int(r.text.strip())
            r = await client.get(MEMPOOL_BLOCK_BY_HEIGHT_URL.format(height=height))
            if r.status_code != 200:
                return None
            payload = r.json()
            # Mempool block endpoints return a list of one when the path
            # is /api/v1/blocks/{height} — defend against both shapes.
            block = payload[0] if isinstance(payload, list) and payload else payload
            if not isinstance(block, dict):
                return None
            extras = block.get("extras", {}) if isinstance(block.get("extras"), dict) else {}
            reward_sats = extras.get("reward")
            if reward_sats is None:
                # Some responses split subsidy + fees:
                subsidy = extras.get("subsidy") or 0
                fees = extras.get("totalFees") or extras.get("fees") or 0
                reward_sats = (subsidy or 0) + (fees or 0)
            if not reward_sats:
                return None
            return float(reward_sats) / SATS_PER_BTC
        except Exception:
            return None

    def _stale_or_zero(self, reason: str) -> HashpriceSnapshot:
        if self._cached is not None:
            return HashpriceSnapshot(
                usd_per_th_per_day=self._cached.usd_per_th_per_day,
                source=SOURCE_STALE_CACHE,
                btc_usd=self._cached.btc_usd,
                network_hashrate_phs=self._cached.network_hashrate_phs,
                error=reason,
            )
        return HashpriceSnapshot(
            usd_per_th_per_day=0.0,
            source=SOURCE_STALE_CACHE,
            error=reason,
        )
