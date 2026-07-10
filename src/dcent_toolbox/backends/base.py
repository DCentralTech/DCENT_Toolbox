# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Backend protocol — structural typing for miner backends."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from dcent_toolbox.core.miner import Miner, MinerStatus, PoolConfig


def _num(d: dict, key: str, default: float = 0.0) -> float:
    """Defensive float coercion (A2a-4): a malformed CGMiner SUMMARY/DEVS field
    degrades to ``default`` instead of raising. Mirrors avalon/whatsminer guards."""
    try:
        return float(d.get(key, default))
    except (TypeError, ValueError):
        return float(default)


def _int(d: dict, key: str, default: int = 0) -> int:
    """Defensive int coercion (A2a-4) — tolerates float-shaped strings."""
    try:
        return int(float(d.get(key, default)))
    except (TypeError, ValueError):
        return int(default)


@runtime_checkable
class MinerBackend(Protocol):
    """Protocol that all miner backends implement.

    Backends are selected automatically based on detected firmware type.
    Not all methods need to be implemented — backends should raise
    NotImplementedError for unsupported operations.
    """

    async def get_info(self, miner: Miner) -> Miner:
        """Populate miner info (model, version, hostname, etc.)."""
        ...

    async def get_status(self, miner: Miner) -> MinerStatus:
        """Get live mining status (hashrate, temps, fans, power)."""
        ...

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        """Read current pool configuration."""
        ...

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        """Set pool configuration."""
        ...

    async def reboot(self, miner: Miner) -> bool:
        """Reboot the miner."""
        ...

    async def get_logs(self, miner: Miner) -> str:
        """Get miner logs."""
        ...

    async def get_config(self, miner: Miner, key: str) -> str | None:
        """Read a config value."""
        ...

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        """Set a config value."""
        ...
