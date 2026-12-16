# SPDX-License-Identifier: GPL-3.0-only
"""Factory policy checked against an independently authenticated native SD release."""
from __future__ import annotations

import re


def a7_generation(version: str) -> bool:
    return re.fullmatch(r"0\.11\.0(?:-rc\.[1-9][0-9]*)?", version) is not None


def check_native_reset_pair(version: str, manifest_profile: str, startup: bytes | None, reset: bytes | None) -> None:
    """Bind native first-boot eligibility to the verified release and identical factory/reset bytes."""
    a7 = a7_generation(version)
    if a7 != (manifest_profile == "dcentos-runtime-image/v2"):
        raise ValueError("Native signed profile differs from release generation")
    if a7 and (not startup or startup != reset):
        raise ValueError("A7 factory and reset settings must be identical")


def check_mining_default(config: dict, version: str) -> bool:
    enabled = a7_generation(version)
    mining = config.get("mining")
    if not isinstance(mining, dict) or mining.get("enabled") is not enabled:
        raise ValueError("Signed mining default differs from release generation")
    if enabled:
        pool = config.get("pool")
        if (not isinstance(pool, dict) or pool.get("url") != "" or pool.get("worker") != ""
                or any(key in pool for key in ("sv2_url", "failover1", "failover2"))):
            raise ValueError("A7 signed default requires a blank primary and no other pool route")
    return enabled
