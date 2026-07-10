# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-firmware configuration migration — carry a miner's config onto DCENT_OS.

The one lifecycle stage that was genuinely absent: ``config_backup`` only wrote
a firmware's own bytes back verbatim, so "I'm switching to DCENT_OS — keep my
pools (and tuning intent)" had no path. This is the pure translator for it.

:func:`migrate_config` takes the *text* of a source firmware's config (stock
Bitmain ``cgminer.conf`` / ``bmminer.conf`` JSON, VNish ``config.json``,
BraiinsOS ``bosminer.toml``, LuxOS groups TOML) and returns a
:class:`MigrationResult` — the pools (the universal, always-worth-carrying part)
plus best-effort tuning intent and honest warnings for anything that could not
be faithfully translated. It reuses the existing BraiinsOS TOML pool parser
(no duplicate format logic) and is 100% pure / fixture-testable — no device
contact. :func:`to_dcentos_config` renders the DCENT_OS-shaped envelope the
install/config flow consumes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import List, Optional

from dcent_toolbox.core.miner import PoolConfig


@dataclass
class MigrationResult:
    """The outcome of translating a source config toward DCENT_OS."""

    pools: List[PoolConfig] = field(default_factory=list)
    tuning: dict = field(default_factory=dict)
    source_format: str = ""       # "json" | "toml" | ""
    source_firmware: str = ""
    warnings: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when at least the pools were migrated (the minimum useful result)."""
        return bool(self.pools)

    def to_dict(self) -> dict:
        return {
            "pools": [p.to_dict() for p in self.pools],
            "tuning": dict(self.tuning),
            "source_format": self.source_format,
            "source_firmware": self.source_firmware,
            "warnings": list(self.warnings),
        }


# ── pool extraction ─────────────────────────────────────────────────────────
_URL_KEYS = ("url", "URL", "Url")
_USER_KEYS = ("user", "User", "worker", "username", "u")
_PASS_KEYS = ("pass", "password", "Pass", "Password", "p")


def _first(d: dict, keys) -> str:
    for k in keys:
        if k in d and d[k] is not None:
            return str(d[k])
    return ""


def _find_pool_lists(node, depth: int = 0) -> list:
    """Yield every list that looks like a pool list, anywhere in a JSON tree.

    Handles the common shapes: top-level ``{"pools": [...]}``,
    ``{"miner": {"pools": [...]}}``, ``{"conf": {"pools": [...]}}``. Bounded
    recursion so a hostile/huge config can't run away.
    """
    found = []
    if depth > 6:
        return found
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() == "pools" and isinstance(value, list):
                found.append(value)
            else:
                found.extend(_find_pool_lists(value, depth + 1))
    elif isinstance(node, list):
        for item in node:
            found.extend(_find_pool_lists(item, depth + 1))
    return found


def _pools_from_json(text: str) -> tuple:
    warnings: List[str] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        return [], [f"config is not valid JSON: {exc}"]
    pools: List[PoolConfig] = []
    seen = set()
    for pool_list in _find_pool_lists(data):
        for entry in pool_list:
            if not isinstance(entry, dict):
                continue
            url = _first(entry, _URL_KEYS).strip()
            if not url:
                continue
            key = (url, _first(entry, _USER_KEYS))
            if key in seen:
                continue
            seen.add(key)
            pools.append(PoolConfig(
                url=url,
                worker=_first(entry, _USER_KEYS).strip(),
                password=_first(entry, _PASS_KEYS),
            ))
    if not pools:
        warnings.append("no pools found in the JSON config")
    return pools, warnings


def _pools_from_toml(text: str) -> tuple:
    # Reuse the BraiinsOS/LuxOS-shaped [[group.pool]] parser — no duplicate
    # format logic. It reads url/user/password out of the TOML pool tables.
    from dcent_toolbox.backends.braiinsos import _read_braiins_pool_config

    pools = _read_braiins_pool_config(text)
    warnings = [] if pools else ["no [[group.pool]] entries found in the TOML config"]
    return pools, warnings


# ── best-effort tuning intent ───────────────────────────────────────────────
_POWER_TARGET_RE = re.compile(r"power_target\s*=\s*(\d+)", re.IGNORECASE)
_FREQ_RE = re.compile(r"\bfrequency\s*=\s*(\d+)", re.IGNORECASE)


def _tuning_from_toml(text: str) -> tuple:
    """Extract the tuning intent BraiinsOS/LuxOS TOML commonly carries."""
    tuning: dict = {}
    warnings: List[str] = []
    m = _POWER_TARGET_RE.search(text)
    if m:
        tuning["power_target_w"] = int(m.group(1))
    f = _FREQ_RE.search(text)
    if f:
        tuning["frequency_mhz"] = int(f.group(1))
    if not tuning:
        warnings.append("no recognizable tuning intent (power_target/frequency) in the config")
    return tuning, warnings


def _detect_format(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        # '[' could be TOML, but a JSON array is rare for miner configs; try JSON.
        try:
            json.loads(text)
            return "json"
        except (json.JSONDecodeError, TypeError):
            return "toml"
    if "[[group" in text or "=" in text:
        return "toml"
    return ""


_FIRMWARE_FORMAT = {
    "stock": "json",
    "stock_bitmain": "json",
    "vnish": "json",
    "braiinsos": "toml",
    "luxos": "toml",
}


def migrate_config(config_text: str, source_firmware: str = "") -> MigrationResult:
    """Translate a source firmware's config text toward DCENT_OS.

    ``source_firmware`` (e.g. "stock" / "vnish" / "braiinsos" / "luxos") selects
    the parser; if omitted, the format is auto-detected from the content. Always
    returns a result — an unparseable config yields empty pools + a warning
    rather than raising.
    """
    fw = (source_firmware or "").strip().lower()
    fmt = _FIRMWARE_FORMAT.get(fw) or _detect_format(config_text)

    warnings: List[str] = []
    tuning: dict = {}
    if fmt == "json":
        pools, w = _pools_from_json(config_text)
        warnings += w
    elif fmt == "toml":
        pools, w = _pools_from_toml(config_text)
        warnings += w
        tuning, tw = _tuning_from_toml(config_text)
        warnings += tw
    else:
        pools = []
        warnings.append("could not determine config format (expected JSON or TOML)")

    if not pools:
        warnings.append("no pools migrated — verify the source config or firmware type")
    return MigrationResult(
        pools=pools, tuning=tuning, source_format=fmt,
        source_firmware=fw, warnings=warnings,
    )


def to_dcentos_config(result: MigrationResult) -> dict:
    """Render the DCENT_OS-shaped config envelope from a migration result."""
    return {
        "schema_version": 1,
        "kind": "dcentos_migrated_config",
        "pools": [
            {"url": p.url, "user": p.worker, "password": p.password}
            for p in result.pools
        ],
        "tuning": dict(result.tuning),
        "provenance": {
            "migrated_from": result.source_firmware or "auto-detected",
            "source_format": result.source_format,
            "warnings": list(result.warnings),
        },
    }


def migrate_config_file(path: str, source_firmware: str = "") -> MigrationResult:
    """Read a config file and migrate it (convenience for the CLI)."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return migrate_config(fh.read(), source_firmware=source_firmware)
