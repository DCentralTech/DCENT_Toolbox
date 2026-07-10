# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""PoolGroup model + serializer.

A ``PoolGroup`` bundles 1..N ``PoolConfig`` rows with an explicit failover
strategy. Operators name groups (``home-public-pool``, ``heater-pps``, …)
and apply them to one or many miners via ``dcent pools group set``.

Strategies:

- ``failover`` — try primary, fall through to backup-1, backup-2.
  Standard Stratum V1 semantics; every backend supports this.
- ``round-robin`` — rotate active pool every N minutes. Currently
  reported as a *declared* strategy: the underlying backend may or may
  not natively implement round-robin (BraiinsOS+ does via
  ``share_per_pool``; stock Bitmain does not). On firmware that lacks
  native support, the serializer falls back to ``failover`` with a
  warning.
- ``quota`` — N% of shares to pool A, M% to pool B. Same caveat as
  round-robin: requires BraiinsOS+ ``quota``-aware pool config; falls
  back with a warning otherwise.

The serializer is **deliberately offline**: it converts a ``PoolGroup``
into a ``list[PoolConfig]`` (priority ordered) that the existing
``backend.set_pools()`` path can consume. Live application is the
caller's responsibility — typically via ``dcent pools group set``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterable

from dcent_toolbox.core.miner import PoolConfig


class PoolGroupStrategy(str, Enum):
    """Pool-group failover / rotation strategy."""

    FAILOVER = "failover"
    ROUND_ROBIN = "round-robin"
    QUOTA = "quota"


@dataclass(frozen=True)
class PoolGroupEntry:
    """One pool inside a ``PoolGroup``.

    The ``priority`` is the canonical Stratum V1 priority (0=primary,
    1=backup-1, 2=backup-2). The ``weight`` field is meaningful only for
    ``quota`` strategy; for ``failover`` / ``round-robin`` it's 0.
    """

    url: str
    worker: str
    password: str = "x"
    priority: int = 0
    weight: int = 0


@dataclass
class PoolGroup:
    """Named pool bundle with a declared failover strategy.

    Operators assign a group to one or many miners; the serializer
    converts it to a priority-ordered pool list any backend can apply.
    """

    name: str
    entries: list[PoolGroupEntry] = field(default_factory=list)
    strategy: PoolGroupStrategy = PoolGroupStrategy.FAILOVER

    def __post_init__(self) -> None:
        # Normalise the strategy if a raw string slipped through (CLI
        # path, JSON load, etc.).
        if isinstance(self.strategy, str):
            try:
                self.strategy = PoolGroupStrategy(self.strategy)
            except ValueError as exc:
                raise ValueError(
                    f"Unknown pool-group strategy: {self.strategy!r}. "
                    f"Valid: {[s.value for s in PoolGroupStrategy]}"
                ) from exc

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "strategy": self.strategy.value,
            "entries": [
                {
                    "url": e.url,
                    "worker": e.worker,
                    "password": e.password,
                    "priority": e.priority,
                    "weight": e.weight,
                }
                for e in self.entries
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> PoolGroup:
        entries = [
            PoolGroupEntry(
                url=e.get("url", ""),
                worker=e.get("worker", ""),
                password=e.get("password", "x") or "x",
                priority=int(e.get("priority", 0)),
                weight=int(e.get("weight", 0)),
            )
            for e in data.get("entries", [])
        ]
        return cls(
            name=data.get("name", ""),
            entries=entries,
            strategy=data.get("strategy", PoolGroupStrategy.FAILOVER.value),
        )


def parse_pool_spec(spec: str) -> list[PoolGroupEntry]:
    """Parse ``"url1|worker1[|pass1],url2|worker2[|pass2],…"`` into entries.

    Each pool descriptor uses ``|`` between fields and ``,`` between
    pools. Password defaults to ``x``. Priority is assigned by position
    (first entry = priority 0, second = 1, …). Whitespace around fields
    is stripped.
    """
    entries: list[PoolGroupEntry] = []
    pieces = [p.strip() for p in spec.split(",") if p.strip()]
    for idx, piece in enumerate(pieces):
        parts = [f.strip() for f in piece.split("|")]
        if len(parts) < 2:
            raise ValueError(
                f"Pool spec entry #{idx + 1} is missing the worker name "
                f"(got {piece!r}; expected 'url|worker[|password]')"
            )
        url, worker = parts[0], parts[1]
        password = parts[2] if len(parts) >= 3 and parts[2] else "x"
        entries.append(
            PoolGroupEntry(
                url=url,
                worker=worker,
                password=password,
                priority=idx,
                weight=0,
            )
        )
    return entries


@dataclass(frozen=True)
class SerializedPoolGroup:
    """Result of converting a ``PoolGroup`` → ``list[PoolConfig]``.

    ``pool_configs`` plugs straight into the existing
    ``backend.set_pools()`` surface. ``warnings`` carries any
    strategy-degradation notes (e.g. "round-robin requested but target
    firmware doesn't support it; degraded to failover").
    """

    pool_configs: list[PoolConfig]
    declared_strategy: PoolGroupStrategy
    applied_strategy: PoolGroupStrategy
    warnings: list[str]


# Firmwares that natively implement round-robin / quota pool rotation.
# Others receive priority-ordered failover with a warning.
_NATIVE_ROTATION_FIRMWARES = frozenset({"braiinsos", "dcentos", "luxos"})


def serialize_for_firmware(
    group: PoolGroup,
    firmware: str | None,
) -> SerializedPoolGroup:
    """Convert a ``PoolGroup`` into ``list[PoolConfig]`` for a backend.

    Always emits priority-ordered pools that work on every firmware. If
    the declared strategy is non-failover and the target firmware
    doesn't support it natively, the applied strategy is downgraded to
    ``failover`` and a warning is recorded.
    """
    warnings: list[str] = []
    if not group.entries:
        return SerializedPoolGroup(
            pool_configs=[],
            declared_strategy=group.strategy,
            applied_strategy=group.strategy,
            warnings=["pool group has no entries"],
        )

    # Sort by priority so the backend sees the operator-intended order.
    sorted_entries = sorted(group.entries, key=lambda e: (e.priority, e.url))

    declared = group.strategy
    applied = declared
    fw_key = (firmware or "").lower()
    if (
        declared in (PoolGroupStrategy.ROUND_ROBIN, PoolGroupStrategy.QUOTA)
        and fw_key not in _NATIVE_ROTATION_FIRMWARES
    ):
        warnings.append(
            f"firmware {firmware or 'unknown'!r} does not natively "
            f"support {declared.value}; degrading to failover. Pools "
            f"will be tried in priority order."
        )
        applied = PoolGroupStrategy.FAILOVER

    pool_configs = [
        PoolConfig(url=e.url, worker=e.worker, password=e.password)
        for e in sorted_entries
    ]
    return SerializedPoolGroup(
        pool_configs=pool_configs,
        declared_strategy=declared,
        applied_strategy=applied,
        warnings=warnings,
    )


def roundtrip_dict(group: PoolGroup) -> PoolGroup:
    """Convenience helper for tests / JSON storage."""
    return PoolGroup.from_dict(group.to_dict())


# ===========================================================================
# Named-group persistence + group-level failover
# ===========================================================================
#
# The model above (PoolGroup + serialize_for_firmware) handles a *single*
# group: a priority-ordered pool list with a degrade-aware strategy. The layer
# below additionally provides:
#
#   1. Persistent NAMED groups — operators ``pools group define`` a group once
#      (saved to ``~/.dcent/pool_groups.json``) and ``pools group apply`` it by
#      name later, instead of re-typing the pool spec every invocation.
#   2. GROUP-LEVEL failover — an ordered stack of named groups with a
#      group priority, plus intra-group failover within each group. Applying
#      that stack materialises a single flat priority-ordered pool list that
#      every backend can consume: group-0's pools first (in their own priority
#      order), then group-1's, etc.
#   3. Per-vendor pool-count caps — most firmwares accept a bounded number of
#      pools (stock Bitmain / WhatsMiner = 3 slots). We map the
#      group+intra-group order onto that cap and report any pools that were
#      dropped because they didn't fit.
#
# This layer is built ON TOP of the existing PoolConfig / PoolGroup model — it
# does not modify ``core/miner.py``.


# Per-firmware maximum pool slots. Most cgminer-family firmwares accept 3
# (primary + 2 failover) in their canonical config. BraiinsOS / DCENT_OS /
# LuxOS accept arbitrarily many (their TOML / group config isn't slot-capped).
# A value of ``None`` means "no fixed cap" — emit every pool.
_FIRMWARE_POOL_CAP: dict[str, int | None] = {
    "stock": 3,
    "stock_whatsminer": 3,
    "stock_canaan": 3,
    "vnish": 3,
    "braiinsos": None,
    "dcentos": None,
    "luxos": None,
    "bitaxe": 3,
}

# Conservative default cap when the firmware is unknown. We pick the smallest
# common slot count (3) so a dry-run/agnostic plan never over-promises pools
# that a stock unit would silently drop.
_DEFAULT_POOL_CAP = 3


def firmware_pool_cap(firmware: str | None) -> int | None:
    """Return the max pool slots a firmware accepts (``None`` = unbounded)."""
    if not firmware:
        return _DEFAULT_POOL_CAP
    key = firmware.lower()
    if key not in _FIRMWARE_POOL_CAP:
        return _DEFAULT_POOL_CAP
    return _FIRMWARE_POOL_CAP[key]


@dataclass
class PoolGroupStack:
    """An ordered stack of named groups with group-level failover semantics.

    ``groups[0]`` is the primary group (its pools are tried first, in their
    own intra-group priority order), ``groups[1]`` is the first backup group,
    and so on. Materialising the stack flattens it into one priority-ordered
    pool list.
    """

    name: str
    groups: list[PoolGroup] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "groups": [g.to_dict() for g in self.groups],
        }

    @classmethod
    def from_dict(cls, data: dict) -> PoolGroupStack:
        return cls(
            name=data.get("name", ""),
            groups=[PoolGroup.from_dict(g) for g in data.get("groups", [])],
        )


@dataclass(frozen=True)
class MaterializedGroup:
    """Result of mapping a group (or stack) onto a vendor's pool slots.

    ``pool_configs`` is the priority-ordered list that plugs straight into
    ``backend.set_pools()``. ``dropped`` carries any pools that exceeded the
    firmware's slot cap (reported honestly rather than silently discarded).
    """

    pool_configs: list[PoolConfig]
    dropped: list[PoolConfig]
    pool_cap: int | None
    warnings: list[str]


def _ordered_entries(group: PoolGroup) -> list[PoolGroupEntry]:
    """Intra-group failover order: by ``priority`` then ``url`` (stable)."""
    return sorted(group.entries, key=lambda e: (e.priority, e.url))


def materialize_group(
    group: PoolGroup,
    firmware: str | None,
) -> MaterializedGroup:
    """Map a single group's intra-group order onto a vendor's pool slots.

    Entries are emitted in priority order; any beyond the firmware's slot
    cap are reported in ``dropped`` with a warning.
    """
    return _materialize_entries(_ordered_entries(group), firmware)


def materialize_stack(
    stack: PoolGroupStack,
    firmware: str | None,
) -> MaterializedGroup:
    """Flatten a group stack into one priority-ordered pool list.

    Group-level failover: group-0's pools (in intra-group priority order)
    come first, then group-1's, etc. The flattened list is then mapped onto
    the firmware's slot cap exactly like a single group.
    """
    flat: list[PoolGroupEntry] = []
    for grp in stack.groups:
        flat.extend(_ordered_entries(grp))
    return _materialize_entries(flat, firmware)


def _materialize_entries(
    ordered: list[PoolGroupEntry],
    firmware: str | None,
) -> MaterializedGroup:
    cap = firmware_pool_cap(firmware)
    configs = [
        PoolConfig(url=e.url, worker=e.worker, password=e.password)
        for e in ordered
    ]
    warnings: list[str] = []
    if not configs:
        warnings.append("no pools to apply (group/stack is empty)")
        return MaterializedGroup(
            pool_configs=[], dropped=[], pool_cap=cap, warnings=warnings,
        )

    if cap is not None and len(configs) > cap:
        kept = configs[:cap]
        dropped = configs[cap:]
        warnings.append(
            f"firmware {firmware or 'unknown'!r} accepts at most {cap} "
            f"pool(s); kept the {cap} highest-priority pool(s) and dropped "
            f"{len(dropped)} lower-priority pool(s)."
        )
        return MaterializedGroup(
            pool_configs=kept, dropped=dropped, pool_cap=cap, warnings=warnings,
        )

    return MaterializedGroup(
        pool_configs=configs, dropped=[], pool_cap=cap, warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Persistent named-group store — ~/.dcent/pool_groups.json
# ---------------------------------------------------------------------------

# Override hook for tests / non-default homes. ``DCENT_POOL_GROUPS_PATH`` wins;
# otherwise we use ``$DCENT_HOME/.dcent/pool_groups.json`` then ``~/.dcent/...``.
_STORE_ENV_PATH = "DCENT_POOL_GROUPS_PATH"
_STORE_ENV_HOME = "DCENT_HOME"
_STORE_SCHEMA_VERSION = 1


def default_store_path() -> Path:
    """Resolve the on-disk path for the persistent pool-group store."""
    explicit = os.environ.get(_STORE_ENV_PATH)
    if explicit:
        return Path(explicit)
    home = os.environ.get(_STORE_ENV_HOME)
    base = Path(home) / ".dcent" if home else Path.home() / ".dcent"
    return base / "pool_groups.json"


class PoolGroupStoreError(ValueError):
    """Raised when the pool-group store file is malformed."""


@dataclass
class PoolGroupStore:
    """Local persistence for named PoolGroups (``~/.dcent/pool_groups.json``).

    Groups are keyed by name. The store is a tiny JSON document:

    .. code-block:: json

        {"schema": 1, "groups": {"<name>": <PoolGroup.to_dict()>, ...}}

    Mutating helpers (``define`` / ``remove``) operate in-memory; call
    :meth:`save` to persist. :meth:`load` is fault-tolerant: a missing file
    yields an empty store; a corrupt file raises :class:`PoolGroupStoreError`.
    """

    groups: dict[str, PoolGroup] = field(default_factory=dict)
    path: Path | None = None

    # -- construction / IO ------------------------------------------------

    @classmethod
    def load(cls, path: Path | None = None) -> PoolGroupStore:
        store_path = path or default_store_path()
        if not store_path.exists():
            return cls(groups={}, path=store_path)
        try:
            raw = store_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise PoolGroupStoreError(
                f"could not read pool-group store {store_path}: {exc}"
            ) from exc
        return cls(groups=cls._parse(raw), path=store_path)

    @staticmethod
    def _parse(raw: str) -> dict[str, PoolGroup]:
        if not raw.strip():
            return {}
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise PoolGroupStoreError(
                f"pool-group store is not valid JSON: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise PoolGroupStoreError(
                "pool-group store must be a JSON object"
            )
        groups_raw = data.get("groups", {})
        if not isinstance(groups_raw, dict):
            raise PoolGroupStoreError(
                "pool-group store 'groups' must be a JSON object"
            )
        out: dict[str, PoolGroup] = {}
        for name, payload in groups_raw.items():
            if not isinstance(payload, dict):
                raise PoolGroupStoreError(
                    f"pool-group '{name}' is not a JSON object"
                )
            grp = PoolGroup.from_dict(payload)
            # Trust the dict key as authoritative for the group name.
            grp.name = name
            out[name] = grp
        return out

    def save(self, path: Path | None = None) -> Path:
        store_path = path or self.path or default_store_path()
        store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": _STORE_SCHEMA_VERSION,
            "groups": {name: g.to_dict() for name, g in self.groups.items()},
        }
        store_path.write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8",
        )
        self.path = store_path
        return store_path

    # -- mutation ----------------------------------------------------------

    def define(self, group: PoolGroup, *, overwrite: bool = True) -> None:
        """Add or replace a named group (in-memory; call :meth:`save`)."""
        if not group.name:
            raise PoolGroupStoreError("pool group must have a non-empty name")
        if group.name in self.groups and not overwrite:
            raise PoolGroupStoreError(
                f"pool group '{group.name}' already exists "
                f"(pass overwrite=True to replace)"
            )
        self.groups[group.name] = group

    def remove(self, name: str) -> bool:
        """Delete a named group. Returns ``True`` if it existed."""
        return self.groups.pop(name, None) is not None

    def get(self, name: str) -> PoolGroup | None:
        return self.groups.get(name)

    def names(self) -> list[str]:
        return sorted(self.groups)

    # -- import / export ---------------------------------------------------

    def export_dict(self) -> dict:
        """Serialise the whole store to a portable dict (import-compatible)."""
        return {
            "schema": _STORE_SCHEMA_VERSION,
            "groups": {name: g.to_dict() for name, g in self.groups.items()},
        }

    def import_dict(self, data: dict, *, overwrite: bool = True) -> list[str]:
        """Merge groups from an exported dict. Returns imported names.

        Raises :class:`PoolGroupStoreError` on a malformed payload or, when
        ``overwrite=False``, on a name collision.
        """
        if not isinstance(data, dict):
            raise PoolGroupStoreError("import payload must be a JSON object")
        groups_raw = data.get("groups", {})
        if not isinstance(groups_raw, dict):
            raise PoolGroupStoreError("import payload 'groups' must be an object")
        imported: list[str] = []
        for name, payload in groups_raw.items():
            if not isinstance(payload, dict):
                raise PoolGroupStoreError(f"group '{name}' is not an object")
            if name in self.groups and not overwrite:
                raise PoolGroupStoreError(
                    f"group '{name}' already exists (refusing to overwrite)"
                )
            grp = PoolGroup.from_dict(payload)
            grp.name = name
            self.groups[name] = grp
            imported.append(name)
        return imported


__all__ = [
    "PoolGroup",
    "PoolGroupEntry",
    "PoolGroupStrategy",
    "SerializedPoolGroup",
    "PoolGroupStack",
    "MaterializedGroup",
    "PoolGroupStore",
    "PoolGroupStoreError",
    "parse_pool_spec",
    "serialize_for_firmware",
    "materialize_group",
    "materialize_stack",
    "firmware_pool_cap",
    "default_store_path",
    "roundtrip_dict",
]
