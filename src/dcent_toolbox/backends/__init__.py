# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Backend registry — auto-selects backend based on firmware type."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Type

from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)
from dcent_toolbox.backends.base import MinerBackend


@dataclass(frozen=True)
class BackendMetadata:
    """Describes backend capabilities without requiring backend rewrites."""

    backend_id: str
    capabilities: tuple[str, ...] = ()
    transports: tuple[str, ...] = ()

    def supports(self, capability) -> bool:
        """True if this backend declares ``capability`` (Capability or str)."""
        value = getattr(capability, "value", capability)
        return value in self.capabilities


# Registry: firmware type -> backend class
_BACKENDS: dict[FirmwareType, Type[MinerBackend]] = {}
_BACKEND_METADATA: dict[FirmwareType, BackendMetadata] = {}


def register_backend(
    *firmware_types: FirmwareType,
    backend_id: str = "",
    capabilities: list[str] | tuple[str, ...] | None = None,
    transports: list[str] | tuple[str, ...] | None = None,
):
    """Decorator to register a backend for one or more firmware types.

    Capabilities are validated against :class:`platform_vocab.Capability` at
    import time — a typo'd capability (e.g. ``"pool-rw"``) is an immediate
    ``ValueError`` rather than a silently-registered dead token. Add the member
    to the enum (byte-identical value) when introducing a genuinely new
    capability; the drift gate keeps the two in lockstep.
    """

    def decorator(cls: Type[MinerBackend]):
        caps = tuple(capabilities or ())
        # Import lazily: platform_vocab is dependency-light and does NOT import
        # backends, so there is no cycle, but keeping it local avoids any
        # import-ordering surprise while the registry module is initialising.
        from dcent_toolbox.core.platform_vocab import unknown_capabilities

        bad = unknown_capabilities(caps)
        if bad:
            raise ValueError(
                f"Backend {cls.__name__} declares unknown capabilities {list(bad)}; "
                f"add them to dcent_toolbox.core.platform_vocab.Capability "
                f"(byte-identical value) or fix the typo."
            )
        metadata = BackendMetadata(
            backend_id=backend_id or cls.__name__.removesuffix("Backend").lower(),
            capabilities=caps,
            transports=tuple(transports or ()),
        )
        for ft in firmware_types:
            _BACKENDS[ft] = cls
            _BACKEND_METADATA[ft] = metadata
        return cls

    return decorator


class GenericCgminerBackend:
    """Read-only fallback backend for an unknown / undetected miner.

    This is the HONEST fallback for a miner whose firmware/vendor we could
    NOT positively identify. It must never be confused with a vendor backend
    that can write — in particular it must never silently behave like the
    Bitmain CGI backend (the old ``get_backend`` mis-route that mutated
    Canaan/MicroBT/unknown units through Bitmain-shaped requests).

    Reads use only the unauthenticated, vendor-neutral CGMiner JSON-RPC
    surface on :4028 (``version`` / ``summary`` / ``pools``), which the vast
    majority of mining firmwares speak. Every *write* op raises
    :class:`NotImplementedError` with a clear "vendor not identified" message
    so the caller (and operator) knows the unit needs detection before any
    state-changing command is safe — we never fabricate a write success and
    never reach for a vendor-specific privileged path on a guess.
    """

    vendor = "unknown"
    backend_id = "generic-cgminer"

    _UNSUPPORTED_MSG = (
        "Miner vendor/firmware could not be identified; refusing to guess a "
        "write path. Run `dcent detect <ip>` to identify the unit, or use the "
        "vendor-specific backend once detection succeeds. (A read-only generic "
        "CGMiner fallback is in use — no Bitmain mis-route.)"
    )

    async def get_info(self, miner: Miner) -> Miner:
        from dcent_toolbox.transport.cgminer_api import get_version

        version = await get_version(miner.ip, port=4028)
        if isinstance(version, dict):
            body = version.get("VERSION")
            v = body[0] if isinstance(body, list) and body else (
                body if isinstance(body, dict) else None
            )
            if isinstance(v, dict):
                prod = str(v.get("PROD", v.get("MODEL", "")) or "").strip()
                if prod and not miner.model:
                    miner.model = prod
                fw = str(
                    v.get("VERSION", v.get("BMMiner", v.get("CGMiner", "")))
                    or ""
                ).strip()
                if fw and not miner.firmware_version:
                    miner.firmware_version = fw
        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        from dcent_toolbox.transport.cgminer_api import get_summary
        from dcent_toolbox.backends._cgminer_shape import apply_summary, first_block

        status = MinerStatus()
        summary = await get_summary(miner.ip, port=4028)
        # Shared CGMiner wire contract — read-only generic fallback backend.
        apply_summary(status, first_block(summary, "SUMMARY"))
        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        from dcent_toolbox.transport.cgminer_api import get_pools as api_get_pools

        data = await api_get_pools(miner.ip, port=4028)
        if not isinstance(data, dict):
            return []
        pool_list = data.get("POOLS", [])
        if isinstance(pool_list, dict):
            pool_list = [pool_list]
        if not isinstance(pool_list, list):
            return []
        return [
            PoolConfig(
                url=str(p.get("URL", "")),
                worker=str(p.get("User", "")),
                password=str(p.get("Pass", "")),
            )
            for p in pool_list
            if isinstance(p, dict)
        ]

    async def get_config(self, miner: Miner, key: str) -> str | None:
        # No vendor-neutral config read we can trust — report unknown, never
        # fabricate a value.
        return None

    # -- writes: refuse, never guess a vendor path -------------------------

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        raise NotImplementedError(self._UNSUPPORTED_MSG)

    async def reboot(self, miner: Miner) -> bool:
        raise NotImplementedError(self._UNSUPPORTED_MSG)

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        raise NotImplementedError(self._UNSUPPORTED_MSG)

    async def get_logs(self, miner: Miner) -> str:
        raise NotImplementedError(self._UNSUPPORTED_MSG)


def get_backend(miner: Miner) -> MinerBackend:
    """Get the appropriate backend instance for a miner.

    Selection is by *detected firmware*. A miner whose firmware is registered
    (Bitmain / BraiinsOS / VNish / DCENT_OS / LuxOS / Canaan / WhatsMiner /
    BitAxe) gets its vendor backend. An unknown/undetected unit gets the
    read-only :class:`GenericCgminerBackend` — NOT the Bitmain CGI backend.

    Routing an unidentified vendor (e.g. a Canaan or MicroBT unit that slipped
    detection) through the Bitmain backend would send Bitmain-shaped write
    requests at non-Bitmain hardware, which is the exact silent mis-route the
    multi-vendor parity work is meant to eliminate. We fail honest instead:
    reads work where the vendor-neutral CGMiner API answers, writes raise a
    clear "identify the unit first" error.
    """
    cls = _BACKENDS.get(miner.firmware)
    if cls is not None:
        # The WhatsMiner registry slot holds the V2 (port-4028) backend. A unit
        # on firmware > 202412 speaks the length-prefixed V3 API on 4433 and
        # needs the V3 backend; route WhatsMiner through the version selector
        # (which returns the V2 backend for pre-V3 units).
        if miner.firmware == FirmwareType.STOCK_WHATSMINER:
            from dcent_toolbox.backends.whatsminer_v3 import (
                select_whatsminer_backend,
            )

            return select_whatsminer_backend(miner)
        return cls()
    # No registered backend for this firmware — do NOT silently fall back to
    # Bitmain. Use the honest read-only generic CGMiner fallback.
    return GenericCgminerBackend()


def get_backend_for_firmware(firmware: FirmwareType) -> MinerBackend:
    """Get backend by firmware type directly."""
    cls = _BACKENDS.get(firmware)
    if cls is None:
        raise ValueError(f"No backend registered for {firmware.value}")
    return cls()


def get_backend_metadata(target: Miner | FirmwareType) -> BackendMetadata:
    """Return best-effort backend metadata for a miner or firmware type."""
    firmware = target.firmware if isinstance(target, Miner) else target
    metadata = _BACKEND_METADATA.get(firmware)
    if metadata is not None:
        return metadata

    return BackendMetadata(backend_id=firmware.value, capabilities=(), transports=())


def iter_backend_metadata() -> tuple[tuple[FirmwareType, BackendMetadata], ...]:
    """Return registered backend metadata in deterministic firmware order."""
    return tuple(sorted(_BACKEND_METADATA.items(), key=lambda item: item[0].value))


# ── Capability negotiation ─────────────────────────────────────────────────
# Close the gap between capability *declaration* (BackendMetadata.capabilities)
# and capability *dispatch* (a backend method raising NotImplementedError): a
# caller can ask "can this backend do X?" BEFORE calling, and fail fast with a
# clear message instead of a mid-operation NotImplementedError.
class CapabilityError(RuntimeError):
    """A backend was asked for a capability it does not declare."""


def backend_capabilities(target: "Miner | FirmwareType") -> tuple[str, ...]:
    """Return the declared capability tuple for a miner or firmware."""
    return get_backend_metadata(target).capabilities


def backend_supports(target: "Miner | FirmwareType", capability) -> bool:
    """True if the backend for ``target`` declares ``capability``.

    ``capability`` may be a :class:`platform_vocab.Capability` member or its raw
    string value. This is the "feature negotiation" seam: check before you
    dispatch a pools-rw / config-rw / power-control op at a backend that cannot
    do it.
    """
    return get_backend_metadata(target).supports(capability)


def require_capability(target: "Miner | FirmwareType", capability) -> None:
    """Raise :class:`CapabilityError` unless the backend declares ``capability``."""
    if not backend_supports(target, capability):
        value = getattr(capability, "value", capability)
        meta = get_backend_metadata(target)
        raise CapabilityError(
            f"backend {meta.backend_id!r} does not support capability {value!r} "
            f"(declares: {', '.join(meta.capabilities) or 'none'})"
        )


# ── Third-party backend plugin discovery (entry_points) ────────────────────
_PLUGINS_LOADED = False
_LOADED_PLUGIN_NAMES: list[str] = []


def _iter_entry_points(group: str):
    """Yield entry points in ``group`` across importlib.metadata API versions."""
    try:
        import importlib.metadata as im
    except Exception:  # noqa: BLE001
        return []
    try:
        eps = im.entry_points()
    except Exception:  # noqa: BLE001
        return []
    # 3.10+ selectable API vs 3.9 dict-of-lists.
    if hasattr(eps, "select"):
        return list(eps.select(group=group))
    return list(eps.get(group, []))  # type: ignore[attr-defined]


def load_backend_plugins(group: str = "dcent_toolbox.backends") -> list[str]:
    """Discover and register third-party backends via ``entry_points``.

    A third party ships a distribution declaring::

        [project.entry-points."dcent_toolbox.backends"]
        my_backend = "my_pkg.backend"

    whose target either is a backend class decorated with ``@register_backend``
    (registration fires when the module imports) or a zero-arg ``register()``
    callable. Loading is best-effort and fault-isolated: a plugin that fails to
    import/register is skipped (never breaks the built-in registry). Idempotent.
    Returns the list of plugin entry-point names successfully loaded this call.
    """
    global _PLUGINS_LOADED
    loaded_now: list[str] = []
    for ep in _iter_entry_points(group):
        name = getattr(ep, "name", str(ep))
        if name in _LOADED_PLUGIN_NAMES:
            continue
        try:
            obj = ep.load()
            # A registrar callable (not a class) gets called; a decorated class
            # is already registered by the act of importing it.
            if callable(obj) and not isinstance(obj, type):
                obj()
            _LOADED_PLUGIN_NAMES.append(name)
            loaded_now.append(name)
        except Exception:  # noqa: BLE001 — one bad plugin must not break the toolbox
            continue
    _PLUGINS_LOADED = True
    return loaded_now


def loaded_plugin_names() -> tuple[str, ...]:
    """Names of third-party backend plugins registered so far."""
    return tuple(_LOADED_PLUGIN_NAMES)


# These side-effecting imports MUST remain at the bottom of this module; they register each
# backend class into _BACKENDS via @register_backend. Do not move to top-of-file.
from dcent_toolbox.backends.stock_antminer import StockAntminerBackend  # noqa: E402, F401
from dcent_toolbox.backends.braiinsos import BraiinsOSBackend  # noqa: E402, F401
from dcent_toolbox.backends.luxos import LuxOSBackend  # noqa: E402, F401
from dcent_toolbox.backends.vnish import VNishBackend  # noqa: E402, F401
from dcent_toolbox.backends.dcentos import DCENTosBackend  # noqa: E402, F401
from dcent_toolbox.backends.bitaxe import BitAxeBackend  # noqa: E402, F401
from dcent_toolbox.backends.whatsminer import WhatsMinerBackend  # noqa: E402, F401
from dcent_toolbox.backends.avalon import AvalonBackend  # noqa: E402, F401

# After the built-in backends register, discover any third-party backend
# plugins. Best-effort + fault-isolated: never breaks import if none exist or a
# plugin is broken.
load_backend_plugins()
