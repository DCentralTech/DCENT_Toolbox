# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""asic-rs integration — real ``pyasic_rs`` bindings.

asic-rs (256 Foundation, Apache-2.0 — https://github.com/256foundation/asic-rs)
is the modern Rust successor to the **DEPRECATED** pyasic. Its Python bindings
ship as the **``pyasic_rs``** package on PyPI. ``dcent scan --use-asic-rs`` /
detection / info route through it when the optional ``[asic-rs]`` extra is
installed (Python >= 3.11); the built-in scanner is the fallback (pyasic is NOT
a fallback — the pivot is deliberate).

History / why this was rewritten (2026-05-28)
=============================================
The Phase-S6.4 scaffold targeted a *guessed* API: it probed module names
``asic_rs`` / ``asic_rs_py`` (real package is ``pyasic_rs``), a guessed *sync*
top-level surface (``scan`` / ``get_info`` / ``set_pools`` via ``hasattr``), and
cited the wrong upstream (UpstreamData; real is 256 Foundation) and "not
published on PyPI" (now false). So the integration was dead — it always fell
back. This module is rewritten against the **verified** v0.5.x API
(read from ``pyasic_rs/asic_rs.pyi``):

    from pyasic_rs import MinerFactory, Pool, PoolGroup
    factory = MinerFactory().with_concurrent_limit(N).with_connectivity_timeout_secs(T)
    miner  = await factory.get_miner(ip)                    # -> Miner | None
    miners = await MinerFactory.from_subnet(cidr).scan()    # -> list[Miner]
    data   = await miner.get_data()                         # -> MinerData (.model_dump())
    miner.ip(); miner.make(); miner.model(); miner.firmware()   # sync accessors
    await miner.set_pools_config([PoolGroup(pools=[Pool(url=…, username=…, password=…)])])

All control/telemetry calls are **awaitable**; this module runs them on a
private event loop (a worker thread) so the sync CLI call-sites are unchanged.

LIVE-VALIDATION STATUS
======================
The factory/control wiring is written against the verified ``.pyi`` signatures
and unit-tested with a mocked ``pyasic_rs`` (see
``tests/test_asic_rs_integration.py``). END-TO-END behavior — the exact
``MinerData.model_dump()`` field shapes and the ``set_pools_config`` round-trip —
needs an installed ``pyasic_rs`` (``pip install 'dcent-toolbox[asic-rs]'``,
Python >= 3.11) against a real miner. The design is **fallback-safe**: any
import failure, scan error, or coercion gap degrades to the built-in scanner
(``NotImplementedError`` with the canonical message) rather than crashing.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import Any, Callable, Sequence

from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)

log = logging.getLogger(__name__)


#: Canonical "not available" message — used when the operator asked for
#: ``--use-asic-rs`` but the ``pyasic_rs`` bindings aren't installed. pyasic is
#: DEPRECATED and is NOT a fallback; the built-in scanner is.
ASIC_RS_NOT_INTEGRATED_MESSAGE = (
    "asic-rs bindings (pyasic_rs) not installed. pyasic is DEPRECATED and is "
    "NOT a fallback; asic-rs (https://github.com/256foundation/asic-rs) is the "
    "pivot target. Install with `pip install 'dcent-toolbox[asic-rs]'` "
    "(Python >= 3.11), or omit --use-asic-rs to use the built-in scanner."
)

#: The real PyPI package / import name for the asic-rs Python bindings.
_ASIC_RS_MODULE = "pyasic_rs"


def _load_asic_rs() -> Any | None:
    """Return the imported ``pyasic_rs`` module, or None if unavailable.

    Never raises — a missing/broken install is treated as "not available" so
    ``dcent --help`` and the built-in scanner are never impacted.
    """
    import importlib

    try:
        return importlib.import_module(_ASIC_RS_MODULE)
    except ImportError:
        return None
    except Exception as exc:  # pragma: no cover — defensive
        log.debug("pyasic_rs import raised %s", exc)
        return None


def is_asic_rs_available() -> bool:
    """Return True iff the ``pyasic_rs`` bindings are importable. Never raises."""
    return _load_asic_rs() is not None


# ---------------------------------------------------------------------------
# Async bridge — pyasic_rs is awaitable-only; run on a private loop so the
# sync CLI call-sites don't change.
# ---------------------------------------------------------------------------


def _run_async(make_coro: Callable[[], Any]) -> Any:
    """Run a coroutine (produced by ``make_coro``) to completion synchronously.

    Always executes on a fresh event loop in a worker thread, so it is safe to
    call whether or not the caller is already inside an event loop (the built-in
    scanner path is sync, but ``dcent tui`` is async — this avoids
    "event loop is already running"). The coroutine is created *inside* the
    worker thread so it binds to that thread's loop.
    """
    box: dict[str, Any] = {}

    def runner() -> None:
        try:
            box["value"] = asyncio.run(make_coro())
        except BaseException as exc:  # noqa: BLE001 — propagate to caller thread
            box["error"] = exc

    th = threading.Thread(target=runner, name="asic-rs-async", daemon=True)
    th.start()
    th.join()
    if "error" in box:
        raise box["error"]
    return box.get("value")


# ---------------------------------------------------------------------------
# Coercion: pyasic_rs Miner/MinerData -> dcent_toolbox Miner. Defensive so a
# field-shape difference degrades a single field, never the whole result.
# ---------------------------------------------------------------------------


def _as_dict(obj: Any) -> dict[str, Any]:
    """Best-effort plain-dict view of a pyasic_rs pydantic model (or dict)."""
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return dict(obj)
    dump = getattr(obj, "model_dump", None)
    if callable(dump):
        try:
            d = dump()
            if isinstance(d, dict):
                return d
        except Exception:  # pragma: no cover — defensive
            pass
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in vars(obj).items() if not k.startswith("_")}
    return {}


def _scalar(v: Any) -> Any:
    """Unwrap a pyasic_rs measurement/typed value to a plain scalar.

    ``MinerData`` uses typed units (HashRate{value,unit}, Temperature, Power).
    ``model_dump`` may surface these as a nested dict ({"value": x, ...}) or a
    bare number; tolerate both.
    """
    if isinstance(v, dict):
        for k in ("value", "celsius", "watts", "rpm"):
            if k in v:
                return v[k]
    return v


# ---------------------------------------------------------------------------
# asic-rs device-class matrix
# ===========================
# Maps the asic-rs ``make`` identifier (the string returned by ``Miner.make()``
# / ``MinerData.device_info.make``) to the toolbox :class:`MinerMake` +
# :class:`FirmwareType`, and records the canonical asic-rs vendor name +
# recognised aliases for each family.
#
# asic-rs is a multi-crate Rust workspace (``asic-rs-makes/<vendor>``); each
# vendor crate's ``make.rs`` ``Display`` impl emits a literal string. The
# v0.5.x makes that are SHIPPING today (verified against the upstream source,
# 256 Foundation, 2026-06-02) are::
#
#     AntMiner · Auradine · AvalonMiner · Bitaxe · Braiins · SealMiner · WhatsMiner
#
# The toolbox's :class:`MinerMake` enum only carries BITMAIN / MICROBT / CANAAN
# / BITAXE / UNKNOWN, so vendors WITHOUT a dedicated toolbox enum (Auradine,
# Innosilicon, Goldshell, IceRiver, Hammer, …) map to ``MinerMake.UNKNOWN`` —
# they are still *recognised* (the asic-rs name is preserved on ``Miner.model``
# / logs) but the toolbox doesn't claim a vendor enum it doesn't have. Adding a
# new toolbox ``MinerMake`` later is the only thing needed to "promote" them;
# this matrix already lists their identifiers so that change is a one-liner.
#
# Innosilicon / Goldshell / IceRiver / Hammer are NOT in shipping v0.5.x but
# are on the asic-rs roadmap (and were first-class in the DEPRECATED pyasic
# ``MinerMake`` enum). They are listed here with their canonical pyasic/asic-rs
# identifiers so the matrix is forward-compatible the moment those crates land —
# no code change, just data. Aliases are matched case-insensitively as
# substrings so vendor-spelling drift ("Avalon Miner" / "avalonminer" /
# "Canaan") all resolve.
# ---------------------------------------------------------------------------


class _MakeEntry:
    """One row of the asic-rs device-class matrix.

    ``canonical`` is the asic-rs ``make`` Display string (or the canonical
    pyasic name for roadmap vendors). ``aliases`` are additional lowercase
    substrings that should resolve to this family. ``make`` / ``firmware`` are
    the toolbox enums; ``shipping`` records whether the family is in the
    shipping asic-rs v0.5.x make set (vs roadmap / pyasic-only).
    """

    __slots__ = ("canonical", "aliases", "make", "firmware", "shipping")

    def __init__(
        self,
        canonical: str,
        aliases: tuple[str, ...],
        make: MinerMake,
        firmware: FirmwareType,
        *,
        shipping: bool,
    ) -> None:
        self.canonical = canonical
        # Match against the canonical name too, lowercased.
        self.aliases = tuple({canonical.lower(), *(a.lower() for a in aliases)})
        self.make = make
        self.firmware = firmware
        self.shipping = shipping


#: The device-class matrix. Order matters only for documentation; lookups scan
#: all rows and prefer the longest matching alias so e.g. "AvalonMiner" beats a
#: hypothetical bare "mini" substring. Each vendor's stock firmware maps to the
#: nearest toolbox :class:`FirmwareType`; ``UNKNOWN`` where the toolbox has no
#: stock-firmware enum for that vendor (the firmware-string heuristic in
#: :func:`_firmware_from_str` still refines this from telemetry when present).
ASIC_RS_DEVICE_MATRIX: tuple[_MakeEntry, ...] = (
    # --- Shipping asic-rs v0.5.x makes ---------------------------------------
    _MakeEntry(
        "AntMiner", ("antminer", "bitmain"),
        MinerMake.BITMAIN, FirmwareType.STOCK_BITMAIN, shipping=True,
    ),
    _MakeEntry(
        "WhatsMiner", ("whatsminer", "microbt", "btminer"),
        MinerMake.MICROBT, FirmwareType.STOCK_WHATSMINER, shipping=True,
    ),
    _MakeEntry(
        # Avalon == Canaan in toolbox terms (Canaan makes the AvalonMiner line).
        "AvalonMiner", ("avalon", "avalonminer", "canaan"),
        MinerMake.CANAAN, FirmwareType.STOCK_CANAAN, shipping=True,
    ),
    _MakeEntry(
        "Bitaxe", ("bitaxe", "axe", "nerdaxe", "esp-miner", "esp_miner"),
        MinerMake.BITAXE, FirmwareType.BITAXE, shipping=True,
    ),
    _MakeEntry(
        "Braiins", ("braiins", "bmm", "braiins mini miner"),
        # Braiins-branded micro-miner hardware ships BraiinsOS-class firmware.
        MinerMake.UNKNOWN, FirmwareType.BRAIINSOS, shipping=True,
    ),
    _MakeEntry(
        # Auradine (Teraflux / AT/AI/AH series) — no dedicated toolbox enum.
        "Auradine", ("auradine", "teraflux"),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=True,
    ),
    _MakeEntry(
        "SealMiner", ("sealminer", "bitdeer"),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=True,
    ),
    # --- Roadmap / pyasic-legacy vendors (forward-compatible) ----------------
    _MakeEntry(
        "Innosilicon", ("innosilicon", "inno"),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=False,
    ),
    _MakeEntry(
        "Goldshell", ("goldshell",),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=False,
    ),
    _MakeEntry(
        "IceRiver", ("iceriver", "ice river"),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=False,
    ),
    _MakeEntry(
        # Hammer (Bitdeer-rebranded Bitmain silicon, e.g. Hammer D10).
        "Hammer", ("hammer", "blackminer"),
        MinerMake.UNKNOWN, FirmwareType.UNKNOWN, shipping=False,
    ),
)


def asic_rs_device_classes() -> tuple[dict[str, Any], ...]:
    """Return the device-class matrix as plain dicts (importable, no Rust dep).

    Each entry: ``{"canonical", "aliases", "make", "firmware", "shipping"}``
    where ``make``/``firmware`` are the toolbox enum *values* (strings). Pure
    data — does NOT import ``pyasic_rs`` / require the Rust toolchain, so it is
    fully usable + testable whether or not the ``[asic-rs]`` extra is installed.
    """
    return tuple(
        {
            "canonical": e.canonical,
            "aliases": sorted(e.aliases),
            "make": e.make.value,
            "firmware": e.firmware.value,
            "shipping": e.shipping,
        }
        for e in ASIC_RS_DEVICE_MATRIX
    )


def classify_asic_rs_make(make_str: str | None) -> tuple[MinerMake, FirmwareType]:
    """Map an asic-rs ``make`` identifier -> (MinerMake, FirmwareType).

    Convenience wrapper over the device-class matrix used by callers that want
    both toolbox enums in one shot. Unknown / missing -> (UNKNOWN, UNKNOWN).
    Never raises and never imports ``pyasic_rs``.
    """
    entry = _match_make_entry(make_str)
    if entry is None:
        return MinerMake.UNKNOWN, FirmwareType.UNKNOWN
    return entry.make, entry.firmware


def _match_make_entry(s: str | None) -> _MakeEntry | None:
    """Return the matrix row whose canonical name / alias best matches ``s``.

    Case-insensitive substring match; the longest matching alias wins so a more
    specific vendor token (e.g. ``"avalonminer"``) is preferred over a shorter
    incidental one. Returns None when nothing matches.
    """
    if not s:
        return None
    low = s.lower()
    best: _MakeEntry | None = None
    best_len = 0
    for entry in ASIC_RS_DEVICE_MATRIX:
        for alias in entry.aliases:
            if alias and alias in low and len(alias) > best_len:
                best = entry
                best_len = len(alias)
    return best


def _firmware_from_str(s: str | None) -> FirmwareType:
    if not s:
        return FirmwareType.UNKNOWN
    low = s.lower()
    # Firmware-distro signals take priority — they describe what's *running*,
    # which a vendor/make name does not.
    if "braiins" in low or "bos" in low:
        return FirmwareType.BRAIINSOS
    if "vnish" in low or "anthill" in low:
        return FirmwareType.VNISH
    if "lux" in low:
        return FirmwareType.LUXOS
    if "dcent" in low:
        return FirmwareType.DCENTOS
    if "whatsminer" in low or "btminer" in low:
        return FirmwareType.STOCK_WHATSMINER
    if "canaan" in low or "avalon" in low:
        return FirmwareType.STOCK_CANAAN
    if "axe" in low:
        return FirmwareType.BITAXE
    if "antminer" in low or "stock" in low or "bitmain" in low:
        return FirmwareType.STOCK_BITMAIN
    # Fall back to the device-class matrix's per-vendor stock firmware.
    entry = _match_make_entry(s)
    if entry is not None:
        return entry.firmware
    return FirmwareType.UNKNOWN


def _make_from_str(s: str | None) -> MinerMake:
    entry = _match_make_entry(s)
    if entry is not None:
        return entry.make
    return MinerMake.UNKNOWN


def _coerce_miner(handle: Any, data: Any) -> Miner | None:
    """Map a pyasic_rs ``Miner`` handle + its ``MinerData`` -> toolbox ``Miner``.

    Identity (ip/make/model/firmware) comes from the handle's reliable sync
    accessors; telemetry comes defensively from ``MinerData`` (model_dump).
    Returns None only if no IP can be determined.
    """
    d = _as_dict(data)

    # Identity — prefer the handle's sync accessors (verified str/IP returns).
    ip = _call_accessor(handle, "ip") or d.get("ip")
    if not ip:
        log.debug("pyasic_rs result had no ip; skipping: %r", d or handle)
        return None
    miner = Miner(ip=str(ip))

    model = _call_accessor(handle, "model") or _nested(d, "device_info", "model") or d.get("model")
    if model:
        miner.model = str(model)
    make = _call_accessor(handle, "make") or _nested(d, "device_info", "make") or d.get("make")
    miner.make = _make_from_str(str(make) if make else miner.model)
    fw = _call_accessor(handle, "firmware") or _nested(d, "device_info", "firmware") or d.get("firmware")
    miner.firmware = _firmware_from_str(str(fw) if fw else "")

    fw_ver = d.get("firmware_version")
    if fw_ver:
        miner.firmware_version = str(fw_ver)
    hostname = d.get("hostname")
    if hostname:
        miner.hostname = str(hostname)
    mac = d.get("mac")
    if mac:
        miner.mac = str(mac)

    # Telemetry -> MinerStatus (best-effort; MinerData is flat per the .pyi).
    try:
        hashrate = _scalar(d.get("hashrate")) or 0.0
        # MinerData hashrate is a HashRate (default TeraHash); store as GH/s.
        hr_ghs = float(hashrate) * 1000.0 if hashrate else 0.0
        temps = [
            t
            for t in (
                _scalar((b or {}).get("board_temperature"))
                for b in (d.get("hashboards") or [])
                if isinstance(b, dict)
            )
            if t is not None
        ]
        fans = [
            _scalar((f or {}).get("rpm"))
            for f in (d.get("fans") or [])
            if isinstance(f, dict)
        ]
        miner.status = MinerStatus(
            hashrate_ghs=hr_ghs,
            hw_errors=0,
            uptime=int(_scalar(d.get("uptime")) or 0) if d.get("uptime") else 0,
            temps=[float(t) for t in temps if t is not None],
            fan_speeds=[int(f) for f in fans if f is not None],
            power_w=float(_scalar(d.get("wattage")) or 0.0),
        )
    except Exception as exc:  # pragma: no cover — defensive coercion
        log.debug("pyasic_rs telemetry coercion partial for %s: %s", ip, exc)

    # Pools: MinerData.pools is list[PoolGroupData] -> each has pools[PoolData].
    for group in d.get("pools") or []:
        gd = _as_dict(group)
        for p in gd.get("pools") or []:
            pd = _as_dict(p)
            url = pd.get("url")
            url = _nested(pd, "url", "host") if isinstance(url, dict) else url
            miner.pools.append(
                PoolConfig(
                    url=str(url or ""),
                    worker=str(pd.get("user") or pd.get("username") or ""),
                    password="",
                )
            )
    return miner


def _call_accessor(obj: Any, name: str) -> Any | None:
    """Call a 0-arg accessor method ``name`` on ``obj`` if present; else None."""
    fn = getattr(obj, name, None)
    if callable(fn):
        try:
            return fn()
        except Exception:  # pragma: no cover — defensive
            return None
    return fn


def _nested(d: dict[str, Any], outer: str, inner: str) -> Any | None:
    sub = d.get(outer)
    if isinstance(sub, dict):
        return sub.get(inner)
    return None


# ---------------------------------------------------------------------------
# Factory construction
# ---------------------------------------------------------------------------


def _build_factory(mod: Any, *, timeout: float, concurrency: int):
    """Construct + tune a ``MinerFactory`` (builder methods are chainable)."""
    factory = mod.MinerFactory()
    for meth, arg in (
        ("with_concurrent_limit", int(concurrency)),
        ("with_connectivity_timeout_secs", int(max(1, round(timeout)))),
        ("with_identification_timeout_secs", int(max(1, round(timeout)))),
    ):
        fn = getattr(factory, meth, None)
        if callable(fn):
            try:
                factory = fn(arg)
            except Exception:  # pragma: no cover — tolerate builder drift
                pass
    return factory


# ---------------------------------------------------------------------------
# Public entry points — mirror-aligned with core.scanner / backend get-info.
# ---------------------------------------------------------------------------


def scan_with_asic_rs(
    range_spec: str | None = None,
    *,
    targets: Sequence[str] | None = None,
    timeout: float = 10.0,
    concurrency: int = 8,
    identify: bool = True,
    **_extra: Any,
) -> list[Miner]:
    """Discover miners via asic-rs and return ``list[Miner]``.

    Mirror-aligned with ``core.scanner.scan_network``. Raises
    ``NotImplementedError`` (canonical message) when pyasic_rs is missing so
    the CLI falls back to the built-in scanner.
    """
    mod = _load_asic_rs()
    if mod is None:
        raise NotImplementedError(ASIC_RS_NOT_INTEGRATED_MESSAGE)

    async def _do() -> list[Miner]:
        out: list[Miner] = []
        if targets:
            factory = _build_factory(mod, timeout=timeout, concurrency=concurrency)
            handles = []
            for ip in targets:
                try:
                    h = await factory.get_miner(ip)
                except Exception as exc:  # noqa: BLE001
                    log.debug("pyasic_rs get_miner(%s) failed: %s", ip, exc)
                    h = None
                if h is not None:
                    handles.append(h)
        else:
            spec = range_spec or ""
            if "/" in spec:
                factory = mod.MinerFactory.from_subnet(spec)
            elif "-" in spec:
                factory = mod.MinerFactory.from_range(spec)
            else:
                factory = mod.MinerFactory.from_subnet(spec) if spec else mod.MinerFactory()
            for meth, arg in (
                ("with_concurrent_limit", int(concurrency)),
                ("with_connectivity_timeout_secs", int(max(1, round(timeout)))),
            ):
                fn = getattr(factory, meth, None)
                if callable(fn):
                    try:
                        factory = fn(arg)
                    except Exception:  # pragma: no cover
                        pass
            handles = list(await factory.scan())

        for h in handles:
            try:
                data = await h.get_data()
            except Exception as exc:  # noqa: BLE001 — one bad miner ≠ whole scan
                log.debug("pyasic_rs get_data failed: %s", exc)
                data = None
            m = _coerce_miner(h, data)
            if m is not None:
                out.append(m)
        return out

    try:
        return _run_async(_do)
    except NotImplementedError:
        raise
    except Exception as exc:
        log.warning("asic-rs scan raised %s; caller should fall back", exc)
        raise


def info_with_asic_rs(target: str, *, timeout: float = 10.0, **_extra: Any) -> Miner:
    """Fetch per-miner info via asic-rs -> ``Miner``. Fallback-raises if missing."""
    mod = _load_asic_rs()
    if mod is None:
        raise NotImplementedError(ASIC_RS_NOT_INTEGRATED_MESSAGE)

    async def _do() -> Miner | None:
        factory = _build_factory(mod, timeout=timeout, concurrency=1)
        handle = await factory.get_miner(target)
        if handle is None:
            return None
        try:
            data = await handle.get_data()
        except Exception as exc:  # noqa: BLE001
            log.debug("pyasic_rs get_data(%s) failed: %s", target, exc)
            data = None
        return _coerce_miner(handle, data)

    miner = _run_async(_do)
    if miner is None:
        # No miner found at the address; surface as the canonical fallback so the
        # caller can try the built-in backends.
        raise NotImplementedError(ASIC_RS_NOT_INTEGRATED_MESSAGE)
    return miner


def set_pool_with_asic_rs(
    target: str,
    pools: Sequence[PoolConfig] | Sequence[dict] | str,
    worker: str = "",
    password: str = "",
    *,
    timeout: float = 10.0,
    **_extra: Any,
) -> dict[str, Any]:
    """Push a pool configuration to ``target`` via asic-rs ``set_pools_config``.

    Returns ``{"ok": bool, "target": str, "detail": str}``. Fallback-raises if
    pyasic_rs is missing.
    """
    mod = _load_asic_rs()
    if mod is None:
        raise NotImplementedError(ASIC_RS_NOT_INTEGRATED_MESSAGE)

    # Normalise to (url, worker, password) tuples.
    normalised: list[tuple[str, str, str]] = []
    if isinstance(pools, str):
        normalised.append((pools, worker, password))
    else:
        for p in pools:
            if isinstance(p, PoolConfig):
                normalised.append((p.url, p.worker, p.password))
            elif isinstance(p, dict):
                normalised.append(
                    (
                        str(p.get("url") or p.get("pool_url") or ""),
                        str(p.get("worker") or p.get("user") or ""),
                        str(p.get("password") or p.get("pass") or ""),
                    )
                )
            else:
                normalised.append((str(p), worker, password))

    async def _do() -> Any:
        factory = _build_factory(mod, timeout=timeout, concurrency=1)
        handle = await factory.get_miner(target)
        if handle is None:
            raise NotImplementedError(ASIC_RS_NOT_INTEGRATED_MESSAGE)
        # Auth (best-effort; first pool's creds set the session auth).
        if normalised and normalised[0][1]:
            set_auth = getattr(handle, "set_auth", None)
            if callable(set_auth):
                try:
                    set_auth(normalised[0][1], normalised[0][2])
                except Exception:  # pragma: no cover
                    pass
        pool_objs = [
            mod.Pool(url=url, username=user, password=pw) for (url, user, pw) in normalised
        ]
        group = mod.PoolGroup(pools=pool_objs, quota=1)
        return await handle.set_pools_config([group])

    result = _run_async(_do)
    return {"ok": bool(result), "target": target, "detail": f"set_pools_config -> {result!r}"}


# ---------------------------------------------------------------------------
# CLI plumbing helper.
# ---------------------------------------------------------------------------


def _use_asic_rs_or_fallback(use_asic_rs: bool, *, log_message: str | None = None) -> bool:
    """Return True iff the caller should attempt the asic-rs path; else fall back.

    Logs a single INFO line explaining the fallback when the operator asked for
    asic-rs but ``pyasic_rs`` isn't installed.
    """
    if not use_asic_rs:
        return False
    if is_asic_rs_available():
        return True
    log.info(log_message or ASIC_RS_NOT_INTEGRATED_MESSAGE)
    return False


__all__ = [
    "ASIC_RS_NOT_INTEGRATED_MESSAGE",
    "ASIC_RS_DEVICE_MATRIX",
    "asic_rs_device_classes",
    "classify_asic_rs_make",
    "is_asic_rs_available",
    "scan_with_asic_rs",
    "info_with_asic_rs",
    "set_pool_with_asic_rs",
    "_use_asic_rs_or_fallback",
]
