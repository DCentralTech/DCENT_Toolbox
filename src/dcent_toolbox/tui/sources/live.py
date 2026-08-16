# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""LiveMinerDataSource — drive the TUI from the real toolbox internals.

This is the production sibling of
:class:`dcent_toolbox.tui.data.MockDataSource`. It satisfies the same
:class:`dcent_toolbox.tui.data.MinerDataSource` Protocol so swapping the
two requires nothing more than instantiating the right class.

What this owns:

* a **discovery task** that either ``scan_network``-s a CIDR or polls a
  fixed list of ``--targets`` IPs. Discovery is **opt-in**: it does *not*
  scan on startup unless ``auto_scan=True`` (or a ``--targets`` list was
  given, which forces it). Otherwise the operator presses ``R``
  (``rescan()``, bound in :mod:`tui.app`) to kick off the first scan.
* a **per-miner polling task** that detects firmware then calls the
  appropriate backend for ``get_info`` / ``get_status`` / ``get_pools``.
  Polls are capped by an asyncio semaphore so a 254-host /24 scan can't
  hammer the local network.
* a **network-stats task** that periodically refreshes block height +
  BTC price + difficulty (via :class:`.netstats.NetworkStatsClient`).
  Disabled when ``--no-net-stats`` is passed.
* a **pool-rotation cursor** that cycles through unique pools every 5 s
  when the fleet is "MIXED" (different pool URLs across miners).
* a **bounded event log** (``collections.deque``, default 200 entries)
  that replaces the mock LOG_LINES generators. Events come from real
  scanner / detector / backend activity.

Threading: nothing in here runs blocking work on the event loop. Backend
calls are already async (most use ``httpx``); SSH backends do block in
threads — those calls are wrapped with ``asyncio.to_thread``-style
backend calls that the backends already do internally.

The Textual screen still drives the *display* cadence (greetz scroll,
stats re-render, log re-render) via ``set_interval`` — those tick
methods just snapshot the latest in-memory state into the dataclass
shapes the panels read.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Iterable, Optional

from ..data import LogLine, Miner as DisplayMiner, PoolInfo, Stats
from .netstats import NetworkStatsClient


_LOG = logging.getLogger(__name__)


DEFAULT_CIDR = "192.168.1.0/24"
# Per-miner backend poll cadence. Bumped from 5 s → 15 s: SSH-backed
# backends (stock / BraiinsOS) do paramiko crypto in a thread pool, and
# that crypto holds the GIL — a tight 5 s loop over a handful of miners
# was enough to starve the Textual render thread. 15 s is plenty fresh
# for a dashboard and leaves the event loop room to breathe.
DEFAULT_POLL_INTERVAL_S = 15.0
DEFAULT_SCAN_TIMEOUT_S = 1.0
DEFAULT_SCAN_CONCURRENCY = 50
# Max concurrent backend reads. Lowered 8 → 3 for the same GIL reason —
# at most three paramiko handshakes fighting the render thread at once.
DEFAULT_BACKEND_CONCURRENCY = 3
DEFAULT_EVENT_LOG_SIZE = 200
DEFAULT_POOL_ROTATION_S = 5.0
DEFAULT_NETSTATS_INTERVAL_S = 60.0
# Auto-discovery is OFF by default: launching the TUI no longer fires an
# unprompted /24 scan + poll storm. Press ``R`` to scan, or pass
# ``--targets`` (which always populates immediately) / ``--auto-scan``.
DEFAULT_AUTO_SCAN = False


@dataclass
class _LiveConfig:
    """Frozen-at-construction config bundle for the live source."""

    scan_range: Optional[str] = ""
    targets: tuple[str, ...] = ()
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S
    scan_timeout_s: float = DEFAULT_SCAN_TIMEOUT_S
    scan_concurrency: int = DEFAULT_SCAN_CONCURRENCY
    backend_concurrency: int = DEFAULT_BACKEND_CONCURRENCY
    enable_net_stats: bool = True
    netstats_interval_s: float = DEFAULT_NETSTATS_INTERVAL_S
    event_log_size: int = DEFAULT_EVENT_LOG_SIZE
    pool_rotation_s: float = DEFAULT_POOL_ROTATION_S
    auto_scan: bool = DEFAULT_AUTO_SCAN


def _ts(now: datetime | None = None) -> str:
    d = now or datetime.now()
    return f"[{d.hour:02d}:{d.minute:02d}:{d.second:02d}]"


class LiveMinerDataSource:
    """Real-network data source for the TUI.

    Construct with kwargs (everything optional, sane defaults). Call
    :meth:`start` once an event loop is running (the Textual app does
    this in ``on_mount``); call :meth:`stop` on shutdown. The Textual
    screen treats this object exactly like :class:`MockDataSource`.
    """

    LOG_BUFFER_SIZE: int = DEFAULT_EVENT_LOG_SIZE

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def __init__(
        self,
        *,
        scan_range: Optional[str] = None,
        targets: Iterable[str] | None = None,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        scan_timeout_s: float = DEFAULT_SCAN_TIMEOUT_S,
        scan_concurrency: int = DEFAULT_SCAN_CONCURRENCY,
        backend_concurrency: int = DEFAULT_BACKEND_CONCURRENCY,
        enable_net_stats: bool = True,
        netstats_interval_s: float = DEFAULT_NETSTATS_INTERVAL_S,
        event_log_size: int = DEFAULT_EVENT_LOG_SIZE,
        pool_rotation_s: float = DEFAULT_POOL_ROTATION_S,
        auto_scan: bool = DEFAULT_AUTO_SCAN,
        netstats_client: NetworkStatsClient | None = None,
        # Optional injection points used by tests / future plug-ins.
        scanner: Optional[Callable] = None,
        detector: Optional[Callable] = None,
        backend_factory: Optional[Callable] = None,
    ) -> None:
        target_tuple = tuple(t for t in (targets or ()) if t)
        self._cfg = _LiveConfig(
            scan_range=None if target_tuple else (scan_range or ""),
            targets=target_tuple,
            poll_interval_s=poll_interval_s,
            scan_timeout_s=scan_timeout_s,
            scan_concurrency=scan_concurrency,
            backend_concurrency=backend_concurrency,
            enable_net_stats=enable_net_stats,
            netstats_interval_s=netstats_interval_s,
            event_log_size=event_log_size,
            pool_rotation_s=pool_rotation_s,
            # An explicit --targets list is always populated immediately;
            # only an open-ended CIDR scan honours the auto_scan gate.
            auto_scan=bool(auto_scan) or bool(target_tuple),
        )
        self._netstats = netstats_client or NetworkStatsClient(
            ttl_seconds=netstats_interval_s,
        )
        # Pluggable seams (default to real implementations, looked up
        # lazily so import order can't bite us).
        self._scanner = scanner
        self._detector = detector
        self._backend_factory = backend_factory

        # --- Display-shape state (read by screen via Protocol methods) -
        self._pool_display = PoolInfo(
            host="—",
            worker="—",
            wallet="—",
            wallet_hidden=True,
            difficulty="—",
            latency_ms=0,
        )
        self._stats_display = Stats(
            hashrate_ths=0.0,
            accepted=0,
            rejected=0,
            block_height=0,
            revenue_per_day_usd=0.0,
        )
        self._devices_display: list[DisplayMiner] = []
        self._log: deque[LogLine] = deque(maxlen=event_log_size)
        self._greetz_pos = 0

        # --- Live-data state (updated from background tasks) -----------
        # Lock around mutations so the tick methods on the event-loop
        # thread can take consistent snapshots even though writes are
        # also event-loop scheduled. We use a thread.Lock anyway for
        # belt-and-braces on Textual's worker-thread scheduling.
        self._state_lock = threading.Lock()
        # Shared backend-poll concurrency gate. Created lazily on the
        # event loop and reused by BOTH the poll loop and manual
        # ``add_target`` kicks so a burst of manual adds can't spawn
        # unbounded paramiko handshakes (the GIL-starvation vector the
        # ``backend_concurrency`` cap exists to prevent).
        self._poll_sem: asyncio.Semaphore | None = None
        # Discovery progress, surfaced to the status strip via
        # get_discovery_status(). The strip consumes this seam already
        # (screens/main._discovery_snapshot); without a producer the
        # "scanning…/last scan Nm ago" branches were dead.
        self._scanning: bool = False
        self._scan_target: str = ""
        self._last_scan_ts: float | None = None
        self._discovered_ips: list[str] = []
        # ip -> last known core Miner (after detect + backend reads).
        self._miners: dict[str, object] = {}
        # ip -> last error string (per-target).
        self._miner_errors: dict[str, str] = {}
        # THE DROP — per-miner accepted/rejected share counters from the
        # *previous* poll. When a miner's ``status.accepted`` rises above
        # its tracked value we emit a ``kind="accepted"`` LogLine — the
        # canonical signal both DROP triggers (main.py / fleet_map.py)
        # already consume. ``None`` means "no baseline yet"; the first
        # poll only records the baseline so a fleet that's already been
        # mining for hours doesn't false-fire THE DROP on its standing
        # accepted count. A counter reset (miner reboot / re-detect) is
        # treated as a new baseline, not a (negative) "rise". The rejected
        # tracker drives a SILENT visual-only ``kind="rejected"`` line
        # (operator decision: no sting, no flash — just a distinct glyph).
        self._prev_accepted: dict[str, Optional[int]] = {}
        self._prev_rejected: dict[str, Optional[int]] = {}
        # Unique pools list (for MIXED rotation).
        self._unique_pools: list[tuple[str, str]] = []  # (url, worker)
        self._pool_rotation_index: int = 0
        self._pool_last_rotation_ts: float = 0.0

        # Async task handles + control flags.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._tasks: list[asyncio.Task] = []
        self._rescan_event: asyncio.Event | None = None
        self._paused: bool = False
        self._started: bool = False
        self._stopping: bool = False

        # Bootstrap log line.
        if self._cfg.auto_scan:
            self._push_log(
                "dcent_toolbox tui — live data source ready, "
                "waiting for discovery..."
            )
        else:
            self._push_log(
                "dcent_toolbox tui — live data source ready. "
                "Auto-discovery is OFF — press R to scan neighbours "
                f"({self._cfg.scan_range or 'ARP/UDP, then presence-probe'})."
            )

    # ------------------------------------------------------------------
    # Lazy-loaded seams. Imports happen here so module import time stays
    # cheap (the CLI imports this even in --mock mode).
    # ------------------------------------------------------------------

    def _resolve_scanner(self):
        if self._scanner is not None:
            return self._scanner
        from dcent_toolbox.core.scanner import scan_network
        return scan_network

    def _resolve_detector(self):
        if self._detector is not None:
            return self._detector
        from dcent_toolbox.core.detector import detect_firmware
        return detect_firmware

    def _resolve_backend_factory(self):
        if self._backend_factory is not None:
            return self._backend_factory
        from dcent_toolbox.backends import get_backend
        return get_backend

    # ------------------------------------------------------------------
    # Protocol — read-only accessors used by the screen
    # ------------------------------------------------------------------

    def pool(self) -> PoolInfo:
        return self._pool_display

    def stats(self) -> Stats:
        return self._stats_display

    def devices(self) -> list[DisplayMiner]:
        with self._state_lock:
            return list(self._devices_display)

    def firmware_for_target(self, target: str) -> str | None:
        """Best-effort firmware-type lookup for a target label.

        Feeds the DeviceActionMenu firmware filter. ``target``
        may be a bare IP (``"192.168.1.139"``) or an IP·model label
        (``"192.168.1.139 · Antminer S19j Pro"``); we strip the model
        portion if present.

        Returns the canonical string value of the miner's FirmwareType
        (``"stock"``, ``"vnish"``, ``"bitaxe"``, ...) or ``None`` if the
        miner is not in the cache or its firmware hasn't been
        fingerprinted yet.
        """
        ip = target.split(" · ", 1)[0].strip() if target else ""
        if not ip:
            return None
        with self._state_lock:
            miner = self._miners.get(ip)
        if miner is None:
            return None
        from dcent_toolbox.core.miner import FirmwareType
        fw = getattr(miner, "firmware", None)
        if isinstance(fw, FirmwareType):
            if fw == FirmwareType.UNKNOWN:
                return None
            return fw.value
        if isinstance(fw, str) and fw and fw != "unknown":
            return fw
        return None

    def log_lines(self) -> list[LogLine]:
        with self._state_lock:
            return list(self._log)

    def greetz(self) -> str:
        from ..assets.logo import GREETZ_TEXT
        return GREETZ_TEXT

    def greetz_window(self, width: int) -> str:
        from ..assets.logo import GREETZ_TEXT
        t = GREETZ_TEXT
        n = len(t)
        return "".join(t[(self._greetz_pos + i) % n] for i in range(width))

    # ------------------------------------------------------------------
    # Protocol — tick callbacks. The screen calls these from
    # ``set_interval``; they're pure display-side state.
    # ------------------------------------------------------------------

    def tick_stats(self) -> None:
        """Recompute the STATS panel from current in-memory live data."""
        self._refresh_stats_display()

    def tick_log(self) -> None:
        """Live source pushes log lines from background tasks, so the
        per-tick callback only needs to nudge the display. We
        intentionally do nothing here — events arrive on their own
        schedule. The screen's `set_interval` still calls this so the
        rendered widget refreshes if a new line landed since the last
        paint.
        """
        return None

    def tick_greetz(self) -> None:
        from ..assets.logo import GREETZ_TEXT
        self._greetz_pos = (self._greetz_pos + 1) % len(GREETZ_TEXT)

    def next_log_delay_ms(self) -> int:
        """Match the mock cadence — the screen re-paints the log on
        every tick, even if there's no new line."""
        return 1200

    # ------------------------------------------------------------------
    # Lifecycle — called by the Textual app on mount/unmount
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Spawn background tasks on the current event loop."""
        if self._started:
            return
        try:
            # get_event_loop() is deprecated in 3.12+ and warns when no
            # running loop exists. asyncio.create_task() below requires
            # a running loop anyway, so capture *that*.
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._rescan_event = asyncio.Event()
        self._tasks = [
            asyncio.create_task(
                self._discovery_loop(), name="live-discovery"
            ),
            asyncio.create_task(
                self._poll_loop(), name="live-poll"
            ),
            asyncio.create_task(
                self._pool_rotation_loop(), name="live-pool-rotation"
            ),
        ]
        if self._cfg.enable_net_stats:
            self._tasks.append(
                asyncio.create_task(
                    self._netstats_loop(), name="live-netstats"
                )
            )
        self._started = True

    async def aclose(self) -> None:
        """Cancel background tasks and shut down the HTTP client."""
        self._stopping = True
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        self._tasks = []
        try:
            await self._netstats.aclose()
        except Exception:  # noqa: BLE001
            pass
        self._started = False

    # ------------------------------------------------------------------
    # Public control hooks (bound to keys + rescan/pause F-bar)
    # ------------------------------------------------------------------

    def rescan(self) -> None:
        """Trigger an immediate discovery cycle. Safe to call from any
        thread (Textual key handlers run on the event-loop thread)."""
        if self._rescan_event is None:
            return
        loop = self._loop
        ev = self._rescan_event
        if loop is None:
            return
        loop.call_soon_threadsafe(ev.set)
        self._push_log("rescan triggered by user")

    def get_discovery_status(self) -> dict:
        """Snapshot discovery + poll state for the status strip.

        The strip (screens/main._discovery_snapshot) prefers this seam.
        Returns the keys it consumes: ``scanning`` / ``scan_target`` /
        ``last_scan_minutes`` / ``poll_interval_s`` / ``paused`` /
        ``miner_errors``. Never raises — the strip is decorative.
        """
        last_min: Optional[float] = None
        if self._last_scan_ts is not None:
            last_min = max(0.0, (time.time() - self._last_scan_ts) / 60.0)
        with self._state_lock:
            errors = len(self._miner_errors)
        return {
            "scanning": self._scanning,
            "scan_target": self._scan_target,
            "last_scan_minutes": last_min,
            "poll_interval_s": self._cfg.poll_interval_s,
            "paused": self._paused,
            "miner_errors": errors,
        }

    def add_target(self, ip: str) -> bool:
        """Manually add a host to the polled set without a scan.

        The host is seeded as an UNKNOWN miner; the next poll cycle runs
        firmware detection against it and the backend read populates its
        row. Safe to call from the event-loop thread (Textual key
        handlers). Returns False if *ip* is blank or already tracked.
        """
        ip = (ip or "").strip()
        if not ip:
            return False
        from dcent_toolbox.core.miner import Miner as CoreMiner

        with self._state_lock:
            if ip in self._discovered_ips:
                self._push_log(f"{ip} already tracked")
                return False
            self._discovered_ips = list(self._discovered_ips) + [ip]
            # Seed a bare miner so the poll loop detects + reads it. A
            # manually-added host is trusted as a miner by the operator,
            # so it is exempt from the scan-time confirmed_miner filter.
            if ip not in self._miners:
                m = CoreMiner(ip=ip)
                m.confirmed_miner = True
                self._miners[ip] = m
        self._push_log(f"added {ip} manually — detecting on next poll")
        # Kick an immediate poll if the loop is running.
        loop = self._loop
        if loop is not None:
            try:
                loop.call_soon_threadsafe(
                    lambda: self._loop.create_task(
                        self._poll_one(ip, self._get_poll_sem())
                    )
                )
            except Exception:  # noqa: BLE001
                pass
        return True

    def toggle_pause(self) -> bool:
        """Toggle polling pause. Returns the new paused state."""
        self._paused = not self._paused
        self._push_log(
            "polling PAUSED — press P to resume"
            if self._paused else "polling RESUMED"
        )
        return self._paused

    @property
    def paused(self) -> bool:
        return self._paused

    # ------------------------------------------------------------------
    # Background tasks
    # ------------------------------------------------------------------

    async def _discovery_loop(self) -> None:
        """Either fixed-target population OR rescan-on-demand.

        Initial discovery only runs when ``auto_scan`` is set (or a fixed
        ``--targets`` list was given, which forces it on at construction).
        Otherwise the TUI boots empty and the operator presses ``R``.
        """
        if self._cfg.auto_scan:
            await self._run_discovery()
        # Wait for rescan triggers (no automatic re-scanning — the user
        # rescans manually via the `R` binding).
        while not self._stopping:
            try:
                if self._rescan_event is not None:
                    await self._rescan_event.wait()
                    self._rescan_event.clear()
                else:
                    await asyncio.sleep(60.0)
                if self._stopping:
                    return
                await self._run_discovery()
            except asyncio.CancelledError:
                return
            except Exception as exc:  # noqa: BLE001
                self._push_log(f"discovery loop error: {exc}", kind="error")
                await asyncio.sleep(2.0)

    async def _run_discovery(self) -> None:
        """One discovery pass: targets list OR scan, then update IPs."""
        if self._cfg.targets:
            ips = list(self._cfg.targets)
            self._push_log(
                f"using fixed target list ({len(ips)} host"
                f"{'s' if len(ips) != 1 else ''})"
            )
            with self._state_lock:
                self._discovered_ips = ips
            return

        from dcent_toolbox.core.lan_discovery import neighbour_first_identify
        from dcent_toolbox.utils.network import local_default_cidr

        cidr = self._cfg.scan_range
        if not cidr or cidr == DEFAULT_CIDR:
            cidr = local_default_cidr()
        self._scanning = True
        try:
            if self._scanner is not None:
                scan_fn = self._resolve_scanner()
                self._scan_target = cidr
                miners = await scan_fn(
                    cidr,
                    timeout=self._cfg.scan_timeout_s,
                    concurrency=self._cfg.scan_concurrency,
                    identify=True,
                    miners_only=True,
                )
            else:
                miners, found = await neighbour_first_identify(
                    fallback_cidr=cidr,
                    timeout=self._cfg.scan_timeout_s,
                    concurrency=self._cfg.scan_concurrency,
                    identify=True,
                    miners_only=True,
                )
                ips = list(found.ips())
                self._scan_target = (
                    ",".join(ips) if ips else f"presence-probe:{cidr}"
                )
                self._push_log(f"neighbour-first discover ({found.reason})")
        except Exception as exc:  # noqa: BLE001
            self._push_log(f"scan failed: {exc}", kind="error")
            return
        finally:
            self._scanning = False
            self._last_scan_ts = time.time()

        ips = []
        for m in miners:
            ip = getattr(m, "ip", None)
            if not ip:
                continue
            fw = getattr(getattr(m, "firmware", None), "value", "unknown")
            self._push_log(f"found {ip} {fw}")
            ips.append(ip)
            # Seed the core-miner cache so poll cycles don't need to
            # re-detect immediately.
            with self._state_lock:
                self._miners[ip] = m

        if not ips:
            self._push_log("no miners found")

        with self._state_lock:
            self._discovered_ips = ips

    def _get_poll_sem(self) -> asyncio.Semaphore:
        """Return the shared backend-poll semaphore, creating it lazily.

        Created on first use from the event-loop thread so both the poll
        loop and manual ``add_target`` kicks share one concurrency cap.
        """
        if self._poll_sem is None:
            self._poll_sem = asyncio.Semaphore(
                max(1, self._cfg.backend_concurrency)
            )
        return self._poll_sem

    async def _poll_loop(self) -> None:
        """Repeatedly poll every discovered miner via its backend."""
        sem = self._get_poll_sem()
        while not self._stopping:
            try:
                if self._paused:
                    await asyncio.sleep(0.5)
                    continue
                with self._state_lock:
                    ips = list(self._discovered_ips)
                if ips:
                    await asyncio.gather(
                        *(self._poll_one(ip, sem) for ip in ips),
                        return_exceptions=True,
                    )
                    self._rebuild_displays()
                await asyncio.sleep(self._cfg.poll_interval_s)
            except asyncio.CancelledError:
                return
            except Exception as exc:  # noqa: BLE001
                self._push_log(f"poll loop error: {exc}", kind="error")
                await asyncio.sleep(2.0)

    async def _poll_one(self, ip: str, sem: asyncio.Semaphore) -> None:
        """Detect + read info/status/pools for one miner."""
        async with sem:
            try:
                miner = self._get_or_make_core_miner(ip)
                detect_fn = self._resolve_detector()
                # Detection only re-runs if firmware is still UNKNOWN —
                # avoids hammering hosts that are already classified.
                if _is_unknown_firmware(miner):
                    await detect_fn(miner)
                backend_fn = self._resolve_backend_factory()
                backend = backend_fn(miner)
                await backend.get_info(miner)
                miner.status = await backend.get_status(miner)
                miner.pools = await backend.get_pools(miner)
                with self._state_lock:
                    self._miners[ip] = miner
                    self._miner_errors.pop(ip, None)
                self._log_poll_success(miner)
            except Exception as exc:  # noqa: BLE001
                msg = str(exc) or exc.__class__.__name__
                with self._state_lock:
                    self._miner_errors[ip] = msg
                self._push_log(f"{ip} backend error: {msg}", kind="error")

    def _get_or_make_core_miner(self, ip: str):
        from dcent_toolbox.core.miner import Miner as CoreMiner
        with self._state_lock:
            cached = self._miners.get(ip)
        if cached is not None:
            return cached
        return CoreMiner(ip=ip)

    def _log_poll_success(self, miner) -> None:
        """Translate a successful poll to one human-readable log line."""
        status = getattr(miner, "status", None)
        if status is None:
            return
        hashrate_ghs = getattr(status, "hashrate_ghs", 0.0) or 0.0
        temps = getattr(status, "temps", []) or []
        temp_part = ""
        if temps:
            try:
                temp_part = f" temp={max(float(t) for t in temps):.0f}°C"
            except Exception:  # noqa: BLE001
                pass
        self._push_log(
            f"{miner.ip} hashrate={hashrate_ghs / 1000.0:.1f} TH/s{temp_part}"
        )
        # Pool config gets its own line so operators see when one
        # changed under them.
        pools = getattr(miner, "pools", []) or []
        if pools:
            p = pools[0]
            self._push_log(
                f"pool: {p.url} worker={p.worker}"
            )
        # THE DROP on REAL hardware. Emit a canonical
        # ``kind="accepted"`` LogLine when this miner's accepted-share
        # count rose since the last successful poll. Both DROP triggers
        # (main.py::_drain_accepted_drop / fleet_map.py::
        # _drain_accepted_share_events) classify on that kind via the
        # shared data._kind_is_accepted — this is the missing source→line
        # connection that left THE DROP mock-only.
        self._emit_share_count_lines(miner, status)

    def _emit_share_count_lines(self, miner, status) -> None:
        """Emit accepted / rejected LogLines on per-miner count rises.

        * ``status.accepted`` rises  → one ``kind="accepted"`` line (THE
          DROP — copper-flash + sting + ``▲`` glyph downstream).
        * ``status.rejected`` rises but accepted did NOT → one
          ``kind="rejected"`` line. **SILENT visual-only** by operator
          decision: this never reaches a sting/flash hook (the classifier
          ``_kind_is_accepted`` returns False for ``kind="rejected"``);
          it only renders a distinct non-celebratory glyph/colour.

        First observation for an IP only records the baseline (no
        false-fire on a fleet that's been mining for hours). A counter
        going *backwards* (miner reboot / re-detect) re-baselines rather
        than firing. Never raises — share-count telemetry is best-effort
        and must not break the poll loop.
        """
        try:
            ip = getattr(miner, "ip", None)
            if not ip:
                return
            accepted_raw = getattr(status, "accepted", None)
            rejected_raw = getattr(status, "rejected", None)
            accepted = (
                int(accepted_raw) if accepted_raw is not None else None
            )
            rejected = (
                int(rejected_raw) if rejected_raw is not None else None
            )
        except Exception:  # noqa: BLE001 — telemetry must not break polls
            return

        accepted_rose = False
        if accepted is not None:
            prev_a = self._prev_accepted.get(ip)
            if prev_a is not None and accepted > prev_a:
                accepted_rose = True
                delta = accepted - prev_a
                self._push_log(
                    f"{ip} accepted share #{accepted}"
                    + (f" (+{delta})" if delta > 1 else ""),
                    kind="accepted",
                )
            # Record/refresh the baseline (also re-baselines on a reset:
            # if accepted < prev_a we silently adopt the new lower value
            # instead of firing a bogus "rise").
            self._prev_accepted[ip] = accepted

        if rejected is not None:
            prev_r = self._prev_rejected.get(ip)
            if (
                prev_r is not None
                and rejected > prev_r
                and not accepted_rose
            ):
                # SILENT visual-only — no sting, no flash. The shared
                # classifier keeps kind="rejected" out of the accepted
                # path, so this only colours/glyphs the line.
                delta = rejected - prev_r
                self._push_log(
                    f"{ip} rejected share #{rejected}"
                    + (f" (+{delta})" if delta > 1 else ""),
                    kind="rejected",
                )
            self._prev_rejected[ip] = rejected

    async def _netstats_loop(self) -> None:
        """Refresh public network stats on the netstats TTL cadence."""
        # First refresh runs immediately on start so the panel doesn't
        # sit at "—" for 60 s.
        while not self._stopping:
            try:
                await self._netstats.refresh()
                self._refresh_stats_display()
                bh = self._netstats.stats.block_height
                price = self._netstats.stats.btc_price_usd
                if bh is not None or price is not None:
                    bh_str = f"#{bh}" if bh is not None else "—"
                    price_str = f"${price:,.0f}" if price is not None else "—"
                    self._push_log(f"block {bh_str} · BTC {price_str}")
                await asyncio.sleep(self._cfg.netstats_interval_s)
            except asyncio.CancelledError:
                return
            except Exception as exc:  # noqa: BLE001
                self._push_log(f"netstats error: {exc}", kind="error")
                await asyncio.sleep(self._cfg.netstats_interval_s)

    async def _pool_rotation_loop(self) -> None:
        """Cycle the displayed pool every N seconds when MIXED."""
        while not self._stopping:
            try:
                await asyncio.sleep(self._cfg.pool_rotation_s)
                with self._state_lock:
                    n = len(self._unique_pools)
                if n > 1:
                    self._pool_rotation_index = (
                        (self._pool_rotation_index + 1) % n
                    )
                    self._rebuild_pool_display()
            except asyncio.CancelledError:
                return
            except Exception as exc:  # noqa: BLE001
                self._push_log(
                    f"pool rotation error: {exc}", kind="error"
                )

    # ------------------------------------------------------------------
    # State rebuilds (display-shape projection from live data)
    # ------------------------------------------------------------------

    def _rebuild_displays(self) -> None:
        self._rebuild_devices_display()
        self._rebuild_pool_aggregate()
        self._rebuild_pool_display()
        self._refresh_stats_display()

    def _rebuild_devices_display(self) -> None:
        from dcent_toolbox.core.miner import FirmwareType
        with self._state_lock:
            ips = list(self._discovered_ips)
            miners = {ip: self._miners.get(ip) for ip in ips}
        rows: list[DisplayMiner] = []
        for slot, ip in enumerate(ips):
            miner = miners.get(ip)
            if miner is None:
                rows.append(DisplayMiner(
                    slot=slot,
                    name=ip,
                    hashrate_ths=0.0,
                    temp_c=0,
                    utilization=0,
                    mining=False,
                    firmware="unknown",
                ))
                continue
            status = getattr(miner, "status", None)
            hashrate_ghs = (
                getattr(status, "hashrate_ghs", 0.0) if status else 0.0
            ) or 0.0
            temps = (
                getattr(status, "temps", []) if status else []
            ) or []
            temp_c = 0
            if temps:
                try:
                    temp_c = int(round(max(float(t) for t in temps)))
                except Exception:  # noqa: BLE001
                    temp_c = 0
            # Utilization = hashrate / expected nominal. We don't know
            # the nominal here so fall back to a hashrate-scaled
            # heuristic capped at 100 — keeps the bar honest.
            ths = hashrate_ghs / 1000.0
            utilization = min(100, int(ths * 100 / 300.0)) if ths > 0 else 0
            model = getattr(miner, "model", "") or ""
            name = f"{ip} · {model}" if model else ip
            fw = getattr(miner, "firmware", None)
            if isinstance(fw, FirmwareType):
                fw_val = fw.value
            elif fw:
                fw_val = str(fw)
            else:
                fw_val = "unknown"
            mining = ths > 0 and fw is not FirmwareType.UNKNOWN
            rows.append(DisplayMiner(
                slot=slot,
                name=name,
                hashrate_ths=round(ths, 1),
                temp_c=temp_c,
                utilization=utilization,
                mining=mining,
                firmware=fw_val,
            ))
        with self._state_lock:
            self._devices_display = rows

    def _rebuild_pool_aggregate(self) -> None:
        """Detect unique (url, worker_prefix) pairs across the fleet."""
        with self._state_lock:
            miners = list(self._miners.values())
        unique: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for m in miners:
            pools = getattr(m, "pools", []) or []
            if not pools:
                continue
            p = pools[0]
            worker_prefix = (p.worker or "").split(".")[0]
            key = (p.url or "", worker_prefix)
            if key in seen:
                continue
            seen.add(key)
            unique.append(key)
        with self._state_lock:
            self._unique_pools = unique
            if self._pool_rotation_index >= max(1, len(unique)):
                self._pool_rotation_index = 0

    def _rebuild_pool_display(self) -> None:
        with self._state_lock:
            unique = list(self._unique_pools)
            idx = self._pool_rotation_index
            miners = list(self._miners.values())
        if not unique:
            self._pool_display = PoolInfo(
                host="—",
                worker="—",
                wallet="—",
                wallet_hidden=True,
                difficulty="—",
                latency_ms=0,
            )
            return

        if len(unique) == 1:
            url, worker = unique[0]
            full_worker = self._first_full_worker(miners, url) or worker
            self._pool_display = PoolInfo(
                host=url or "—",
                worker=full_worker or "—",
                wallet="—",
                wallet_hidden=True,
                difficulty=self._format_difficulty(),
                latency_ms=0,
            )
            return

        # MIXED case
        idx = idx % len(unique)
        url, worker = unique[idx]
        full_worker = self._first_full_worker(miners, url) or worker
        marker = f"MIXED · {len(unique)} pools [{idx + 1}/{len(unique)}]"
        self._pool_display = PoolInfo(
            host=f"{url}  ({marker})" if url else marker,
            worker=full_worker or "—",
            wallet="—",
            wallet_hidden=True,
            difficulty=self._format_difficulty(),
            latency_ms=0,
        )

    def _first_full_worker(self, miners: list, target_url: str) -> str:
        for m in miners:
            pools = getattr(m, "pools", []) or []
            if not pools:
                continue
            p = pools[0]
            if (p.url or "") == target_url:
                return p.worker or ""
        return ""

    def _format_difficulty(self) -> str:
        d = self._netstats.stats.difficulty
        if d is None:
            return "—"
        if d >= 1e12:
            return f"{d / 1e12:.2f}T"
        if d >= 1e9:
            return f"{d / 1e9:.2f}G"
        return f"{d:.0f}"

    def _refresh_stats_display(self) -> None:
        with self._state_lock:
            devices = list(self._devices_display)
            miners = list(self._miners.values())
        total_ths = sum(d.hashrate_ths for d in devices)
        accepted = 0
        rejected = 0
        for m in miners:
            status = getattr(m, "status", None)
            if status is None:
                continue
            accepted += int(getattr(status, "accepted", 0) or 0)
            rejected += int(getattr(status, "rejected", 0) or 0)
        revenue = self._netstats.revenue_per_day_usd(total_ths)
        bh = self._netstats.stats.block_height or 0
        # Stats dataclass has no explicit "None" — we leave 0 / 0.0 in
        # and the renderer prints "—" via the dash branch in main.py
        # if the value is unknown. For now we let it render as 0 and
        # call that out via the LIVE OUTPUT log lines.
        self._stats_display = Stats(
            hashrate_ths=round(total_ths, 1),
            accepted=accepted,
            rejected=rejected,
            block_height=bh,
            revenue_per_day_usd=round(revenue or 0.0, 2),
        )

    # ------------------------------------------------------------------
    # Log helpers
    # ------------------------------------------------------------------

    def _push_log(self, text: str, *, kind: str = "info") -> None:
        with self._state_lock:
            self._log.append(LogLine(timestamp=_ts(), text=text, kind=kind))


def _is_unknown_firmware(miner) -> bool:
    """True when a core Miner's firmware is still ``UNKNOWN``.

    Wrapped so tests that pass plain stubs don't need to import the
    enum to set ``firmware`` correctly.
    """
    from dcent_toolbox.core.miner import FirmwareType
    return getattr(miner, "firmware", None) in (
        None, FirmwareType.UNKNOWN
    )


__all__ = [
    "LiveMinerDataSource",
    "DEFAULT_CIDR",
    "DEFAULT_POLL_INTERVAL_S",
    "DEFAULT_BACKEND_CONCURRENCY",
    "DEFAULT_EVENT_LOG_SIZE",
    "DEFAULT_POOL_ROTATION_S",
    "DEFAULT_NETSTATS_INTERVAL_S",
    "DEFAULT_AUTO_SCAN",
]
