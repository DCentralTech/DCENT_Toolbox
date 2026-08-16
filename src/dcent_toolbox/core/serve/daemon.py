# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Headless host-side fleet daemon for ``dcent serve``.

Responsibilities
----------------

1. **Discover** the fleet (``core.scanner.scan_network``) — optionally
   once at startup, then refresh on an interval. Static ``--targets``
   skip discovery.
2. **Poll** every known miner concurrently via its backend
   (``backends.get_backend`` → ``get_info`` / ``get_status`` /
   ``get_pools``), mirroring the per-miner sequence the TUI uses
   (``tui/sources/live.py::_poll_one``) but headless and copied here so
   the serve loop never imports ``tui/`` (avoids cross-wave contention).
3. **Snapshot** the result into ``{ip: MinerSnapshot}`` shared state that
   the metrics exporter and the rules scheduler both read.
4. **Run the rules engine** each tick: build an
   :class:`~dcent_toolbox.core.rules.engine.EvaluationContext` from the
   live snapshots (via :class:`_SnapshotTelemetryProvider`), tick the
   :class:`~dcent_toolbox.core.rules.scheduler.Scheduler`, and surface
   fires through the existing :class:`DefaultActionDispatcher` (which
   already redacts secrets) — no new notification code.
5. **Serve** ``GET /metrics`` (Prometheus text) + ``GET /status`` (JSON)
   on a stdlib :class:`http.server.ThreadingHTTPServer`, bound to
   ``127.0.0.1`` by default.

Everything heavy (scanner / detector / backends / scheduler) is injected
through the constructor so unit tests can mock it with no network, no
miners, and no external alert calls.

The daemon is deliberately self-contained: import-light at module load
(no ``prometheus_client`` / ``aiohttp``), reuses the always-available
hand-rolled exporter in :mod:`dcent_toolbox.core.serve.metrics`.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from dcent_toolbox.core.serve.metrics import (
    CONTENT_TYPE_LATEST,
    MinerSnapshot,
    render_metrics,
)

# Defaults — chosen to match the rest of the toolbox conventions.
DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 9833  # mnemonic: 9-8-3-3 ~ "DCEE"; outside the well-known range
DEFAULT_SCAN = ""  # neighbour-first; explicit CIDR is presence fallback only
DEFAULT_POLL_INTERVAL_S = 30.0
# Discovery is cheaper than per-miner SSH polls but still floods the LAN;
# default to a slow rescan so a fixed fleet isn't re-scanned every poll.
DEFAULT_DISCOVERY_INTERVAL_S = 900.0  # 15 min
# SSH-backed backends hold the GIL in paramiko threads — keep the
# concurrency low (matches the TUI's deliberately-low cap) so the poll
# loop never starves the HTTP server thread.
DEFAULT_BACKEND_CONCURRENCY = 4
DEFAULT_SCAN_CONCURRENCY = 50
DEFAULT_SCAN_TIMEOUT_S = 1.0
DEFAULT_RULES_TICK_INTERVAL_S = 60.0


# ---------------------------------------------------------------------------
# Injectable seams (so tests never touch the network)
# ---------------------------------------------------------------------------

# scan(network, *, concurrency, timeout, miners_only) -> list[Miner-like]
ScanFn = Callable[..., Awaitable[list]]
# detect(miner) -> None  (populates firmware in place)
DetectFn = Callable[[Any], Awaitable[Any]]
# backend_factory(miner) -> backend with async get_info/get_status/get_pools
BackendFactory = Callable[[Any], Any]


@dataclass
class ServeConfig:
    """Operator-facing configuration for the serve daemon."""

    bind: str = DEFAULT_BIND
    port: int = DEFAULT_PORT
    scan_network: str = DEFAULT_SCAN
    targets: list[str] = field(default_factory=list)
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S
    discovery_interval_s: float = DEFAULT_DISCOVERY_INTERVAL_S
    backend_concurrency: int = DEFAULT_BACKEND_CONCURRENCY
    scan_concurrency: int = DEFAULT_SCAN_CONCURRENCY
    scan_timeout_s: float = DEFAULT_SCAN_TIMEOUT_S
    enable_rules: bool = True
    rules_tick_interval_s: float = DEFAULT_RULES_TICK_INTERVAL_S


# ---------------------------------------------------------------------------
# Default IO seams resolved lazily (kept out of module import for clean
# wheel smoke + so `register()` never pulls the backend stack)
# ---------------------------------------------------------------------------


def _default_scan() -> ScanFn:
    from dcent_toolbox.core.fleet_discovery import is_neighbour_first_range
    from dcent_toolbox.core.lan_discovery import neighbour_first_identify
    from dcent_toolbox.utils.network import local_default_cidr

    async def _scan(network: str, *, concurrency: int, timeout: float, miners_only: bool):
        fallback = (
            local_default_cidr()
            if is_neighbour_first_range(network)
            else (network or local_default_cidr())
        )
        miners, _found = await neighbour_first_identify(
            fallback_cidr=fallback,
            timeout=timeout,
            concurrency=concurrency,
            identify=True,
            miners_only=miners_only,
        )
        return miners

    return _scan


def _default_detect() -> DetectFn:
    from dcent_toolbox.core.detector import detect_firmware

    async def _detect(miner):
        return await detect_firmware(miner)

    return _detect


def _default_backend_factory() -> BackendFactory:
    from dcent_toolbox.backends import get_backend

    return get_backend


def _make_core_miner(ip: str):
    from dcent_toolbox.core.miner import Miner

    return Miner(ip=ip)


def _is_unknown_firmware(miner: Any) -> bool:
    fw = getattr(miner, "firmware", None)
    return fw is None or str(getattr(fw, "value", fw)).lower() in ("", "unknown")


def _snapshot_from_miner(miner: Any, *, online: bool, error: str = "") -> MinerSnapshot:
    """Build a :class:`MinerSnapshot` from a core ``Miner`` (duck-typed)."""
    fw = getattr(miner, "firmware", None)
    fw_str = str(getattr(fw, "value", fw) or "unknown")
    status = getattr(miner, "status", None)
    pools = getattr(miner, "pools", None) or []
    pool_url = ""
    if pools:
        pool_url = str(getattr(pools[0], "url", "") or "")
    snap = MinerSnapshot(
        ip=str(getattr(miner, "ip", "")),
        model=str(getattr(miner, "model", "") or ""),
        firmware=fw_str,
        online=online,
        pool_url=pool_url,
        last_error=error,
    )
    if status is not None:
        snap.hashrate_ghs = float(getattr(status, "hashrate_ghs", 0.0) or 0.0)
        snap.accepted = int(getattr(status, "accepted", 0) or 0)
        snap.rejected = int(getattr(status, "rejected", 0) or 0)
        snap.hw_errors = int(getattr(status, "hw_errors", 0) or 0)
        snap.uptime_s = int(getattr(status, "uptime", 0) or 0)
        snap.power_w = float(getattr(status, "power_w", 0.0) or 0.0)
        snap.temps = [float(t) for t in (getattr(status, "temps", None) or [])]
        snap.fan_speeds = [int(f) for f in (getattr(status, "fan_speeds", None) or [])]
    return snap


# ---------------------------------------------------------------------------
# Telemetry adapter — bridges live snapshots into the rules engine
# ---------------------------------------------------------------------------


class _SnapshotTelemetryProvider:
    """Implements the rules-engine ``TelemetryProvider`` Protocol over
    the daemon's in-memory ``{ip: MinerSnapshot}`` map.

    Read-only and synchronous (the Protocol is sync). Pool/chain state is
    best-effort: we can prove ``connected`` from a recent successful poll
    with a pool URL, and derive a dead-chain count from a zero-hashrate
    online miner; finer-grained chain telemetry is not available from the
    generic backend surface, so we stay conservative (never fabricate a
    breach).
    """

    def __init__(self, snapshots_getter: Callable[[], dict[str, MinerSnapshot]]):
        self._get = snapshots_getter

    def _snap(self, ip: str) -> Optional[MinerSnapshot]:
        return self._get().get(ip)

    def get_temperatures(self, ip: str) -> list[float]:
        s = self._snap(ip)
        return list(s.temps) if s else []

    def get_share_rate(self, ip: str, window_s: int) -> float:
        # No historical rate series in the snapshot — report the accepted
        # count normalised over uptime as a coarse shares/min proxy. A
        # caller wanting precise rates should put a delta series in the
        # snapshot; until then this never falsely trips a "drop" on a
        # healthy miner with rising accepted counts.
        s = self._snap(ip)
        if not s or not s.online or s.uptime_s <= 0:
            return 0.0
        return (s.accepted / (s.uptime_s / 60.0)) if s.uptime_s else 0.0

    def get_pool_state(self, ip: str) -> str:
        s = self._snap(ip)
        if s is None:
            return "unknown"
        if not s.online:
            return "disconnected"
        return "connected" if s.pool_url else "unknown"

    def get_dead_chain_count(self, ip: str) -> int:
        s = self._snap(ip)
        if s is None or not s.online:
            return 0
        # Online but zero hashrate is the only dead-chain signal the
        # generic surface gives us. 1 = "something is dead".
        return 1 if s.hashrate_ghs <= 0.0 else 0

    def get_recent_share_count(self, ip: str, since_epoch: float) -> int:
        # Without a per-fire delta we can't prove "new shares since X" —
        # report 0 so accepted_share rules don't false-fire from serve.
        return 0


# ---------------------------------------------------------------------------
# HTTP exporter
# ---------------------------------------------------------------------------


def build_status_payload(
    snapshots: dict[str, MinerSnapshot],
    *,
    config: ServeConfig,
    started_at: float,
    last_scan_at: Optional[float],
    last_scrape_duration_s: Optional[float],
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Build the ``GET /status`` JSON payload (also used by ``--once``)."""
    now = now if now is not None else time.time()
    snaps = list(snapshots.values())
    online = [s for s in snaps if s.online]
    return {
        "service": "dcent-serve",
        "uptime_s": round(now - started_at, 1),
        "bind": f"{config.bind}:{config.port}",
        "poll_interval_s": config.poll_interval_s,
        "rules_enabled": config.enable_rules,
        "last_scan_unixtime": last_scan_at,
        "last_scrape_duration_s": last_scrape_duration_s,
        "fleet": {
            "total": len(snaps),
            "online": len(online),
            "hashrate_ghs": round(sum(s.hashrate_ghs for s in online), 3),
            "power_w": round(sum(s.power_w for s in online), 1),
            "shares_accepted": sum(s.accepted for s in online),
            "shares_rejected": sum(s.rejected for s in online),
        },
        "miners": [
            {
                "ip": s.ip,
                "model": s.model,
                "firmware": s.firmware,
                "online": s.online,
                "hashrate_ghs": round(s.hashrate_ghs, 3),
                "temp_max_c": round(s.temp_max, 1),
                "power_w": round(s.power_w, 1),
                "uptime_s": s.uptime_s,
                "accepted": s.accepted,
                "rejected": s.rejected,
                "pool": s.pool_url,
                "last_error": s.last_error,
            }
            for s in sorted(snaps, key=lambda x: x.ip)
        ],
    }


class _MetricsHTTPServer:
    """A stdlib ``ThreadingHTTPServer`` serving /metrics + /status + /.

    Runs in its own daemon thread so the asyncio poll loop and the HTTP
    server never block each other. The handler reads a snapshot getter +
    a status-payload builder injected by the owning :class:`ServeDaemon`.
    """

    def __init__(
        self,
        *,
        bind: str,
        port: int,
        render_metrics_text: Callable[[], str],
        build_status: Callable[[], dict[str, Any]],
    ) -> None:
        self._bind = bind
        self._port = port
        self._render_metrics_text = render_metrics_text
        self._build_status = build_status
        self._httpd: Any = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        # After start(), reflects the actually-bound port (port=0 → ephemeral).
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._port

    def start(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        render_metrics_text = self._render_metrics_text
        build_status = self._build_status

        class _Handler(BaseHTTPRequestHandler):
            # Silence the default stderr access log (the daemon owns logging).
            def log_message(self, *args: Any) -> None:  # noqa: D401
                return

            def _send(self, code: int, body: bytes, content_type: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802 (stdlib API)
                path = self.path.split("?", 1)[0].rstrip("/") or "/"
                try:
                    if path == "/metrics":
                        body = render_metrics_text().encode("utf-8")
                        self._send(200, body, CONTENT_TYPE_LATEST)
                    elif path == "/status":
                        body = json.dumps(build_status(), indent=2).encode("utf-8")
                        self._send(200, body, "application/json; charset=utf-8")
                    elif path == "/" or path == "/healthz":
                        body = (
                            b"dcent serve\n"
                            b"GET /metrics  Prometheus exposition\n"
                            b"GET /status   fleet status JSON\n"
                            b"GET /healthz  liveness\n"
                        )
                        self._send(200, body, "text/plain; charset=utf-8")
                    else:
                        self._send(404, b"not found\n", "text/plain; charset=utf-8")
                except Exception as exc:  # pragma: no cover — defensive
                    msg = f"internal error: {exc}\n".encode("utf-8")
                    try:
                        self._send(500, msg, "text/plain; charset=utf-8")
                    except Exception:
                        pass

            def do_HEAD(self) -> None:  # noqa: N802
                self.do_GET()

        self._httpd = ThreadingHTTPServer((self._bind, self._port), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="dcent-serve-http",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:  # pragma: no cover — best-effort
                pass
        if self._thread is not None:
            self._thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# The daemon
# ---------------------------------------------------------------------------


class ServeDaemon:
    """Discover → poll → snapshot → rules-tick → export.

    All IO seams are injectable; the defaults wire the real scanner /
    detector / backend stack lazily (so importing this module is cheap
    and the CLI ``register()`` never drags in the backend layer).
    """

    def __init__(
        self,
        config: Optional[ServeConfig] = None,
        *,
        scan: Optional[ScanFn] = None,
        detect: Optional[DetectFn] = None,
        backend_factory: Optional[BackendFactory] = None,
        make_miner: Callable[[str], Any] = _make_core_miner,
        rules_storage: Optional[Any] = None,
        rules_engine: Optional[Any] = None,
        on_fire: Optional[Callable[..., None]] = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.config = config or ServeConfig()
        self._scan = scan
        self._detect = detect
        self._backend_factory = backend_factory
        self._make_miner = make_miner
        self._now = now

        self._snapshots: dict[str, MinerSnapshot] = {}
        self._miners: dict[str, Any] = {}
        self._state_lock = threading.Lock()
        self._known_ips: list[str] = list(self.config.targets)

        self._started_at = now()
        self._last_scan_at: Optional[float] = None
        self._last_scrape_duration_s: Optional[float] = None

        self._stopping = False
        self._http: Optional[_MetricsHTTPServer] = None
        self._log: Callable[[str], None] = lambda msg: None

        # Rules wiring (lazy / injectable). Built on first tick if not
        # supplied so a clean wheel smoke doesn't import the rules stack
        # at construction unless rules are enabled.
        self._rules_storage = rules_storage
        self._rules_engine = rules_engine
        self._on_fire = on_fire
        self._scheduler: Optional[Any] = None

    # -- resolution of lazy seams -----------------------------------------

    def _resolve_scan(self) -> ScanFn:
        if self._scan is None:
            self._scan = _default_scan()
        return self._scan

    def _resolve_detect(self) -> DetectFn:
        if self._detect is None:
            self._detect = _default_detect()
        return self._detect

    def _resolve_backend_factory(self) -> BackendFactory:
        if self._backend_factory is None:
            self._backend_factory = _default_backend_factory()
        return self._backend_factory

    def set_logger(self, fn: Callable[[str], None]) -> None:
        self._log = fn

    # -- shared state ------------------------------------------------------

    def snapshots(self) -> dict[str, MinerSnapshot]:
        with self._state_lock:
            return dict(self._snapshots)

    def render_metrics_text(self) -> str:
        with self._state_lock:
            snaps = list(self._snapshots.values())
            dur = self._last_scrape_duration_s
            last = self._last_scan_at
        return render_metrics(
            snaps, scrape_duration_s=dur, last_scan_unixtime=last
        )

    def status_payload(self) -> dict[str, Any]:
        with self._state_lock:
            snaps = dict(self._snapshots)
            last = self._last_scan_at
            dur = self._last_scrape_duration_s
        return build_status_payload(
            snaps,
            config=self.config,
            started_at=self._started_at,
            last_scan_at=last,
            last_scrape_duration_s=dur,
            now=self._now(),
        )

    # -- discovery + poll --------------------------------------------------

    async def discover(self) -> list[str]:
        """Run discovery once; merge confirmed miners into known IPs."""
        if self.config.targets:
            # Static targets: never scan, just adopt the fixed list.
            with self._state_lock:
                for ip in self.config.targets:
                    if ip not in self._known_ips:
                        self._known_ips.append(ip)
                return list(self._known_ips)

        scan = self._resolve_scan()
        try:
            found = await scan(
                self.config.scan_network,
                concurrency=self.config.scan_concurrency,
                timeout=self.config.scan_timeout_s,
                miners_only=True,
            )
        except Exception as exc:  # noqa: BLE001
            self._log(f"discovery error: {exc}")
            return list(self._known_ips)

        with self._state_lock:
            for m in found:
                ip = str(getattr(m, "ip", ""))
                if not ip:
                    continue
                if ip not in self._known_ips:
                    self._known_ips.append(ip)
                # Adopt the freshly-fingerprinted miner so the first poll
                # doesn't re-detect from scratch.
                self._miners[ip] = m
            self._log(f"discovery: {len(self._known_ips)} known miner(s)")
            return list(self._known_ips)

    async def poll_once(self) -> dict[str, MinerSnapshot]:
        """Poll every known miner once and refresh the snapshot map."""
        t0 = self._now()
        with self._state_lock:
            ips = list(self._known_ips)
        sem = asyncio.Semaphore(max(1, self.config.backend_concurrency))
        results = await asyncio.gather(
            *(self._poll_one(ip, sem) for ip in ips),
            return_exceptions=True,
        )
        new_snaps: dict[str, MinerSnapshot] = {}
        for ip, res in zip(ips, results):
            if isinstance(res, MinerSnapshot):
                new_snaps[ip] = res
            else:  # an exception escaped _poll_one's own guard
                new_snaps[ip] = MinerSnapshot(
                    ip=ip, online=False, last_error=str(res)
                )
        duration = self._now() - t0
        with self._state_lock:
            self._snapshots = new_snaps
            self._last_scan_at = self._now()
            self._last_scrape_duration_s = duration
        return new_snaps

    async def _poll_one(self, ip: str, sem: asyncio.Semaphore) -> MinerSnapshot:
        """Detect (if unknown) + read info/status/pools for one miner."""
        async with sem:
            with self._state_lock:
                miner = self._miners.get(ip)
            if miner is None:
                miner = self._make_miner(ip)
            try:
                if _is_unknown_firmware(miner):
                    detect = self._resolve_detect()
                    await detect(miner)
                backend = self._resolve_backend_factory()(miner)
                await backend.get_info(miner)
                miner.status = await backend.get_status(miner)
                try:
                    miner.pools = await backend.get_pools(miner)
                except Exception:  # noqa: BLE001 — pools optional, never fatal
                    pass
                with self._state_lock:
                    self._miners[ip] = miner
                return _snapshot_from_miner(miner, online=True)
            except Exception as exc:  # noqa: BLE001 — one bad miner never breaks the cycle
                msg = str(exc) or exc.__class__.__name__
                self._log(f"{ip} poll error: {msg}")
                # Preserve identity (model/firmware) from the cached miner.
                return _snapshot_from_miner(miner, online=False, error=msg)

    # -- rules -------------------------------------------------------------

    def _warn_unsupported_family_filters(self, storage: Any) -> None:
        """Surface rules whose ``target_filter.family`` can't match here.

        ``MinerSnapshot`` carries no ``board_family`` field, so the serve
        rules context omits ``family`` and any rule with
        ``target_filter.family`` set silently never fires (see the note in
        :meth:`_ensure_scheduler`'s context provider). Emit a one-time
        warning at scheduler build so that silent no-op is at least
        visible to the operator. Best-effort — a bad/corrupt rule store
        must never crash the serve daemon.
        """
        try:
            rules = storage.load()
        except Exception as exc:  # noqa: BLE001 — never fatal at scheduler build
            self._log(f"rules load warning: {exc}")
            return
        affected = [
            r.id
            for r in rules
            if getattr(getattr(r, "action", None), "target_filter", None) is not None
            and getattr(r.action.target_filter, "family", None)
        ]
        if affected:
            self._log(
                "WARNING: rule(s) "
                + ", ".join(sorted(affected))
                + " set target_filter.family, which the serve context "
                "cannot match (MinerSnapshot has no board_family) — those "
                "rules will never fire. Remove the family filter or scope "
                "by firmware/ips/tags instead."
            )

    def _ensure_scheduler(self) -> Optional[Any]:
        if not self.config.enable_rules:
            return None
        if self._scheduler is not None:
            return self._scheduler
        # Lazy import of the rules stack — only when rules are enabled.
        from dcent_toolbox.core.rules.audit_log import AuditLog
        from dcent_toolbox.core.rules.engine import (
            DefaultActionDispatcher,
            Engine,
            EvaluationContext,
        )
        from dcent_toolbox.core.rules.scheduler import Scheduler
        from dcent_toolbox.core.rules.storage import RuleStorage

        storage = self._rules_storage or RuleStorage()
        self._warn_unsupported_family_filters(storage)
        engine = self._rules_engine
        if engine is None:
            engine = Engine(
                audit_log=AuditLog(),
                action_dispatcher=DefaultActionDispatcher(),
            )
        telemetry = _SnapshotTelemetryProvider(self.snapshots)

        def _context_provider() -> EvaluationContext:
            # targets carry the identity fields the rules TargetFilter
            # keys off (ip/firmware).  MinerSnapshot has no board_family field
            # (only a model string like "Antminer S19j Pro"), so 'family' is
            # omitted here — emitting s.model under that key would cause any
            # rule with target_filter.family set to silently never match.
            # TODO: add board_family to MinerSnapshot/_snapshot_from_miner so
            # family filtering works in the serve context (need preflight
            # classify result propagated into the snapshot).
            with self._state_lock:
                snaps = list(self._snapshots.values())
            targets = [
                {"ip": s.ip, "firmware": s.firmware}
                for s in snaps
            ]
            return EvaluationContext(targets=targets, telemetry=telemetry)

        self._scheduler = Scheduler(
            storage,
            engine,
            context_provider=_context_provider,
            tick_interval_s=int(self.config.rules_tick_interval_s),
            on_fire=self._on_fire,
        )
        return self._scheduler

    async def rules_tick(self) -> list:
        """Run one rules-engine tick against the current snapshots."""
        sched = self._ensure_scheduler()
        if sched is None:
            return []
        try:
            return await sched.tick()
        except Exception as exc:  # noqa: BLE001 — a bad rule never crashes serve
            self._log(f"rules tick error: {exc}")
            return []

    # -- one full cycle (discover-as-needed + poll + rules) ----------------

    async def cycle(self, *, do_discovery: bool) -> dict[str, MinerSnapshot]:
        if do_discovery:
            await self.discover()
        snaps = await self.poll_once()
        if self.config.enable_rules:
            await self.rules_tick()
        return snaps

    # -- HTTP --------------------------------------------------------------

    def start_http(self) -> int:
        """Start the metrics HTTP server. Returns the bound port."""
        self._http = _MetricsHTTPServer(
            bind=self.config.bind,
            port=self.config.port,
            render_metrics_text=self.render_metrics_text,
            build_status=self.status_payload,
        )
        self._http.start()
        return self._http.port

    def stop_http(self) -> None:
        if self._http is not None:
            self._http.stop()
            self._http = None

    def stop(self) -> None:
        self._stopping = True

    # -- run loops ---------------------------------------------------------

    async def run_once(self) -> dict[str, Any]:
        """Single discover + poll + rules cycle; return the status payload.

        Used by ``dcent serve --once`` (a single scrape) — no HTTP server,
        no loop. Testable end-to-end with mocked seams.
        """
        await self.cycle(do_discovery=True)
        return self.status_payload()

    async def run_forever(
        self,
        *,
        stop_event: Optional[asyncio.Event] = None,
        max_cycles: Optional[int] = None,
    ) -> None:
        """Long-running loop: start HTTP, then poll on the interval.

        Discovery runs on its own (slower) cadence; polling + rules run
        every ``poll_interval_s``. ``stop_event`` / ``max_cycles`` make
        the loop bounded for tests.
        """
        stop_event = stop_event or asyncio.Event()
        port = self.start_http()
        self._log(
            f"dcent serve listening on http://{self.config.bind}:{port}"
            f"  (/metrics, /status)"
        )
        try:
            # First cycle always discovers.
            await self.cycle(do_discovery=True)
            last_discovery = self._now()
            cycles = 1
            while not self._stopping and not stop_event.is_set():
                if max_cycles is not None and cycles >= max_cycles:
                    break
                try:
                    await asyncio.wait_for(
                        stop_event.wait(), timeout=self.config.poll_interval_s
                    )
                    break  # stop_event fired
                except asyncio.TimeoutError:
                    pass
                now = self._now()
                do_disc = (
                    not self.config.targets
                    and (now - last_discovery) >= self.config.discovery_interval_s
                )
                if do_disc:
                    last_discovery = now
                await self.cycle(do_discovery=do_disc)
                cycles += 1
        finally:
            self.stop_http()
            self._log("dcent serve stopped")


__all__ = [
    "DEFAULT_BACKEND_CONCURRENCY",
    "DEFAULT_BIND",
    "DEFAULT_DISCOVERY_INTERVAL_S",
    "DEFAULT_POLL_INTERVAL_S",
    "DEFAULT_PORT",
    "DEFAULT_RULES_TICK_INTERVAL_S",
    "DEFAULT_SCAN",
    "ServeConfig",
    "ServeDaemon",
    "build_status_payload",
]
